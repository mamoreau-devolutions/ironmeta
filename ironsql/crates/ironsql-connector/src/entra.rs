//! Microsoft Entra ID authentication, as Microsoft.Data.SqlClient does it: the `Authentication` methods, the
//! parameters of a token request (from the server's FEDAUTHINFO), and a token cache that refreshes before expiry.
//!
//! The FEDAUTH feature extension of LOGIN7 names the library (MSAL, `0x02`) and a workflow byte; the server then
//! sends FEDAUTHINFO (STS URL and SPN), and the client answers with a FEDAUTH_TOKEN. The workflow bytes follow
//! SqlClient's `TdsEnums` (`MSALWORKFLOW_*`).

use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::time::SystemTime;

use ironsql_pdu::login7::AdalWorkflow;
use ironsql_pdu::token::FedAuthInfo;

use crate::config::Config;

/// An `Authentication` method of SqlClient that gets a Microsoft Entra ID token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntraMethod {
    /// `ActiveDirectoryPassword`: the user's name and password (OAuth 2.0 resource owner password credentials).
    Password,
    /// `ActiveDirectoryIntegrated`: the signed-in Windows or domain identity (Kerberos or WAM to Entra).
    Integrated,
    /// `ActiveDirectoryInteractive`: a browser sign-in.
    Interactive,
    /// `ActiveDirectoryServicePrincipal`: an application, `User ID` its client id and `Password` its secret.
    ServicePrincipal,
    /// `ActiveDirectoryDeviceCodeFlow`: a code the user enters on another device.
    DeviceCodeFlow,
    /// `ActiveDirectoryManagedIdentity` or `ActiveDirectoryMSI`: the Azure resource's identity; `User ID` names a
    /// user-assigned identity (its client id).
    ManagedIdentity,
    /// `ActiveDirectoryDefault`: the first credential that works among the environment's (Azure.Identity's
    /// `DefaultAzureCredential`).
    Default,
    /// `ActiveDirectoryWorkloadIdentity`: a federated token from a file (Kubernetes workload identity), with the
    /// client and tenant ids from the environment.
    WorkloadIdentity,
}

impl EntraMethod {
    /// Parses an `Authentication` value, spaces and case ignored (`Active Directory Password` works too).
    pub fn from_keyword(value: &str) -> Option<Self> {
        let normalized = value
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        Some(match normalized.as_str() {
            "activedirectorypassword" => Self::Password,
            "activedirectoryintegrated" => Self::Integrated,
            "activedirectoryinteractive" => Self::Interactive,
            "activedirectoryserviceprincipal" => Self::ServicePrincipal,
            "activedirectorydevicecodeflow" => Self::DeviceCodeFlow,
            "activedirectorymanagedidentity" | "activedirectorymsi" => Self::ManagedIdentity,
            "activedirectorydefault" => Self::Default,
            "activedirectoryworkloadidentity" => Self::WorkloadIdentity,
            _ => return None,
        })
    }

    /// The workflow byte of the FEDAUTH feature extension, as SqlClient sends it: password and service principal
    /// `0x01`, integrated `0x02`, every other method `0x03`.
    pub fn workflow(self) -> AdalWorkflow {
        match self {
            Self::Password | Self::ServicePrincipal => AdalWorkflow::UserPassword,
            Self::Integrated => AdalWorkflow::Integrated,
            Self::Interactive
            | Self::DeviceCodeFlow
            | Self::ManagedIdentity
            | Self::Default
            | Self::WorkloadIdentity => AdalWorkflow::Other,
        }
    }
}

/// `Authentication=ActiveDirectory...`: the method, and the `User ID` and `Password` of the connection string,
/// whose meaning depends on the method (a user, an application's client id and secret, a user-assigned managed
/// identity's client id).
#[derive(Clone, PartialEq, Eq)]
pub struct EntraCredentials {
    pub method: EntraMethod,
    pub user_id: Option<String>,
    pub password: Option<String>,
}

impl fmt::Debug for EntraCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntraCredentials")
            .field("method", &self.method)
            .field("user_id", &self.user_id)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .finish()
    }
}

/// What a token provider gets: SqlClient's `SqlAuthenticationParameters`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticationParameters {
    pub method: EntraMethod,
    /// The STS URL of FEDAUTHINFO, such as `https://login.microsoftonline.com/<tenant>/`: the authority. The SQL
    /// Server names it: a provider must not send a secret there over `http://`, nor to a host it has no reason to
    /// trust.
    pub authority: String,
    /// The SPN of FEDAUTHINFO, such as `https://database.windows.net/`: the resource.
    pub resource: String,
    pub user_id: Option<String>,
    pub password: Option<String>,
    pub server: String,
    pub database: Option<String>,
}

impl fmt::Debug for AuthenticationParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationParameters")
            .field("method", &self.method)
            .field("authority", &self.authority)
            .field("resource", &self.resource)
            .field("user_id", &self.user_id)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("server", &self.server)
            .field("database", &self.database)
            .finish()
    }
}

impl AuthenticationParameters {
    /// The parameters of the token request for `info`, the server's FEDAUTHINFO.
    pub fn new(credentials: &EntraCredentials, info: &FedAuthInfo, config: &Config) -> Self {
        Self {
            method: credentials.method,
            authority: info.sts_url.clone().unwrap_or_default(),
            resource: info.spn.clone().unwrap_or_default(),
            user_id: credentials.user_id.clone(),
            password: credentials.password.clone(),
            server: config.host.clone(),
            database: config.database.clone(),
        }
    }

    /// The OAuth 2.0 scope for the resource: `<resource>/.default` (the v2.0 endpoint's form).
    pub fn scope(&self) -> String {
        if self.resource.ends_with("/.default") {
            self.resource.clone()
        } else {
            format!("{}/.default", self.resource.trim_end_matches('/'))
        }
    }

    /// The tenant of the authority: its last path segment (`common` when there is none).
    pub fn tenant(&self) -> &str {
        self.authority
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|t| !t.is_empty() && !t.contains(':'))
            .unwrap_or("common")
    }

    fn cache_key(&self) -> CacheKey {
        CacheKey {
            method: self.method,
            authority: self.authority.clone(),
            resource: self.resource.clone(),
            user_id: self.user_id.clone(),
            secret: self
                .password
                .as_ref()
                .map(|password| crate::certificate::sha256(password.as_bytes())),
        }
    }
}

/// An access token and when it expires.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken {
    pub token: String,
    pub expires_on: SystemTime,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("token", &"***")
            .field("expires_on", &self.expires_on)
            .finish()
    }
}

/// What a cached token was acquired for. The secret is part of it: a token obtained with the right password is not for
/// whoever gives the same user and another one.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    method: EntraMethod,
    authority: String,
    resource: String,
    user_id: Option<String>,
    /// SHA-256 of the password or client secret.
    secret: Option<[u8; 32]>,
}

impl fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheKey")
            .field("method", &self.method)
            .field("authority", &self.authority)
            .field("resource", &self.resource)
            .field("user_id", &self.user_id)
            .field("secret", &self.secret.map(|_| "***"))
            .finish()
    }
}

/// Tokens by authority, resource, method, user and secret, reused until they come within `refresh_margin` of expiry:
/// then a new one is acquired, for logins and for session recovery alike. Sans I/O: the caller acquires.
#[derive(Debug, Clone)]
pub struct TokenCache {
    tokens: HashMap<CacheKey, AccessToken>,
    refresh_margin: Duration,
}

impl Default for TokenCache {
    fn default() -> Self {
        Self {
            tokens: HashMap::new(),
            refresh_margin: Duration::from_secs(600),
        }
    }
}

impl TokenCache {
    /// Replaces tokens that come within `margin` of expiry (10 minutes by default).
    #[must_use]
    pub fn with_refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }

    /// A cached token for `parameters` that is still good at `now`.
    pub fn get(&self, parameters: &AuthenticationParameters, now: SystemTime) -> Option<&AccessToken> {
        self.tokens.get(&parameters.cache_key()).filter(|token| {
            now.checked_add(self.refresh_margin)
                .is_some_and(|margin| margin < token.expires_on)
        })
    }

    /// Keeps `token` for `parameters`.
    pub fn insert(&mut self, parameters: &AuthenticationParameters, token: AccessToken) {
        self.tokens.insert(parameters.cache_key(), token);
    }

    /// Forgets every token (after the server refused one, say).
    pub fn clear(&mut self) {
        self.tokens.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_and_workflows() {
        let cases = [
            ("ActiveDirectoryPassword", EntraMethod::Password, 0x01),
            ("Active Directory Integrated", EntraMethod::Integrated, 0x02),
            ("ActiveDirectoryInteractive", EntraMethod::Interactive, 0x03),
            ("ActiveDirectoryServicePrincipal", EntraMethod::ServicePrincipal, 0x01),
            ("ActiveDirectoryDeviceCodeFlow", EntraMethod::DeviceCodeFlow, 0x03),
            ("ActiveDirectoryManagedIdentity", EntraMethod::ManagedIdentity, 0x03),
            ("active directory msi", EntraMethod::ManagedIdentity, 0x03),
            ("ActiveDirectoryDefault", EntraMethod::Default, 0x03),
            ("ActiveDirectoryWorkloadIdentity", EntraMethod::WorkloadIdentity, 0x03),
        ];
        for (keyword, method, workflow) in cases {
            assert_eq!(EntraMethod::from_keyword(keyword), Some(method), "{keyword}");
            assert_eq!(method.workflow() as u8, workflow, "{keyword}");
        }
        assert_eq!(EntraMethod::from_keyword("SqlPassword"), None);
    }

    #[test]
    fn parameters_and_cache() {
        let info = FedAuthInfo {
            sts_url: Some(String::from(
                "https://login.microsoftonline.com/contoso.onmicrosoft.com/",
            )),
            spn: Some(String::from("https://database.windows.net/")),
        };
        let credentials = EntraCredentials {
            method: EntraMethod::ServicePrincipal,
            user_id: Some(String::from("app-id")),
            password: Some(String::from("secret")),
        };
        let mut config = Config::new();
        config.host = String::from("db.database.windows.net");
        let parameters = AuthenticationParameters::new(&credentials, &info, &config);
        assert_eq!(parameters.scope(), "https://database.windows.net/.default");
        assert_eq!(parameters.tenant(), "contoso.onmicrosoft.com");
        assert!(!format!("{parameters:?}").contains("secret"));

        let mut cache = TokenCache::default();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert!(cache.get(&parameters, now).is_none());
        let token = AccessToken {
            token: String::from("eyJ"),
            expires_on: now + Duration::from_secs(3600),
        };
        cache.insert(&parameters, token.clone());
        assert_eq!(cache.get(&parameters, now), Some(&token));
        // Within the refresh margin of expiry: acquired again.
        assert!(cache.get(&parameters, now + Duration::from_secs(3000 + 1)).is_none());
        // A margin beyond what the clock holds: never good enough, and no overflow.
        let cautious = cache.clone().with_refresh_margin(Duration::MAX);
        assert!(cautious.get(&parameters, now).is_none());
        let other_user = AuthenticationParameters {
            user_id: Some(String::from("other")),
            ..parameters.clone()
        };
        assert!(cache.get(&other_user, now).is_none());
        // Another secret does not get the token the right one obtained: the identity platform decides on it.
        let other_secret = AuthenticationParameters {
            password: Some(String::from("wrong")),
            ..parameters
        };
        assert!(cache.get(&other_secret, now).is_none());
    }
}
