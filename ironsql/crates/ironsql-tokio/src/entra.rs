//! Microsoft Entra ID tokens for `Authentication=ActiveDirectory...`: a provider acquires them (SqlClient's
//! `SqlAuthenticationProvider`), and an [`EntraAuthenticator`] caches them across connections and refreshes them
//! before they expire.

use core::future::Future;
use core::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use ironsql_connector::entra::{AccessToken, AuthenticationParameters, TokenCache};

use crate::Result;

/// Acquires access tokens: SqlClient's `SqlAuthenticationProvider.AcquireTokenAsync`. It gets the method, the
/// authority and resource the server named in FEDAUTHINFO (`scope()` gives `<resource>/.default`), and the
/// connection string's `User ID` and `Password`.
pub trait EntraTokenProvider: Send + Sync {
    fn acquire<'a>(
        &'a self,
        parameters: &'a AuthenticationParameters,
    ) -> Pin<Box<dyn Future<Output = Result<AccessToken>> + Send + 'a>>;
}

/// A provider with a token cache, shared by the connections and pools that clone it: a token is reused until it
/// comes within the refresh margin of its expiry, for new logins and session recovery alike.
#[derive(Clone)]
pub struct EntraAuthenticator {
    provider: Arc<dyn EntraTokenProvider>,
    cache: Arc<Mutex<TokenCache>>,
}

impl core::fmt::Debug for EntraAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntraAuthenticator").finish_non_exhaustive()
    }
}

impl EntraAuthenticator {
    pub fn new(provider: impl EntraTokenProvider + 'static) -> Self {
        Self {
            provider: Arc::new(provider),
            cache: Arc::default(),
        }
    }

    /// Replaces tokens that come within `margin` of their expiry (10 minutes by default).
    #[must_use]
    pub fn with_refresh_margin(self, margin: core::time::Duration) -> Self {
        {
            let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *cache = cache.clone().with_refresh_margin(margin);
        }
        self
    }

    /// A token for `parameters`: the cached one while it is good, else a new one from the provider.
    pub async fn token(&self, parameters: &AuthenticationParameters) -> Result<String> {
        let now = SystemTime::now();
        if let Some(token) = self.cache().get(parameters, now) {
            return Ok(token.token.clone());
        }
        let token = self.provider.acquire(parameters).await?;
        let value = token.token.clone();
        self.cache().insert(parameters, token);
        Ok(value)
    }

    /// Forgets the cached tokens.
    pub fn clear(&self) {
        self.cache().clear();
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, TokenCache> {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Built-in token acquisition for the headless flows (feature `entra-flows`), over the client's own HTTP/1.1
/// client: `ActiveDirectoryServicePrincipal` with a client secret (OAuth 2.0 client credentials grant).
#[cfg(feature = "entra-flows")]
#[derive(Debug, Clone, Default)]
pub struct BuiltinTokenProvider {
    /// Extra trusted certificate (PEM or DER) for the token endpoint, such as a test STS's.
    pub ca_certificate: Option<Vec<u8>>,
}

#[cfg(feature = "entra-flows")]
impl EntraTokenProvider for BuiltinTokenProvider {
    fn acquire<'a>(
        &'a self,
        parameters: &'a AuthenticationParameters,
    ) -> Pin<Box<dyn Future<Output = Result<AccessToken>> + Send + 'a>> {
        Box::pin(async move {
            use ironsql_connector::entra::EntraMethod;
            match parameters.method {
                EntraMethod::ServicePrincipal => {
                    let (Some(client_id), Some(secret)) = (&parameters.user_id, &parameters.password) else {
                        return Err(crate::Error::Usage(String::from(
                            "ActiveDirectoryServicePrincipal needs User ID (the client id) and Password (the secret)",
                        )));
                    };
                    let form = flows::form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", client_id),
                        ("client_secret", secret),
                        ("scope", &parameters.scope()),
                    ]);
                    flows::token_request(&flows::token_endpoint(&parameters.authority), &form, self).await
                }
                other => Err(crate::Error::Usage(format!(
                    "{other:?}: no built-in token acquisition yet; use an EntraTokenProvider"
                ))),
            }
        })
    }
}

#[cfg(feature = "entra-flows")]
mod flows {
    use std::time::{Duration, SystemTime};

    use ironsql_connector::entra::AccessToken;
    use ironsql_tls::TlsOptions;

    use super::BuiltinTokenProvider;
    use crate::{Error, Result};

    /// `{authority}/oauth2/v2.0/token`: the authority is the STS URL with the tenant.
    pub(super) fn token_endpoint(authority: &str) -> String {
        format!("{}/oauth2/v2.0/token", authority.trim_end_matches('/'))
    }

    /// `application/x-www-form-urlencoded`.
    pub(super) fn form(fields: &[(&str, &str)]) -> String {
        fields
            .iter()
            .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }

    fn encode(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        out
    }

    /// POSTs a token request and reads `access_token` and `expires_in` from the JSON answer.
    pub(super) async fn token_request(url: &str, form: &str, provider: &BuiltinTokenProvider) -> Result<AccessToken> {
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(Error::Usage(format!("unsupported token endpoint {url}")));
        };
        let (authority, target) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(']') || host.ends_with(']') => (
                host.trim_matches(|c| c == '[' || c == ']'),
                port.parse().map_err(|_| Error::Usage(format!("bad port in {url}")))?,
            ),
            _ => (authority, if https { 443 } else { 80 }),
        };
        let tls = https.then(|| TlsOptions {
            server_name: host.to_owned(),
            ca_certificate: provider.ca_certificate.clone(),
            ..TlsOptions::default()
        });
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        let target = if target.is_empty() { "/" } else { target };
        let body =
            crate::kdc_proxy::http_request("POST", host, port, target, &headers, form.as_bytes(), tls.as_ref()).await?;
        parse_token(&body)
    }

    pub(super) fn parse_token(body: &[u8]) -> Result<AccessToken> {
        let json: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| Error::Protocol(format!("token response: {e}")))?;
        let token = json
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::Protocol(String::from("token response without access_token")))?;
        // Seconds, as a number (v2.0 endpoint) or a string (managed identity endpoints).
        let expires_in = match json.get("expires_in") {
            Some(serde_json::Value::Number(n)) => n.as_u64(),
            Some(serde_json::Value::String(s)) => s.parse().ok(),
            _ => None,
        }
        .unwrap_or(3600);
        Ok(AccessToken {
            token: token.to_owned(),
            expires_on: SystemTime::now() + Duration::from_secs(expires_in),
        })
    }
}
