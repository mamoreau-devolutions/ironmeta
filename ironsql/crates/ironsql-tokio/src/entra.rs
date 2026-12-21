//! Microsoft Entra ID tokens for `Authentication=ActiveDirectory...`: a provider acquires them (SqlClient's
//! `SqlAuthenticationProvider`), and an [`EntraAuthenticator`] caches them across connections and refreshes them
//! before they expire.

use core::future::Future;
use core::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use ironsql_connector::entra::{AccessToken, AuthenticationParameters, TokenCache};
use ironsql_connector::{Config, Credentials};
use ironsql_pdu::token::FedAuthInfo;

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

pub(crate) type TokenFuture = Pin<Box<dyn Future<Output = Result<String>> + Send>>;

/// The token callback of a login with `config`'s credentials: `authenticator` gets the token for
/// `Credentials::Entra`; any other server request for a token is an error.
pub(crate) fn token_callback(
    config: &Config,
    authenticator: Option<&EntraAuthenticator>,
) -> impl FnMut(FedAuthInfo) -> TokenFuture + Send + use<> {
    let entra = match (&config.credentials, authenticator) {
        (Credentials::Entra(credentials), Some(authenticator)) => {
            Some((credentials.clone(), authenticator.clone(), config.clone()))
        }
        _ => None,
    };
    move |info: FedAuthInfo| -> TokenFuture {
        match &entra {
            Some((credentials, authenticator, config)) => {
                let parameters = AuthenticationParameters::new(credentials, &info, config);
                let authenticator = authenticator.clone();
                Box::pin(async move { authenticator.token(&parameters).await })
            }
            None => Box::pin(crate::client::no_token_provider(info)),
        }
    }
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

/// Built-in token acquisition for the headless flows (feature `entra-flows`), over the client's own HTTP/1.1 client:
///
/// - `ActiveDirectoryServicePrincipal`: client credentials grant, `User ID` the client id and `Password` the secret,
///   or with `client_certificate`, a certificate assertion (an RS256 JWT with the certificate's `x5t`).
/// - `ActiveDirectoryPassword`: resource owner password grant through the public client `public_client_id`.
/// - `ActiveDirectoryManagedIdentity`/`MSI`: the App Service identity endpoint when the environment names one
///   (`IDENTITY_ENDPOINT`, `IDENTITY_HEADER`), else the instance metadata service; `User ID` names a user-assigned
///   identity by client id.
/// - `ActiveDirectoryWorkloadIdentity`: the federated token file as a client assertion (`AZURE_FEDERATED_TOKEN_FILE`,
///   `AZURE_CLIENT_ID` or `User ID`, `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST`).
/// - `ActiveDirectoryDefault`: workload identity, then a client secret from the environment (`AZURE_CLIENT_ID`,
///   `AZURE_CLIENT_SECRET`, `AZURE_TENANT_ID`), then managed identity.
/// - `ActiveDirectoryDeviceCodeFlow`: the device authorization grant through the public client; `device_code_callback`
///   shows the user the code and where to enter it, then the token endpoint is polled until they did.
///
/// [`BuiltinTokenProvider::from_environment`] reads those variables; `default()` reads none.
#[cfg(feature = "entra-flows")]
#[derive(Clone)]
#[non_exhaustive]
pub struct BuiltinTokenProvider {
    /// Extra trusted certificate (PEM or DER) for the token endpoints, such as a test STS's.
    pub ca_certificate: Option<Vec<u8>>,
    /// The public client application of the password flow: SqlClient's by default.
    pub public_client_id: String,
    /// The instance metadata service's token URL.
    pub imds_endpoint: String,
    /// The App Service identity endpoint and its secret header value.
    pub app_service: Option<(String, String)>,
    pub workload_identity: Option<WorkloadIdentity>,
    /// A client secret from the environment for `ActiveDirectoryDefault`: tenant, client id, secret.
    pub environment_secret: Option<(String, String, String)>,
    /// The application's certificate and key, for `ActiveDirectoryServicePrincipal` without a secret.
    pub client_certificate: Option<ClientCertificate>,
    /// Shows the device code to the user (`ActiveDirectoryDeviceCodeFlow`).
    pub device_code_callback: Option<DeviceCodeCallback>,
}

/// Shows a [`DeviceCode`] to the user.
#[cfg(feature = "entra-flows")]
pub type DeviceCodeCallback = Arc<dyn Fn(&DeviceCode) + Send + Sync>;

/// An application's certificate (DER) and its RSA private key, which signs the client assertion.
#[cfg(feature = "entra-flows")]
#[derive(Clone)]
pub struct ClientCertificate {
    pub certificate: Vec<u8>,
    pub private_key: picky::key::PrivateKey,
}

#[cfg(feature = "entra-flows")]
impl core::fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientCertificate").finish_non_exhaustive()
    }
}

#[cfg(feature = "entra-flows")]
impl ClientCertificate {
    /// From a PEM certificate and a PEM private key (PKCS#8 or PKCS#1).
    pub fn from_pem(certificate: &str, private_key: &str) -> Result<Self> {
        let certificate = picky::x509::Cert::from_pem_str(certificate)
            .and_then(|cert| cert.to_der())
            .map_err(|e| crate::Error::Usage(format!("client certificate: {e}")))?;
        let private_key = picky::key::PrivateKey::from_pem_str(private_key)
            .map_err(|e| crate::Error::Usage(format!("client certificate key: {e}")))?;
        Ok(Self {
            certificate,
            private_key,
        })
    }

    /// The client assertion for `client_id` at `audience` (the token endpoint): an RS256 JWT whose header carries
    /// the certificate's SHA-1 thumbprint (`x5t`), valid for ten minutes.
    fn assertion(&self, client_id: &str, audience: &str) -> Result<String> {
        use picky::hash::HashAlgorithm;
        use picky::signature::SignatureAlgorithm;

        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| crate::Error::Io(std::io::Error::other(e.to_string())))?;
        let header = serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
            "x5t": flows::base64url(&HashAlgorithm::SHA1.digest(&self.certificate)),
        });
        let claims = serde_json::json!({
            "aud": audience,
            "iss": client_id,
            "sub": client_id,
            "jti": id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "nbf": now,
            "iat": now,
            "exp": now + 600,
        });
        let signing_input = format!(
            "{}.{}",
            flows::base64url(header.to_string().as_bytes()),
            flows::base64url(claims.to_string().as_bytes())
        );
        let signature = SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256)
            .sign(signing_input.as_bytes(), &self.private_key)
            .map_err(|e| crate::Error::Usage(format!("signing the client assertion: {e}")))?;
        Ok(format!("{signing_input}.{}", flows::base64url(&signature)))
    }
}

/// What the user needs for `ActiveDirectoryDeviceCodeFlow`: the code to enter, and where.
#[cfg(feature = "entra-flows")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceCode {
    pub user_code: String,
    pub verification_uri: String,
    /// The identity platform's sentence for the user, with the code and URL.
    pub message: String,
    pub expires_in: core::time::Duration,
}

/// Kubernetes workload identity: a federated token in a file, exchanged for an Entra token.
#[cfg(feature = "entra-flows")]
#[derive(Debug, Clone)]
pub struct WorkloadIdentity {
    pub tenant_id: String,
    pub client_id: String,
    pub token_file: std::path::PathBuf,
    /// Such as `https://login.microsoftonline.com/`; the server's authority host when `None`.
    pub authority_host: Option<String>,
}

#[cfg(feature = "entra-flows")]
impl core::fmt::Debug for BuiltinTokenProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BuiltinTokenProvider")
            .field("public_client_id", &self.public_client_id)
            .field("imds_endpoint", &self.imds_endpoint)
            .field("app_service", &self.app_service.as_ref().map(|(endpoint, _)| endpoint))
            .field("workload_identity", &self.workload_identity)
            .field(
                "environment_secret",
                &self.environment_secret.as_ref().map(|(tenant, id, _)| (tenant, id)),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "entra-flows")]
impl Default for BuiltinTokenProvider {
    fn default() -> Self {
        Self {
            ca_certificate: None,
            public_client_id: String::from(flows::SQLCLIENT_CLIENT_ID),
            imds_endpoint: String::from("http://169.254.169.254/metadata/identity/oauth2/token"),
            app_service: None,
            workload_identity: None,
            environment_secret: None,
            client_certificate: None,
            device_code_callback: None,
        }
    }
}

#[cfg(feature = "entra-flows")]
impl BuiltinTokenProvider {
    /// A provider configured from Azure.Identity's environment variables.
    pub fn from_environment() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let mut provider = Self::default();
        if let (Some(endpoint), Some(header)) = (var("IDENTITY_ENDPOINT"), var("IDENTITY_HEADER")) {
            provider.app_service = Some((endpoint, header));
        }
        if let (Some(tenant_id), Some(client_id)) = (var("AZURE_TENANT_ID"), var("AZURE_CLIENT_ID")) {
            if let Some(file) = var("AZURE_FEDERATED_TOKEN_FILE") {
                provider.workload_identity = Some(WorkloadIdentity {
                    tenant_id: tenant_id.clone(),
                    client_id: client_id.clone(),
                    token_file: file.into(),
                    authority_host: var("AZURE_AUTHORITY_HOST"),
                });
            }
            if let Some(secret) = var("AZURE_CLIENT_SECRET") {
                provider.environment_secret = Some((tenant_id, client_id, secret));
            }
        }
        provider
    }

    async fn client_secret(&self, endpoint: &str, client_id: &str, secret: &str, scope: &str) -> Result<AccessToken> {
        let form = flows::form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", secret),
            ("scope", scope),
        ]);
        self.post_form(endpoint, &form).await
    }

    async fn managed_identity(&self, client_id: Option<&str>, resource: &str) -> Result<AccessToken> {
        let resource = resource.strip_suffix("/.default").unwrap_or(resource);
        let client_id = client_id
            .map(|id| format!("&client_id={}", flows::encode(id)))
            .unwrap_or_default();
        let (url, header) = match &self.app_service {
            Some((endpoint, secret)) => (
                format!(
                    "{endpoint}?api-version=2019-08-01&resource={}{client_id}",
                    flows::encode(resource)
                ),
                ("X-IDENTITY-HEADER", secret.as_str()),
            ),
            None => (
                format!(
                    "{}?api-version=2018-02-01&resource={}{client_id}",
                    self.imds_endpoint,
                    flows::encode(resource)
                ),
                ("Metadata", "true"),
            ),
        };
        let (status, body) = flows::send(self, "GET", &url, &[header], b"").await?;
        flows::json(status, &body)?;
        flows::parse_token(&body)
    }

    async fn workload(
        &self,
        identity: &WorkloadIdentity,
        parameters: &AuthenticationParameters,
    ) -> Result<AccessToken> {
        let assertion = std::fs::read_to_string(&identity.token_file)?;
        let host = identity
            .authority_host
            .clone()
            .unwrap_or_else(|| flows::authority_host(&parameters.authority));
        let endpoint = flows::token_endpoint(&format!("{}/{}", host.trim_end_matches('/'), identity.tenant_id));
        let client_id = parameters.user_id.as_deref().unwrap_or(&identity.client_id);
        let form = flows::form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.trim()),
            ("scope", &parameters.scope()),
        ]);
        self.post_form(&endpoint, &form).await
    }

    async fn device_code(&self, parameters: &AuthenticationParameters) -> Result<AccessToken> {
        use core::time::Duration;

        let Some(callback) = &self.device_code_callback else {
            return Err(crate::Error::Usage(String::from(
                "ActiveDirectoryDeviceCodeFlow needs BuiltinTokenProvider::device_code_callback to show the code",
            )));
        };
        let authority = parameters.authority.trim_end_matches('/');
        let scope = parameters.scope();
        let form = flows::form(&[("client_id", &self.public_client_id), ("scope", &scope)]);
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        let url = format!("{authority}/oauth2/v2.0/devicecode");
        let (status, body) = flows::send(self, "POST", &url, &headers, form.as_bytes()).await?;
        let json = flows::json(status, &body)?;
        let text = |name: &str| json.get(name).and_then(serde_json::Value::as_str).map(str::to_owned);
        let number = |name: &str| match json.get(name) {
            Some(serde_json::Value::Number(n)) => n.as_u64(),
            Some(serde_json::Value::String(s)) => s.parse().ok(),
            _ => None,
        };
        let device_code = text("device_code")
            .ok_or_else(|| crate::Error::Protocol(String::from("device code response without device_code")))?;
        let code = DeviceCode {
            user_code: text("user_code").unwrap_or_default(),
            verification_uri: text("verification_uri").unwrap_or_default(),
            message: text("message").unwrap_or_default(),
            expires_in: Duration::from_secs(number("expires_in").unwrap_or(900)),
        };
        callback(&code);
        let deadline = tokio::time::Instant::now() + code.expires_in;
        let mut interval = Duration::from_secs(number("interval").unwrap_or(5));
        let form = flows::form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", &self.public_client_id),
            ("device_code", &device_code),
        ]);
        let endpoint = flows::token_endpoint(authority);
        loop {
            tokio::time::sleep(interval).await;
            let (status, body) = flows::send(self, "POST", &endpoint, &headers, form.as_bytes()).await?;
            if status == 200 {
                return flows::parse_token(&body);
            }
            let error = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|json| json.get("error").and_then(serde_json::Value::as_str).map(str::to_owned));
            match error.as_deref() {
                Some("authorization_pending") if tokio::time::Instant::now() < deadline => {}
                Some("slow_down") if tokio::time::Instant::now() < deadline => interval += Duration::from_secs(5),
                _ => {
                    return flows::json(status, &body)
                        .and_then(|_| Err(crate::Error::Protocol(format!("token endpoint: HTTP {status}"))));
                }
            }
        }
    }

    async fn post_form(&self, url: &str, form: &str) -> Result<AccessToken> {
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        let (status, body) = flows::send(self, "POST", url, &headers, form.as_bytes()).await?;
        flows::json(status, &body)?;
        flows::parse_token(&body)
    }
}

#[cfg(feature = "entra-flows")]
impl EntraTokenProvider for BuiltinTokenProvider {
    fn acquire<'a>(
        &'a self,
        parameters: &'a AuthenticationParameters,
    ) -> Pin<Box<dyn Future<Output = Result<AccessToken>> + Send + 'a>> {
        Box::pin(async move {
            use ironsql_connector::entra::EntraMethod;
            let usage = |message: &str| Err(crate::Error::Usage(format!("{:?}: {message}", parameters.method)));
            let endpoint = flows::token_endpoint(&parameters.authority);
            match parameters.method {
                EntraMethod::ServicePrincipal if self.client_certificate.is_some() => {
                    let (Some(client_id), Some(certificate)) = (&parameters.user_id, &self.client_certificate) else {
                        return usage("needs User ID (the client id)");
                    };
                    let assertion = certificate.assertion(client_id, &endpoint)?;
                    let form = flows::form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", client_id),
                        (
                            "client_assertion_type",
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                        ),
                        ("client_assertion", &assertion),
                        ("scope", &parameters.scope()),
                    ]);
                    self.post_form(&endpoint, &form).await
                }
                EntraMethod::ServicePrincipal => {
                    let (Some(client_id), Some(secret)) = (&parameters.user_id, &parameters.password) else {
                        return usage("needs User ID (the client id) and Password (the secret)");
                    };
                    self.client_secret(&endpoint, client_id, secret, &parameters.scope())
                        .await
                }
                EntraMethod::Password => {
                    let (Some(user), Some(password)) = (&parameters.user_id, &parameters.password) else {
                        return usage("needs User ID and Password");
                    };
                    let form = flows::form(&[
                        ("grant_type", "password"),
                        ("client_id", &self.public_client_id),
                        ("username", user),
                        ("password", password),
                        ("scope", &parameters.scope()),
                    ]);
                    self.post_form(&endpoint, &form).await
                }
                EntraMethod::ManagedIdentity => {
                    self.managed_identity(parameters.user_id.as_deref(), &parameters.resource)
                        .await
                }
                EntraMethod::WorkloadIdentity => match &self.workload_identity {
                    Some(identity) => self.workload(identity, parameters).await,
                    None => usage("AZURE_FEDERATED_TOKEN_FILE, AZURE_CLIENT_ID and AZURE_TENANT_ID are not set"),
                },
                EntraMethod::Default => {
                    if let Some(identity) = &self.workload_identity {
                        self.workload(identity, parameters).await
                    } else if let Some((tenant, client_id, secret)) = &self.environment_secret {
                        let host = flows::authority_host(&parameters.authority);
                        let endpoint = flows::token_endpoint(&format!("{}/{tenant}", host.trim_end_matches('/')));
                        self.client_secret(&endpoint, client_id, secret, &parameters.scope())
                            .await
                    } else {
                        self.managed_identity(parameters.user_id.as_deref(), &parameters.resource)
                            .await
                    }
                }
                EntraMethod::DeviceCodeFlow => self.device_code(parameters).await,
                _ => usage("needs a browser or the Windows identity: use an EntraTokenProvider"),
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

    /// Microsoft.Data.SqlClient's public client application id, which it uses for the password and device code flows.
    pub(super) const SQLCLIENT_CLIENT_ID: &str = "2fd908ad-0664-4344-b9be-cd3e8b574c38";

    /// `{authority}/oauth2/v2.0/token`: the authority is the STS URL with the tenant.
    pub(super) fn token_endpoint(authority: &str) -> String {
        format!("{}/oauth2/v2.0/token", authority.trim_end_matches('/'))
    }

    /// The authority without its tenant: `https://login.microsoftonline.com/contoso/` → `https://login.microsoftonline.com`.
    pub(super) fn authority_host(authority: &str) -> String {
        let trimmed = authority.trim_end_matches('/');
        match trimmed.rsplit_once('/') {
            Some((host, _)) if host.contains("://") && !host.ends_with('/') => host.to_owned(),
            _ => trimmed.to_owned(),
        }
    }

    /// `application/x-www-form-urlencoded`.
    pub(super) fn form(fields: &[(&str, &str)]) -> String {
        fields
            .iter()
            .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }

    /// Base64url without padding (RFC 7515).
    pub(super) fn base64url(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..=chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3F) as usize]));
            }
        }
        out
    }

    pub(super) fn encode(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        out
    }

    /// The JSON of a response; for a status other than `200`, an error with the identity platform's `error` and
    /// `error_description`.
    pub(super) fn json(status: u16, body: &[u8]) -> Result<serde_json::Value> {
        let json = serde_json::from_slice::<serde_json::Value>(body);
        if status == 200 {
            return json.map_err(|e| Error::Protocol(format!("token response: {e}")));
        }
        let field = |name: &str| {
            json.as_ref()
                .ok()
                .and_then(|json| json.get(name).and_then(serde_json::Value::as_str).map(str::to_owned))
        };
        let detail = match (field("error"), field("error_description")) {
            (Some(error), Some(description)) => format!(": {error}: {description}"),
            (Some(error), None) => format!(": {error}"),
            _ => String::new(),
        };
        Err(Error::Protocol(format!("token endpoint: HTTP {status}{detail}")))
    }

    /// An HTTP request to `url`: the status and body of its response.
    pub(super) async fn send(
        provider: &BuiltinTokenProvider,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(Error::Usage(format!("unsupported token endpoint {url}")));
        };
        let (authority, target) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains('[') || host.ends_with(']') => (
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
        let target = if target.is_empty() { "/" } else { target };
        let request = crate::kdc_proxy::HttpRequest {
            method,
            host,
            port,
            target,
            headers,
            body,
            tls: tls.as_ref(),
        };
        Ok(request.send(true).await?)
    }

    /// `access_token`, with `expires_in` (seconds, a number or a string) or `expires_on` (Unix time).
    pub(super) fn parse_token(body: &[u8]) -> Result<AccessToken> {
        let json: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| Error::Protocol(format!("token response: {e}")))?;
        let token = json
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::Protocol(String::from("token response without access_token")))?;
        let seconds = |name: &str| match json.get(name) {
            Some(serde_json::Value::Number(n)) => n.as_u64(),
            Some(serde_json::Value::String(s)) => s.parse().ok(),
            _ => None,
        };
        let expires_on = match (seconds("expires_in"), seconds("expires_on")) {
            (Some(expires_in), _) => SystemTime::now() + Duration::from_secs(expires_in),
            (None, Some(unix)) => SystemTime::UNIX_EPOCH + Duration::from_secs(unix),
            (None, None) => SystemTime::now() + Duration::from_secs(3600),
        };
        Ok(AccessToken {
            token: token.to_owned(),
            expires_on,
        })
    }
}
