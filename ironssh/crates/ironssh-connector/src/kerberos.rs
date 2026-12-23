//! A Kerberos GSS-API client context for `gssapi-with-mic`, through sspi-rs or Windows' own SSPI
//! ([`SspiBackend`]).
//!
//! sspi-rs produces the context establishment tokens (the AP-REQ, framed as a GSS-API initial context token)
//! but has no `GSS_GetMIC`, so the MIC token ([RFC 4121] section 4.2.6.1) is built here from the context's
//! session key, with the keyed checksum of picky-krb.
//!
//! [`KerberosContext::step`] talks to the KDC and blocks: run it where blocking is allowed (such as
//! `spawn_blocking`). [`KerberosContext::step_async`] sends the KDC exchanges through an
//! [`AsyncNetworkClient`] instead (an HTTP client in a runtime, `fetch` in a browser). Windows makes the
//! exchanges itself, and always blocks.
//!
//! [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.6.1

use std::future::Future;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs as _, UdpSocket};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picky_krb::crypto::{ChecksumSuite, CipherSuite};
use picky_krb::gss_api::MicToken;
use secrecy::{ExposeSecret as _, SecretSlice};
use sspi::generator::GeneratorState;
use sspi::kerberos::{AuthenticatorsCache, ServerProperties};
use sspi::network_client::NetworkClient;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, Kerberos, KerberosConfig,
    NetworkProtocol, NetworkRequest, SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi, SspiImpl, Username,
};
use zeroize::Zeroizing;

use crate::{ConnectorError, ConnectorResult};

/// A future that borrows, and need not be `Send` (browser futures are not).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Sends sspi-rs's network requests (Kerberos to a KDC proxy, usually) without blocking a thread.
pub trait AsyncNetworkClient {
    /// The reply to `request`.
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>>;
}

const CONTEXT_FLAGS: ClientRequestFlags = ClientRequestFlags::ALLOCATE_MEMORY
    .union(ClientRequestFlags::MUTUAL_AUTH)
    .union(ClientRequestFlags::INTEGRITY);

const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KDC_PORT: u16 = 88;
/// `KG-USAGE-INITIATOR-SIGN` ([RFC 4121] section 2).
///
/// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-2
const KG_USAGE_INITIATOR_SIGN: i32 = 25;

fn sspi_error(e: sspi::Error) -> ConnectorError {
    ConnectorError::Gssapi { reason: e.to_string() }
}

/// The security library that authenticates, chosen for each connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiBackend {
    /// Windows' for its current user, sspi-rs for an account.
    #[default]
    Auto,
    /// sspi-rs: portable, for an account with its password.
    Portable,
    /// Windows' own SSPI, for its current user or an account. It uses the tickets, the KDC discovery and the
    /// policies of the machine, so it takes no [`KerberosSettings::kdc_url`]. An error on other systems.
    System,
}

impl FromStr for SspiBackend {
    type Err = ConnectorError;

    /// `auto`, `sspi-rs` or `system`, in any case.
    fn from_str(name: &str) -> ConnectorResult<Self> {
        match name.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sspi-rs" => Ok(Self::Portable),
            "system" => Ok(Self::System),
            _ => Err(ConnectorError::Gssapi {
                reason: format!("the security library is one of auto, sspi-rs, system, not {name}"),
            }),
        }
    }
}

/// A user of Windows who is logged on: [`KerberosSettings::current_user`]. Clones are of the same user, on any
/// thread.
#[derive(Clone, PartialEq, Eq)]
pub struct CurrentUser(
    #[cfg(windows)] system_sspi::CurrentUser,
    #[cfg(not(windows))] core::convert::Infallible,
);

impl CurrentUser {
    /// The user that the calling thread runs as: the one it impersonates, or that of the process. An error on
    /// other systems than Windows.
    pub fn capture() -> ConnectorResult<Self> {
        #[cfg(windows)]
        {
            system_sspi::CurrentUser::new().map(Self).map_err(system_error)
        }
        #[cfg(not(windows))]
        {
            Err(refused("only Windows can authenticate as its current user"))
        }
    }
}

impl core::fmt::Debug for CurrentUser {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CurrentUser").finish_non_exhaustive()
    }
}

fn refused(reason: &str) -> ConnectorError {
    ConnectorError::Gssapi {
        reason: reason.to_owned(),
    }
}

#[cfg(windows)]
#[expect(clippy::needless_pass_by_value, reason = "for map_err")]
fn system_error(e: system_sspi::Error) -> ConnectorError {
    ConnectorError::Gssapi { reason: e.to_string() }
}

/// Settings of the Kerberos context: [`new`](Self::new) for an account, [`current_user`](Self::current_user) for
/// the current user of Windows.
#[derive(Clone, PartialEq, Eq)]
pub struct KerberosSettings {
    /// The client principal (`user@REALM`, or `DOMAIN\user`). Outside of the domain, Windows finds no KDC for the
    /// short domain name: give it `user@dns.domain`.
    pub principal: String,
    /// Wiped when dropped.
    pub password: Zeroizing<String>,
    /// The server's host name: the service principal is `host/<service_host>`.
    pub service_host: String,
    /// The KDC: `tcp://kdc.example.com:88`, `udp://...`, or a KDC proxy (MS-KKDCP,
    /// `https://proxy.example.com/KdcProxy`); `None` lets sspi-rs find it from the realm. [`KdcClient`] (and
    /// [`KerberosContext::step`]) speaks TCP and UDP only: proxies need a network client that makes HTTP
    /// requests, such as ironssh-tokio's, given to [`KerberosContext::step_with`].
    pub kdc_url: Option<String>,
    /// The name of this computer, sent to the KDC. sspi-rs only.
    pub client_computer_name: String,
    /// An extra trusted CA certificate (DER, or PEM with one or more certificates) for an `https://` KDC
    /// proxy, besides the system's roots. Used by the network client, not the context.
    pub kdc_proxy_ca_certificate: Option<Vec<u8>>,
    /// Trust only `kdc_proxy_ca_certificate` for an `https://` KDC proxy, not the system's trusted roots.
    pub kdc_proxy_exclude_system_roots: bool,
    /// The security library.
    pub backend: SspiBackend,
    /// The user of Windows to log in as, instead of `principal` and `password`, which must then be empty.
    pub current_user: Option<CurrentUser>,
    /// Lets the server act as the user on other machines, if the domain allows it
    /// ([`KerberosContext::is_delegated`]). sspi-rs cannot: an error with it. Only for servers to trust with the
    /// user's identity.
    pub delegate: bool,
}

impl KerberosSettings {
    /// An account with its password, for the service `host/<service_host>`.
    pub fn new(
        principal: impl Into<String>,
        password: impl Into<Zeroizing<String>>,
        service_host: impl Into<String>,
    ) -> Self {
        Self {
            principal: principal.into(),
            password: password.into(),
            service_host: service_host.into(),
            kdc_url: None,
            client_computer_name: "ironssh".to_owned(),
            kdc_proxy_ca_certificate: None,
            kdc_proxy_exclude_system_roots: false,
            backend: SspiBackend::default(),
            current_user: None,
            delegate: false,
        }
    }

    /// The user that the calling thread runs as, without a password, for the service `host/<service_host>`. The
    /// settings and their clones keep that user. An error on other systems than Windows.
    pub fn current_user(service_host: impl Into<String>) -> ConnectorResult<Self> {
        Ok(Self {
            current_user: Some(CurrentUser::capture()?),
            ..Self::new("", String::new(), service_host)
        })
    }

    /// The library that these settings are for, [`SspiBackend::Portable`] or [`SspiBackend::System`], or why it
    /// cannot do what they ask. Never the other library instead.
    pub fn checked_backend(&self) -> ConnectorResult<SspiBackend> {
        if self.current_user.is_some() {
            if !self.principal.is_empty() || !self.password.is_empty() {
                return Err(refused("the current user of Windows and an account were both given"));
            }
            if self.backend == SspiBackend::Portable {
                return Err(refused(
                    "sspi-rs cannot authenticate as the current user: choose auto or system",
                ));
            }
        } else if self.principal.is_empty() || self.principal.ends_with('\\') || self.principal.starts_with('@') {
            return Err(refused("no user name for Kerberos"));
        }
        if self.backend == SspiBackend::System || self.current_user.is_some() {
            if !cfg!(windows) {
                return Err(refused("only Windows has its SSPI: choose sspi-rs"));
            }
            if self.kdc_url.is_some() {
                return Err(refused(
                    "the SSPI of Windows finds the KDC itself: do not give its URL, or choose sspi-rs",
                ));
            }
            return Ok(SspiBackend::System);
        }
        if self.delegate {
            return Err(refused("sspi-rs cannot delegate the user's identity: choose system"));
        }
        Ok(SspiBackend::Portable)
    }
}

/// The scheme, host and port of `url`, to show in errors and logs: the path of a Devolutions Gateway KDC proxy
/// (`https://gateway/jet/KdcProxy/{token}`) holds a token, and a URL may hold a password.
pub fn url_origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if scheme.is_empty() {
        host.to_owned()
    } else {
        format!("{scheme}://{host}")
    }
}

impl core::fmt::Debug for KerberosSettings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosSettings")
            .field("principal", &self.principal)
            .field("password", &"<redacted>")
            .field("service_host", &self.service_host)
            .field("kdc_url", &self.kdc_url.as_deref().map(url_origin))
            .field("client_computer_name", &self.client_computer_name)
            .field(
                "kdc_proxy_ca_certificate",
                &self.kdc_proxy_ca_certificate.as_ref().map(Vec::len),
            )
            .field("kdc_proxy_exclude_system_roots", &self.kdc_proxy_exclude_system_roots)
            .field("backend", &self.backend)
            .field("current_user", &self.current_user)
            .field("delegate", &self.delegate)
            .finish()
    }
}

/// The client side of a Kerberos GSS-API context.
pub struct KerberosContext {
    library: Library,
    target: String,
    complete: bool,
}

enum Library {
    Portable(Portable),
    #[cfg(windows)]
    System(system_sspi::Context),
}

/// A context of sspi-rs.
struct Portable {
    provider: Box<Kerberos>,
    handle: <Kerberos as SspiImpl>::CredentialsHandle,
}

impl core::fmt::Debug for KerberosContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosContext")
            .field("target", &self.target)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl KerberosContext {
    /// Picks the library ([`KerberosSettings::checked_backend`]) and acquires the credentials: Windows may block
    /// there too, while another login of the same account begins.
    pub fn new(settings: &KerberosSettings) -> ConnectorResult<Self> {
        let backend = settings.checked_backend()?;
        let target = format!("host/{}", settings.service_host);
        let library = match backend {
            #[cfg(windows)]
            SspiBackend::System => Library::System(system_context(settings, &target)?),
            _ => Library::Portable(Portable::new(settings)?),
        };
        Ok(Self {
            library,
            target,
            complete: false,
        })
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Whether this context is of Windows' SSPI, which blocks in [`step_async`](Self::step_async) too: run its steps
    /// where blocking is allowed.
    pub fn is_blocking(&self) -> bool {
        match &self.library {
            Library::Portable(_) => false,
            #[cfg(windows)]
            Library::System(_) => true,
        }
    }

    /// Whether the server got what it needs to act as the user ([`KerberosSettings::delegate`]), once the context is
    /// complete. The domain decides: a login succeeds without it.
    pub fn is_delegated(&self) -> bool {
        match &self.library {
            Library::Portable(_) => false,
            #[cfg(windows)]
            Library::System(context) => self.complete && context.attributes().delegation,
        }
    }

    /// Runs one `GSS_Init_sec_context` step with the server's token (none for the first step) and returns the
    /// token for the server, which may be empty. Blocks while talking to the KDC, over TCP or UDP only
    /// ([`KdcClient`]); see [`step_with`](Self::step_with) for KDC proxies.
    pub fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<Vec<u8>> {
        self.step_with(server_token, &KdcClient)
    }

    /// [`step`](Self::step) with the network client that carries the KDC exchanges (sspi-rs calls it
    /// synchronously, from this thread; Windows does not use it).
    pub fn step_with(&mut self, server_token: Option<&[u8]>, network: &dyn NetworkClient) -> ConnectorResult<Vec<u8>> {
        let step = match &mut self.library {
            Library::Portable(context) => context.step_with(&self.target, server_token, network),
            #[cfg(windows)]
            Library::System(context) => system_step(context, server_token),
        };
        self.finish_step(step)
    }

    /// [`step`](Self::step) with the KDC exchanges sent through `network`, without blocking, except with Windows'
    /// SSPI ([`is_blocking`](Self::is_blocking)), which does not use `network`.
    pub async fn step_async(
        &mut self,
        server_token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<Vec<u8>> {
        let step = match &mut self.library {
            Library::Portable(context) => context.step_async(&self.target, server_token, network).await,
            #[cfg(windows)]
            Library::System(context) => system_step(context, server_token),
        };
        self.finish_step(step)
    }

    fn finish_step(&mut self, step: ConnectorResult<(Vec<u8>, bool)>) -> ConnectorResult<Vec<u8>> {
        let (token, complete) = step?;
        self.complete = complete;
        Ok(token)
    }

    /// `GSS_GetMIC`: a MIC token over `data` ([RFC 4121] section 4.2.6.1), once the context is complete.
    ///
    /// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.6.1
    pub fn get_mic(&mut self, data: &[u8]) -> ConnectorResult<Vec<u8>> {
        if !self.complete {
            return Err(ConnectorError::InvalidState {
                reason: "the Kerberos context is not complete",
            });
        }
        match &mut self.library {
            Library::Portable(context) => context.get_mic(data),
            #[cfg(windows)]
            Library::System(context) => system_mic(context, data),
        }
    }
}

#[cfg(windows)]
fn system_context(settings: &KerberosSettings, target: &str) -> ConnectorResult<system_sspi::Context> {
    use system_sspi::{Context, Identity, Options, Package, Protection};

    let identity = match &settings.current_user {
        Some(user) => Identity::User(&user.0),
        None => Identity::account(&settings.principal, None, &settings.password),
    };
    let options = Options::new(Protection::Integrity).with_delegation(settings.delegate);
    Context::new(identity, Package::Kerberos, target, options).map_err(system_error)
}

#[cfg(windows)]
fn system_step(context: &mut system_sspi::Context, server_token: Option<&[u8]>) -> ConnectorResult<(Vec<u8>, bool)> {
    let step = context.step(server_token).map_err(system_error)?;
    Ok((step.token, step.complete))
}

/// The MIC token of Windows: `MakeSignature` is its `GSS_GetMIC`.
#[cfg(windows)]
fn system_mic(context: &mut system_sspi::Context, data: &[u8]) -> ConnectorResult<Vec<u8>> {
    use system_sspi::Buffer;

    let mut data = data.to_vec();
    let mut token = vec![0; context.sizes().map_err(system_error)?.signature];
    let lengths = context
        .sign(&mut [Buffer::Data(&mut data), Buffer::Token(&mut token)])
        .map_err(system_error)?;
    token.truncate(lengths.token);
    Ok(token)
}

impl Portable {
    fn new(settings: &KerberosSettings) -> ConnectorResult<Self> {
        let username = match settings.principal.split_once('\\') {
            Some((domain, user)) => Username::new_down_level_logon_name(user, domain),
            None => Username::parse(&settings.principal),
        }
        .map_err(|e| ConnectorError::Gssapi {
            reason: format!("invalid principal `{}`: {e}", settings.principal),
        })?;
        let identity = sspi::Credentials::AuthIdentity(AuthIdentity {
            username,
            password: settings.password.as_str().to_owned().into(),
        });
        let config = match &settings.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, settings.client_computer_name.clone()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), settings.client_computer_name.clone()),
        };
        let mut provider = Box::new(Kerberos::new_client_from_config(config).map_err(sspi_error)?);
        let handle = provider
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&identity)
            .execute(&mut *provider)
            .map_err(sspi_error)?
            .credentials_handle;
        Ok(Self { provider, handle })
    }

    /// The token for the server, and whether the context is complete.
    fn step_with(
        &mut self,
        target: &str,
        server_token: Option<&[u8]>,
        network: &dyn NetworkClient,
    ) -> ConnectorResult<(Vec<u8>, bool)> {
        let mut input = Vec::with_capacity(1);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        // Mutual authentication: the server proves itself with an AP-REP. Integrity: the MIC.
        let provider = &mut *self.provider;
        let mut builder = provider
            .initialize_security_context()
            .with_credentials_handle(&mut self.handle)
            .with_context_requirements(CONTEXT_FLAGS)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = provider
            .initialize_security_context_impl(&mut builder)
            .map_err(sspi_error)?
            .resolve_with_client(network)
            .map_err(sspi_error)?
            .status;
        Self::finish_step(status, output)
    }

    async fn step_async(
        &mut self,
        target: &str,
        server_token: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<(Vec<u8>, bool)> {
        let mut input = Vec::with_capacity(1);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let provider = &mut *self.provider;
            let mut builder = provider
                .initialize_security_context()
                .with_credentials_handle(&mut self.handle)
                .with_context_requirements(CONTEXT_FLAGS)
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(target)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = provider
                .initialize_security_context_impl(&mut builder)
                .map_err(sspi_error)?;
            let mut state = generator.start();
            loop {
                match state {
                    GeneratorState::Suspended(request) => {
                        let reply = network.send(&request).await;
                        state = generator.resume(reply);
                    }
                    GeneratorState::Completed(result) => break result.map_err(sspi_error)?.status,
                }
            }
        };
        Self::finish_step(status, output)
    }

    fn finish_step(status: SecurityStatus, output: [SecurityBuffer; 1]) -> ConnectorResult<(Vec<u8>, bool)> {
        let complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => {
                return Err(ConnectorError::Gssapi {
                    reason: format!("unexpected SSPI status {other:?}"),
                });
            }
        };
        let [output] = output;
        Ok((output.buffer, complete))
    }

    /// sspi-rs has no `GSS_GetMIC`.
    fn get_mic(&mut self, data: &[u8]) -> ConnectorResult<Vec<u8>> {
        let keys = self.provider.query_context_session_key().map_err(sspi_error)?;
        let sequence_number = u64::from(self.provider.next_seq_number());
        // Initiator flags: sent by the initiator, with the acceptor's subkey (sspi-rs always takes the subkey of
        // the AP-REP for per-message tokens).
        let mut token = MicToken::with_initiator_flags().with_seq_number(sequence_number);
        let checksum = initiator_mic_checksum(keys.session_key.expose_secret(), data, &token)?;
        token.set_checksum(checksum);
        let mut encoded = Vec::new();
        token
            .encode(&mut encoded)
            .map_err(|e| ConnectorError::Gssapi { reason: e.to_string() })?;
        Ok(encoded)
    }
}

/// The checksum of an initiator's MIC token over `data` ([RFC 4121] section 4.2.6.1): over the data, then the
/// token header, with the context's (sub)session key.
///
/// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.6.1
fn initiator_mic_checksum(key: &[u8], data: &[u8], token: &MicToken) -> ConnectorResult<Vec<u8>> {
    // sspi-rs does not say which enctype the key is for; Active Directory uses the AES ones.
    let checksum_suite = match key.len() {
        32 => ChecksumSuite::HmacSha196Aes256,
        16 => ChecksumSuite::HmacSha196Aes128,
        n => {
            return Err(ConnectorError::Gssapi {
                reason: format!("unsupported Kerberos session key length {n}"),
            });
        }
    };
    let mut checksummed = Vec::with_capacity(data.len() + 16);
    checksummed.extend_from_slice(data);
    checksummed.extend_from_slice(&token.header());
    checksum_suite
        .hasher()
        .checksum(key, KG_USAGE_INITIATOR_SIGN, &checksummed)
        .map_err(|e| ConnectorError::Gssapi { reason: e.to_string() })
}

/// The long-term AES256 key of a principal from its password and salt (RFC 3962), as a keytab would hold it.
/// Active Directory salts a user account's keys with the realm in upper case followed by the account name
/// (`AD.EXAMPLE.COMuser`), and a computer account's with the realm, `host`, and the lower-case host name
/// without its trailing `$` and with the realm (`AD.EXAMPLE.COMhostpc.ad.example.com`).
pub fn kerberos_key_from_password(password: &str, salt: &str) -> ConnectorResult<Zeroizing<Vec<u8>>> {
    CipherSuite::Aes256CtsHmacSha196
        .cipher()
        .generate_key_from_password(password.as_bytes(), salt.as_bytes())
        .map(Zeroizing::new)
        .map_err(|e| ConnectorError::Gssapi { reason: e.to_string() })
}

/// What a Kerberos acceptor (the server side of `gssapi-with-mic`) accepts. `Debug` hides the key. Clones share
/// one replay cache, so give every connection of a service a clone of the same settings.
#[derive(Clone)]
pub struct KerberosAcceptorSettings {
    service_host: String,
    key: Zeroizing<Vec<u8>>,
    max_time_skew: Duration,
    authenticators: Arc<Mutex<AuthenticatorsCache>>,
}

impl KerberosAcceptorSettings {
    /// Tickets for `host/<service_host>` are accepted; `key` is the long-term key of that service principal
    /// (AES256 or AES128, the type the KDC encrypts its tickets with), from a keytab or
    /// [`kerberos_key_from_password`]. The clock difference allowed with the client is 5 minutes.
    pub fn new(service_host: impl Into<String>, key: Zeroizing<Vec<u8>>) -> Self {
        Self {
            service_host: service_host.into(),
            key,
            max_time_skew: Duration::from_secs(5 * 60),
            authenticators: Arc::default(),
        }
    }

    /// Another allowed clock difference with the client.
    #[must_use]
    pub fn with_max_time_skew(mut self, max_time_skew: Duration) -> Self {
        self.max_time_skew = max_time_skew;
        self
    }

    pub fn service_host(&self) -> &str {
        &self.service_host
    }
}

impl core::fmt::Debug for KerberosAcceptorSettings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosAcceptorSettings")
            .field("service_host", &self.service_host)
            .field("key", &"<redacted>")
            .field("max_time_skew", &self.max_time_skew)
            .finish_non_exhaustive()
    }
}

/// The acceptor side of a Kerberos GSS-API context: it checks the client's AP-REQ with the service key, answers
/// with an AP-REP (mutual authentication), and verifies the client's MIC. It needs no KDC.
pub struct KerberosAcceptor {
    provider: Box<Kerberos>,
    handle: <Kerberos as SspiImpl>::CredentialsHandle,
    complete: bool,
}

impl core::fmt::Debug for KerberosAcceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosAcceptor")
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl KerberosAcceptor {
    pub fn new(settings: &KerberosAcceptorSettings) -> ConnectorResult<Self> {
        let properties = ServerProperties::new(
            &["host", &settings.service_host],
            None,
            settings.max_time_skew,
            Some(SecretSlice::from(settings.key.to_vec())),
            Arc::clone(&settings.authenticators),
        )
        .map_err(sspi_error)?;
        let config = KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), settings.service_host.clone());
        let provider = Box::new(Kerberos::new_server_from_config(config, properties).map_err(sspi_error)?);
        Ok(Self {
            provider,
            handle: None,
            complete: false,
        })
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Runs one `GSS_Accept_sec_context` step with the client's token and returns the token for the client (the
    /// AP-REP), which may be empty.
    pub fn step(&mut self, client_token: &[u8]) -> ConnectorResult<Vec<u8>> {
        if self.complete {
            return Err(ConnectorError::InvalidState {
                reason: "the Kerberos context is already complete",
            });
        }
        let mut input = [SecurityBuffer::new(client_token.to_vec(), BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let provider = &mut *self.provider;
        let builder = provider
            .accept_security_context()
            .with_credentials_handle(&mut self.handle)
            .with_context_requirements(ServerRequestFlags::MUTUAL_AUTH | ServerRequestFlags::INTEGRITY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        let mut generator = SspiImpl::accept_security_context_impl(provider, builder).map_err(sspi_error)?;
        let status = match generator.start() {
            GeneratorState::Completed(result) => result.map_err(sspi_error)?.status,
            // Only Kerberos user-to-user, which this acceptor has no credentials for, reaches the KDC.
            GeneratorState::Suspended(_) => {
                return Err(ConnectorError::Gssapi {
                    reason: "the client asked for Kerberos user-to-user, which is not supported".to_owned(),
                });
            }
        };
        drop(generator);
        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => {
                return Err(ConnectorError::Gssapi {
                    reason: format!("unexpected SSPI status {other:?}"),
                });
            }
        };
        let [output] = output;
        Ok(output.buffer)
    }

    /// The client's principal (`user@REALM`, every component kept), once the context is complete. A `/`, `@` or `\` within a
    /// name has a backslash before it (RFC 1964 section 2.1.1), so what follows the last `@` is always the realm.
    pub fn client_principal(&self) -> Option<String> {
        self.provider.client_principal().map(ToString::to_string)
    }

    /// `GSS_VerifyMIC`: checks the client's MIC token over `data`, once the context is complete.
    pub fn verify_mic(&self, data: &[u8], mic: &[u8]) -> ConnectorResult<()> {
        if !self.complete {
            return Err(ConnectorError::InvalidState {
                reason: "the Kerberos context is not complete",
            });
        }
        let bad = |reason: &str| ConnectorError::Gssapi {
            reason: format!("invalid MIC: {reason}"),
        };
        let token = MicToken::decode(mic).map_err(|e| bad(&e.to_string()))?;
        // Sent by the initiator (bit 0 clear), protected with the acceptor's subkey (bit 2) of our AP-REP.
        if token.flags & 0x01 != 0 || token.flags & 0x04 == 0 {
            return Err(bad("unexpected flags"));
        }
        let keys = self.provider.query_context_session_key().map_err(sspi_error)?;
        let expected = initiator_mic_checksum(keys.session_key.expose_secret(), data, &token)?;
        if !constant_time_eq(&expected, &token.checksum) {
            return Err(bad("wrong checksum"));
        }
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A blocking KDC client over TCP or UDP with `std::net` (10 s timeouts). It refuses `http://` and `https://`
/// (KDC proxy) requests: a network client that makes them can hand the others to this one.
#[derive(Debug, Clone, Copy, Default)]
pub struct KdcClient;

fn kdc_error(e: impl core::fmt::Display) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, format!("KDC: {e}"))
}

impl KdcClient {
    fn address(request: &NetworkRequest) -> sspi::Result<String> {
        let host = request.url.host_str().ok_or_else(|| kdc_error("URL without a host"))?;
        Ok(format!("{host}:{}", request.url.port().unwrap_or(DEFAULT_KDC_PORT)))
    }

    /// Tries the addresses of the KDC's host in order: a name may have an IPv6 address the KDC does not answer
    /// on (or this network does not route) before its IPv4 one.
    fn first_that_works<T>(
        request: &NetworkRequest,
        mut attempt: impl FnMut(SocketAddr) -> std::io::Result<T>,
    ) -> sspi::Result<T> {
        let mut last = kdc_error("host did not resolve");
        for addr in Self::address(request)?.to_socket_addrs().map_err(kdc_error)? {
            match attempt(addr) {
                Ok(value) => return Ok(value),
                Err(e) => last = kdc_error(e),
            }
        }
        Err(last)
    }

    fn send_tcp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let mut stream = Self::first_that_works(request, |addr| TcpStream::connect_timeout(&addr, KDC_TIMEOUT))?;
        stream.set_read_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        stream.set_write_timeout(Some(KDC_TIMEOUT)).map_err(kdc_error)?;
        // The request already starts with its 4-byte length, and sspi-rs expects the reply with its own.
        stream.write_all(&request.data).map_err(kdc_error)?;
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(kdc_error)?;
        let body_len = usize::try_from(u32::from_be_bytes(len)).map_err(kdc_error)?;
        if body_len > 1024 * 1024 {
            return Err(kdc_error("reply too long"));
        }
        let mut reply = vec![0u8; 4 + body_len];
        reply[..4].copy_from_slice(&len);
        stream.read_exact(&mut reply[4..]).map_err(kdc_error)?;
        Ok(reply)
    }

    fn send_udp(request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let mut buf = vec![0u8; 0xffff];
        let n = Self::first_that_works(request, |addr| {
            let any: IpAddr = if addr.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            };
            let socket = UdpSocket::bind((any, 0))?;
            // Connected: only the KDC's datagrams are received.
            socket.connect(addr)?;
            socket.set_read_timeout(Some(KDC_TIMEOUT))?;
            socket.send(&request.data)?;
            socket.recv(&mut buf)
        })?;
        let mut reply = Vec::with_capacity(n + 4);
        reply.extend_from_slice(&u32::try_from(n).map_err(kdc_error)?.to_be_bytes());
        reply.extend_from_slice(&buf[..n]);
        Ok(reply)
    }
}

impl NetworkClient for KdcClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        match request.protocol {
            NetworkProtocol::Tcp => Self::send_tcp(request),
            NetworkProtocol::Udp => Self::send_udp(request),
            NetworkProtocol::Http | NetworkProtocol::Https => Err(kdc_error(
                "this network client does not reach KDC proxies; use a tcp:// or udp:// KDC URL",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> KerberosSettings {
        KerberosSettings::new("alice@EXAMPLE.TEST", "password".to_owned(), "ssh.example.test")
    }

    #[test]
    fn the_names_of_the_libraries() {
        for (name, backend) in [
            ("auto", SspiBackend::Auto),
            ("sspi-rs", SspiBackend::Portable),
            ("System", SspiBackend::System),
        ] {
            assert_eq!(name.parse::<SspiBackend>().unwrap(), backend);
        }
        let error = "gssapi".parse::<SspiBackend>().unwrap_err().to_string();
        assert!(error.contains("one of auto, sspi-rs, system, not gssapi"), "{error}");
    }

    fn with(backend: SspiBackend, settings: KerberosSettings) -> Result<SspiBackend, String> {
        let settings = KerberosSettings { backend, ..settings };
        let checked = settings.checked_backend();
        if let Err(error) = &checked {
            assert_eq!(&KerberosContext::new(&settings).unwrap_err(), error);
        }
        checked.map_err(|e| e.to_string())
    }

    #[test]
    fn the_library_of_an_account() {
        use SspiBackend::{Auto, Portable, System};

        let kdc = || KerberosSettings {
            kdc_url: Some("tcp://kdc.example.test:88".to_owned()),
            ..alice()
        };
        let delegate = || KerberosSettings {
            delegate: true,
            ..alice()
        };
        for backend in [Auto, Portable] {
            assert_eq!(with(backend, alice()).unwrap(), Portable);
            assert_eq!(with(backend, kdc()).unwrap(), Portable);
            assert!(with(backend, delegate()).unwrap_err().contains("cannot delegate"));
        }
        if cfg!(windows) {
            assert_eq!(with(System, alice()).unwrap(), System);
            assert_eq!(with(System, delegate()).unwrap(), System);
            assert!(with(System, kdc()).unwrap_err().contains("finds the KDC itself"));
        } else {
            assert!(with(System, alice()).unwrap_err().contains("only Windows has its SSPI"));
        }
        // Never the current user because the name is missing.
        for principal in ["", "DOMAIN\\", "@EXAMPLE.TEST"] {
            for backend in [Auto, Portable, System] {
                let nobody = KerberosSettings {
                    principal: principal.to_owned(),
                    ..alice()
                };
                assert!(
                    with(backend, nobody).unwrap_err().contains("no user name"),
                    "{principal}"
                );
            }
        }
    }

    #[test]
    fn the_library_of_the_current_user() {
        use SspiBackend::{Auto, Portable, System};

        let settings = match KerberosSettings::current_user("ssh.example.test") {
            Ok(settings) if cfg!(windows) => settings,
            other => {
                let error = other.expect_err("only Windows has a current user").to_string();
                assert!(!cfg!(windows) && error.contains("only Windows"), "{error}");
                return;
            }
        };
        for backend in [Auto, System] {
            assert_eq!(with(backend, settings.clone()).unwrap(), System);
            let kdc = KerberosSettings {
                kdc_url: Some("tcp://kdc.example.test:88".to_owned()),
                ..settings.clone()
            };
            assert!(with(backend, kdc).unwrap_err().contains("finds the KDC itself"));
        }
        let error = with(Portable, settings.clone()).unwrap_err();
        assert!(error.contains("cannot authenticate as the current user"), "{error}");
        // An account beside it.
        for (principal, password) in [("alice@EXAMPLE.TEST", ""), ("", "password")] {
            let both = KerberosSettings {
                principal: principal.to_owned(),
                password: password.to_owned().into(),
                ..settings.clone()
            };
            assert!(with(Auto, both).unwrap_err().contains("both given"));
        }
    }

    #[test]
    fn mic_needs_a_complete_context() {
        let mut context = KerberosContext::new(&KerberosSettings {
            kdc_url: Some("tcp://127.0.0.1:1".to_owned()),
            ..alice()
        })
        .unwrap();
        assert!(context.get_mic(b"data").is_err());
        // No KDC there: the first step fails rather than hanging.
        assert!(context.step(None).is_err());
        assert!(!format!("{context:?}").contains("password"));
    }

    #[test]
    fn mic_token_layout() {
        // The RFC 4121 MIC token of an initiator using the acceptor's subkey: TOK_ID 04 04, flags 04, five
        // filler bytes, the sequence number, then the 12-byte checksum.
        let mut token = MicToken::with_initiator_flags().with_seq_number(0x0102_0304);
        token.set_checksum(vec![0xcc; 12]);
        let mut encoded = Vec::new();
        token.encode(&mut encoded).unwrap();
        assert_eq!(
            encoded[..16],
            [4, 4, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1, 2, 3, 4]
        );
        assert_eq!(encoded.len(), 28);
    }

    /// Round 6 bug: the token in the path of a gateway's KDC proxy URL was in the settings' `Debug`.
    #[test]
    fn debug_hides_the_kdc_proxy_token() {
        let settings = KerberosSettings {
            kdc_url: Some("https://gateway.test:7171/jet/KdcProxy/s3cr3t-token".to_owned()),
            ..alice()
        };
        let shown = format!("{settings:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("https://gateway.test:7171"), "{shown}");
    }

    fn kdc_request(url: &str, protocol: NetworkProtocol) -> NetworkRequest {
        NetworkRequest {
            protocol,
            url: url.parse().unwrap(),
            data: vec![0, 0, 0, 2, 1, 2],
        }
    }

    /// Round 6 bug: UDP to an IPv6 KDC was sent from an IPv4 socket, which cannot.
    #[test]
    fn udp_to_an_ipv6_kdc() {
        let Ok(kdc) = UdpSocket::bind("[::1]:0") else {
            return; // No IPv6 here.
        };
        let port = kdc.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            kdc.set_read_timeout(Some(KDC_TIMEOUT)).unwrap();
            let mut buf = [0u8; 16];
            let (_, client) = kdc.recv_from(&mut buf).unwrap();
            kdc.send_to(b"ok", client).unwrap();
        });
        let reply = KdcClient.send(&kdc_request(&format!("udp://[::1]:{port}"), NetworkProtocol::Udp));
        assert_eq!(reply.unwrap(), [0, 0, 0, 2, b'o', b'k']);
        server.join().unwrap();
    }

    /// Round 6 bug: only the first address of the KDC's name was tried.
    #[test]
    fn every_address_of_the_kdc_is_tried() {
        // `localhost` is usually ::1 then 127.0.0.1, or the other way round: listen on the last one only.
        let addresses: Vec<_> = ("localhost", 0).to_socket_addrs().unwrap().collect();
        let last = addresses.last().unwrap();
        let Ok(kdc) = std::net::TcpListener::bind((last.ip(), 0)) else {
            return;
        };
        let port = kdc.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = kdc.accept().unwrap();
            stream.read_exact(&mut [0u8; 6]).unwrap();
            stream.write_all(&[0, 0, 0, 1, 9]).unwrap();
        });
        let reply = KdcClient.send(&kdc_request(&format!("tcp://localhost:{port}"), NetworkProtocol::Tcp));
        assert_eq!(reply.unwrap(), [0, 0, 0, 1, 9]);
        server.join().unwrap();
    }
}
