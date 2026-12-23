#![doc = include_str!("../README.md")]

mod auth;
mod base64;
pub mod compat;
mod credssp;
#[cfg(feature = "dcom")]
pub mod dcom;
mod http;
pub mod jet;
#[cfg(feature = "dcom")]
pub mod jmux;
pub mod kdc_proxy;
pub mod repository;
pub mod responder;
mod robust;
mod wql;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub use credssp::CredSspService;
#[cfg(feature = "dcom")]
pub use dcom::{WmiDcomServer, wmi_dcom_server};
pub use ironwmi_wsman as wsman;
pub use jet::JetForwarder;
#[cfg(feature = "dcom")]
pub use jmux::{JmuxForwarder, JmuxInMemory};
pub use kdc_proxy::KdcProxyServer;
pub use repository::{MethodHandler, Repository};
pub use responder::Responder;
pub use robust::RobustConnections;
/// The sspi-rs this crate authenticates with: build a [`KerberosService::from_config`] configuration with
/// these types.
pub use sspi;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A boxed future, as [`Session::respond`] returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What answers the WS-Management requests of authenticated connections: the [`Repository`] of a
/// [`WinRmServer`], or something else on top of the same HTTP and authentication layer (a proxy, say).
pub trait Service: Send + Sync + 'static {
    /// The session of a connection, once `user` has authenticated: [`ClientIdentity::name`], `DOMAIN\user`
    /// or `user` as the client gave it (NTLM, Basic), `name@REALM` (Kerberos).
    fn session(&self, user: &str) -> Box<dyn Session>;

    /// The session of a connection, once `identity` has authenticated (what the server verified: the account,
    /// its domain or realm, and how); by default [`Service::session`] with [`ClientIdentity::name`].
    fn session_for(&self, identity: &ClientIdentity) -> Box<dyn Session> {
        self.session(&identity.name())
    }
}

/// How a client proved its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthMethod {
    /// HTTP Basic: a user name and password checked against the accounts of the [`ServerConfig`].
    Basic,
    /// HTTP Digest, against the accounts of the [`ServerConfig`].
    Digest,
    /// NTLM, raw or inside SPNEGO (`Negotiate`).
    Ntlm,
    /// Kerberos, inside SPNEGO (`Negotiate`) or raw (the `Kerberos` scheme), with a [`KerberosService`].
    Kerberos,
    /// CredSSP with a [`CredSspService`]: NTLM inside TLS, then the client's delegated user name and
    /// password, checked against the accounts.
    CredSsp,
    /// CredSSP with a [`CredSspService`] and a [`KerberosService`]: Kerberos inside TLS, the client principal
    /// authorized against the accounts (its delegated credentials are not checked).
    CredSspKerberos,
}

/// The identity an authenticated client proved, as a proxy needs it to choose the credentials it then
/// authenticates to the server with (credential injection).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientIdentity {
    /// The account: a [`User::username`] of the [`ServerConfig`] for NTLM, Basic and CredSSP, the client
    /// principal's name (its components joined by `/`) for Kerberos and CredSSP with Kerberos.
    pub user: String,
    /// The domain the client gave (NTLM, Basic: the [`ServerConfig::domain`], `None` when it gave none), or the
    /// realm of the Kerberos ticket.
    pub domain: Option<String>,
    pub method: AuthMethod,
}

impl ClientIdentity {
    /// `DOMAIN\user` (NTLM, Basic with a domain), `user` (without one), `user@REALM` (Kerberos).
    pub fn name(&self) -> String {
        match (&self.domain, self.method) {
            (Some(realm), AuthMethod::Kerberos | AuthMethod::CredSspKerberos) => format!("{}@{realm}", self.user),
            (Some(domain), _) => format!("{domain}\\{}", self.user),
            (None, _) => self.user.clone(),
        }
    }
}

impl core::fmt::Display for ClientIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.name())
    }
}

/// The requests of one authenticated connection.
pub trait Session: Send {
    /// The SOAP envelope answering `envelope` (a fault is answered with HTTP status 500).
    ///
    /// Dropped when the client leaves, except for a request of [`ServerConfig::robust`]: that one goes on, and the session is
    /// dropped once it is answered. The envelope has no `OperationID` or `SequenceId`: the server sees to them.
    fn respond<'a>(&'a mut self, envelope: &'a str) -> BoxFuture<'a, String>;
}

/// The [`Service`] of a [`WinRmServer`]: requests answered from a [`Repository`]. For
/// [`serve_connection`] on a stream the caller accepted.
#[derive(Clone)]
pub struct RepositoryService(Arc<Mutex<Repository>>);

impl core::fmt::Debug for RepositoryService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RepositoryService").finish_non_exhaustive()
    }
}

impl RepositoryService {
    pub fn new(repository: Repository) -> Self {
        Self(Arc::new(Mutex::new(repository)))
    }

    /// Over a repository shared with the caller (to change while clients are connected).
    pub fn shared(repository: Arc<Mutex<Repository>>) -> Self {
        Self(repository)
    }
}

impl Service for RepositoryService {
    fn session(&self, _user: &str) -> Box<dyn Session> {
        Box::new(Responder::new(Arc::clone(&self.0)))
    }
}

impl Session for Responder {
    fn respond<'a>(&'a mut self, envelope: &'a str) -> BoxFuture<'a, String> {
        Box::pin(Responder::respond_waiting(self, envelope))
    }
}

/// An account the server accepts (NTLM).
#[derive(Debug, Clone)]
pub struct User {
    pub username: String,
    pub password: String,
}

/// The identity and the accounts of the server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The NetBIOS name the NTLM challenge carries.
    pub computer_name: String,
    /// The NetBIOS domain users may give (they may also give none), and the one an account may have for Kerberos.
    pub domain: String,
    pub users: Vec<User>,
    /// Closes a connection that stays idle this long, or takes this long to send a request: by default
    /// [`DEFAULT_IDLE_TIMEOUT`], HTTP.sys's connection idle timer that WinRM runs behind, so that a client
    /// cannot hold a connection (and its buffers) open without sending anything. So it does when the client takes
    /// this long to read 64 KiB of an answer. Never when `None`.
    pub idle_timeout: Option<std::time::Duration>,
    /// Answers this many WS-Management requests per connection, the last one with `Connection: close`, then
    /// closes it; no limit when `None`.
    pub requests_per_connection: Option<usize>,
    /// Accepts Kerberos tickets for this service (SPNEGO offering Kerberos, or the `Kerberos` scheme); the
    /// client principal must be one of `users` (by name; passwords are not used). NTLM only when `None`.
    pub kerberos: Option<KerberosService>,
    /// Over HTTPS, refuses an NTLM authentication that carries no channel binding (`MsvAvChannelBindings`
    /// absent or zero), as Windows does with Extended Protection required (WinRM `CbtHardeningLevel` Strict).
    /// A Kerberos AP-REQ is refused likewise when its authenticator carries no `Bnd`, or when the server cannot
    /// read it (a user-to-user ticket, encrypted with a session key the server does not hold). A wrong binding
    /// is refused either way, for NTLM and for Kerberos.
    pub require_channel_binding: bool,
    /// Accepts HTTP Basic authentication against `users` (off by default, as in WinRM), over HTTPS, and over
    /// HTTP only with `allow_unencrypted`. Each request carries the credentials, so a connection may change
    /// user (a new session).
    pub allow_basic: bool,
    /// Accepts HTTP Digest authentication against `users` (off by default; WinRM never does, Intel AMT does), over HTTPS, and
    /// over HTTP only with `allow_unencrypted`.
    pub allow_digest: bool,
    /// Accepts unencrypted SOAP messages over HTTP (WinRM's `AllowUnencrypted`): only after Basic, as NTLM and
    /// Kerberos always encrypt over HTTP. Off by default.
    pub allow_unencrypted: bool,
    /// Accepts CredSSP (the `CredSSP` scheme) in a TLS session with this certificate; off when `None`, as in
    /// WinRM. The client's delegated credentials must be those of one of `users`.
    pub credssp: Option<CredSspService>,
    /// Has the requests whose client gives them an `OperationID`, as Windows' does, go on when their connection is lost, and
    /// keeps the answers for that client. When `None`, the default, a request ends with its connection, and clients are not
    /// told otherwise.
    pub robust: Option<RobustConnections>,
}

/// The default [`ServerConfig::idle_timeout`]: two minutes, as HTTP.sys (`TimerConnectionIdle`).
pub const DEFAULT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// A Kerberos service principal and its long-term key, with which the server decrypts the service tickets
/// that clients present: what a domain account with the SPN, or a synthetic KDC, issues tickets with.
#[derive(Clone)]
pub struct KerberosService {
    pub(crate) source: KerberosSource,
    /// Reaches the KDC when the acceptor needs a ticket of its own (Kerberos user-to-user).
    pub(crate) kdc_client: Option<Arc<dyn sspi::network_client::NetworkClient>>,
    realm: Option<String>,
}

#[derive(Clone)]
pub(crate) enum KerberosSource {
    Key {
        /// The name components of the principal, without the realm: `["HTTP", "proxy.example.com"]`.
        service: Vec<String>,
        /// The long-term key of the principal for the ticket's encryption type.
        key: Vec<u8>,
        /// The largest clock difference accepted.
        max_time_skew: std::time::Duration,
        /// Authenticators already seen, shared by every connection, so that a replayed one is refused.
        cache: Arc<Mutex<sspi::kerberos::AuthenticatorsCache>>,
    },
    /// An sspi-rs server configuration made by the caller.
    Config(Box<sspi::KerberosServerConfig>),
}

impl core::fmt::Debug for KerberosService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug = f.debug_struct("KerberosService");
        match &self.source {
            KerberosSource::Key { service, .. } => debug.field("service", service),
            KerberosSource::Config(config) => debug.field("service", &config.server_properties.service_name),
        };
        debug.finish_non_exhaustive()
    }
}

impl KerberosService {
    /// The long-term keys the server decrypts service tickets with.
    pub(crate) fn service_keys(&self) -> Vec<&[u8]> {
        use secrecy::ExposeSecret as _;
        match &self.source {
            KerberosSource::Key { key, .. } => vec![key.as_slice()],
            KerberosSource::Config(config) => {
                let properties = &config.server_properties;
                properties
                    .ticket_decryption_key
                    .iter()
                    .map(|key| key.expose_secret())
                    .chain(
                        properties
                            .additional_service_keys
                            .iter()
                            .map(|(_, key)| key.expose_secret()),
                    )
                    .collect()
            }
        }
    }

    /// The realm of the service: a client of another one is a user only if the account names that realm.
    pub(crate) fn realm(&self) -> Option<&str> {
        self.realm.as_deref()
    }

    /// The realm of the service (its account's domain). Accounts without a domain, or with a NetBIOS one, are those
    /// of this realm: until it is known, only accounts with a realm (`user@REALM`) are accepted.
    #[must_use]
    pub fn with_realm(mut self, realm: &str) -> Self {
        self.realm = Some(realm.to_owned());
        self
    }

    /// The service `service` (`["HTTP", "host.example.com"]`) with the long-term key `key`. Give its realm too, with
    /// [`KerberosService::with_realm`].
    pub fn new(service: &[&str], key: Vec<u8>) -> Self {
        Self {
            source: KerberosSource::Key {
                service: service.iter().map(|s| (*s).to_owned()).collect(),
                key,
                max_time_skew: std::time::Duration::from_secs(300),
                cache: Arc::default(),
            },
            kdc_client: None,
            realm: None,
        }
    }

    /// The acceptor of an sspi-rs server configuration as it is (its service names and keys, KDC settings,
    /// authenticators cache, clock skew), such as the one Devolutions Gateway makes for a session whose
    /// client gets its tickets from the Gateway's synthetic KDC. Each connection's context starts from a
    /// clone. The client principal must still be one of the [`ServerConfig::users`]. The realm is the domain of the
    /// account of the configuration (`ServerProperties::user`); without one, see [`KerberosService::with_realm`].
    pub fn from_config(config: sspi::KerberosServerConfig) -> Self {
        let realm = match &config.server_properties.user {
            Some(sspi::CredentialsBuffers::AuthIdentity(account)) if !account.domain.is_empty() => {
                Some(account.domain.to_string())
            }
            _ => None,
        };
        Self {
            source: KerberosSource::Config(Box::new(config)),
            kdc_client: None,
            realm,
        }
    }

    /// Sends the acceptor's own requests to the KDC through `client`. Kerberos user-to-user needs them: the
    /// acceptor then gets a ticket-granting ticket for the account of its configuration
    /// (`ServerProperties::user`, so [`KerberosService::from_config`]) from the KDC URL of that configuration.
    /// sspi-rs CredSSP clients (FreeRDP's, ironposh's) always ask for user-to-user; Windows clients present a
    /// service ticket. The client is called from the connection's task and may block it.
    #[must_use]
    pub fn with_kdc_client(mut self, client: Arc<dyn sspi::network_client::NetworkClient>) -> Self {
        self.kdc_client = Some(client);
        self
    }

    /// Accepts clocks that differ by up to `skew` (5 minutes by default).
    #[must_use]
    pub fn with_max_time_skew(mut self, skew: std::time::Duration) -> Self {
        match &mut self.source {
            KerberosSource::Key { max_time_skew, .. } => *max_time_skew = skew,
            KerberosSource::Config(config) => config.server_properties.max_time_skew = skew,
        }
        self
    }

    /// The AES256-CTS-HMAC-SHA1-96 key of `password` with `salt` ([RFC 3962] 4): for an Active Directory user
    /// account, the salt is the realm in upper case followed by the account name (`EXAMPLE.COMsvc-proxy`).
    ///
    /// [RFC 3962]: https://www.rfc-editor.org/rfc/rfc3962
    pub fn aes256_key(password: &str, salt: &str) -> std::io::Result<Vec<u8>> {
        picky_krb::crypto::CipherSuite::Aes256CtsHmacSha196
            .cipher()
            .generate_key_from_password(password.as_bytes(), salt.as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))
    }
}

impl ServerConfig {
    /// A server named `TESTSERVER` in domain `TEST` with one account.
    pub fn with_user(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            computer_name: "TESTSERVER".to_owned(),
            domain: "TEST".to_owned(),
            users: vec![User {
                username: username.into(),
                password: password.into(),
            }],
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            requests_per_connection: None,
            kerberos: None,
            require_channel_binding: false,
            allow_basic: false,
            allow_digest: false,
            allow_unencrypted: false,
            credssp: None,
            robust: None,
        }
    }

    /// Requires a channel binding over HTTPS (see [`ServerConfig::require_channel_binding`]).
    #[must_use]
    pub fn requiring_channel_binding(mut self) -> Self {
        self.require_channel_binding = true;
        self
    }

    /// Also accepts Kerberos tickets for `service`.
    #[must_use]
    pub fn with_kerberos(mut self, service: KerberosService) -> Self {
        self.kerberos = Some(service);
        self
    }

    /// Has the requests of clients that ask for it outlive their connection: see [`ServerConfig::robust`].
    #[must_use]
    pub fn with_robust_connections(mut self, robust: RobustConnections) -> Self {
        self.robust = Some(robust);
        self
    }

    /// Also accepts CredSSP, with `service`'s certificate.
    #[must_use]
    pub fn with_credssp(mut self, service: CredSspService) -> Self {
        self.credssp = Some(service);
        self
    }
}

/// A WinRM server on a local port, serving a [`Repository`] over HTTP (NTLM with message encryption).
/// Stops when dropped.
#[derive(Debug)]
pub struct WinRmServer {
    address: SocketAddr,
    repository: Arc<Mutex<Repository>>,
    task: JoinHandle<()>,
}

impl WinRmServer {
    /// Listens on `127.0.0.1` on a free port.
    pub async fn start(config: ServerConfig, repository: Repository) -> std::io::Result<Self> {
        Self::bind(
            "127.0.0.1:0".parse().map_err(std::io::Error::other)?,
            config,
            repository,
        )
        .await
    }

    /// Listens on `address`.
    pub async fn bind(address: SocketAddr, config: ServerConfig, repository: Repository) -> std::io::Result<Self> {
        let repository = Arc::new(Mutex::new(repository));
        let service = Arc::new(RepositoryService(Arc::clone(&repository)));
        Self::listen(address, config, repository, service, None).await
    }

    /// Listens on `address` over HTTP with `service` answering the requests, after the same authentication
    /// and message encryption as the repository server.
    pub async fn bind_service(
        address: SocketAddr,
        config: ServerConfig,
        service: Arc<dyn Service>,
    ) -> std::io::Result<Self> {
        let repository = Arc::new(Mutex::new(Repository::default()));
        Self::listen(address, config, repository, service, None).await
    }

    /// Listens over HTTPS on `127.0.0.1` on a free port, with the certificate chain `chain` (DER, the server
    /// certificate first) and its PKCS #8 private key `key`. Authentication is bound to the certificate (NTLM
    /// channel bindings, `tls-server-end-point`); messages are not encrypted, TLS protects them.
    pub async fn start_tls(
        config: ServerConfig,
        repository: Repository,
        chain: Vec<Vec<u8>>,
        key: Vec<u8>,
    ) -> std::io::Result<Self> {
        let repository = Arc::new(Mutex::new(repository));
        let service = Arc::new(RepositoryService(Arc::clone(&repository)));
        let address = "127.0.0.1:0".parse().map_err(std::io::Error::other)?;
        Self::listen_tls(address, config, repository, service, chain, key).await
    }

    /// Listens on `address` over HTTPS (as [`WinRmServer::start_tls`]) with `service` answering the requests.
    pub async fn bind_service_tls(
        address: SocketAddr,
        config: ServerConfig,
        service: Arc<dyn Service>,
        chain: Vec<Vec<u8>>,
        key: Vec<u8>,
    ) -> std::io::Result<Self> {
        let repository = Arc::new(Mutex::new(Repository::default()));
        Self::listen_tls(address, config, repository, service, chain, key).await
    }

    async fn listen_tls(
        address: SocketAddr,
        config: ServerConfig,
        repository: Arc<Mutex<Repository>>,
        service: Arc<dyn Service>,
        chain: Vec<Vec<u8>>,
        key: Vec<u8>,
    ) -> std::io::Result<Self> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let bindings = channel_bindings(chain.first().ok_or_else(|| std::io::Error::other("empty chain"))?);
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(std::io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(std::io::Error::other)?;
        let tls = http::Tls {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
            bindings,
        };
        Self::listen(address, config, repository, service, Some(Arc::new(tls))).await
    }

    async fn listen(
        address: SocketAddr,
        config: ServerConfig,
        repository: Arc<Mutex<Repository>>,
        service: Arc<dyn Service>,
        tls: Option<Arc<http::Tls>>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let config = Arc::new(config);
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = accept(|| listener.accept()).await;
                let tls = tls.as_ref().map(Arc::clone);
                tokio::spawn(http::serve(stream, Arc::clone(&config), Arc::clone(&service), tls));
            }
        });
        Ok(Self {
            address,
            repository,
            task,
        })
    }

    /// The listening address, such as `127.0.0.1:49152`.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The repository, to change while clients are connected (add instances, raise events).
    pub fn repository(&self) -> Arc<Mutex<Repository>> {
        Arc::clone(&self.repository)
    }
}

/// The next connection. A failure is of one connection (reset before it was accepted) or passes (no file descriptor left):
/// clients could end the listener otherwise.
pub(crate) async fn accept<T, F: Future<Output = std::io::Result<T>>>(mut next: impl FnMut() -> F) -> T {
    loop {
        match next().await {
            Ok(connection) => return connection,
            Err(error) => {
                tracing::debug!(%error, "accepting a connection failed");
                // The other connections may end meanwhile, and one that fails again and again does not keep a core busy.
                tokio::time::sleep(core::time::Duration::from_millis(50)).await;
            }
        }
    }
}

impl Drop for WinRmServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serves one WinRM connection on `stream`, any Tokio byte stream: a WebSocket that Devolutions Gateway
/// hands over, a TLS stream the caller accepted, an in-memory pipe. Returns when the client closes the
/// connection (or stays idle past [`ServerConfig::idle_timeout`]).
///
/// `channel_bindings`: the `SEC_CHANNEL_BINDINGS` of the certificate when `stream` is TLS that the client
/// sees (see [`tls_channel_bindings`]); messages are then not encrypted. `None` over plain HTTP, where
/// messages are, and over a gateway's `/jet/fwd/tls`, where TLS ends at the gateway (so there is no
/// HTTPS on this side: the client must use HTTP and message encryption, which `/jet/fwd/tcp` gives).
pub async fn serve_connection<S>(
    mut stream: S,
    config: &ServerConfig,
    service: &dyn Service,
    channel_bindings: Option<&[u8]>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    http::connection(&mut stream, config, service, channel_bindings).await
}

/// The `SEC_CHANNEL_BINDINGS` that clients send for the certificate `der` over TLS, for
/// [`serve_connection`] on a TLS stream.
pub fn tls_channel_bindings(der: &[u8]) -> Vec<u8> {
    channel_bindings(der)
}

/// The `SEC_CHANNEL_BINDINGS` of `tls-server-end-point` ([RFC 5929] 4) for the certificate `der`, with the hash
/// [`ironwmi_winrm::certificate_hash`] picks from its signature algorithm.
///
/// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
fn channel_bindings(der: &[u8]) -> Vec<u8> {
    let hash = ironwmi_winrm::certificate_hash(der);
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend_from_slice(&hash);
    let mut bindings = Vec::with_capacity(32 + data.len());
    // Initiator and acceptor address types, lengths and offsets: all zero; then the application data.
    bindings.extend_from_slice(&[0; 24]);
    bindings.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    bindings.extend_from_slice(&32u32.to_le_bytes());
    bindings.extend_from_slice(&data);
    bindings
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_IDLE_TIMEOUT, ServerConfig};

    // A client that connects and sends nothing must not hold the connection forever.
    #[test]
    fn idle_connections_are_closed_by_default() {
        assert_eq!(
            ServerConfig::with_user("alice", "secret").idle_timeout,
            Some(DEFAULT_IDLE_TIMEOUT)
        );
        assert_eq!(DEFAULT_IDLE_TIMEOUT.as_secs(), 120);
    }

    // One connection that was reset before it was accepted ended the listener.
    #[tokio::test]
    async fn a_failure_does_not_end_the_listener() {
        let mut results = [
            Err(std::io::ErrorKind::ConnectionAborted.into()),
            Err(std::io::Error::other("no file descriptor left")),
            Ok(1),
        ]
        .into_iter();
        let accepted = super::accept(|| core::future::ready(results.next().unwrap())).await;
        assert_eq!(accepted, 1);
    }
}
