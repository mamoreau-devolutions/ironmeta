//! WMI over WinRM: WS-Management messages ([`ironwmi_wsman`]) over HTTP on port 5985, authenticated with NTLM
//! (`Authorization: Negotiate`) and protected with WinRM message encryption ([MS-WSMV] 2.2.9.1).

#[cfg(feature = "winrm-credssp")]
use ironmsrpc_tokio::connector::SspiBackend;
use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
use ironwmi_wsman::encryption;
use ironwmi_wsman::robust::{self, Repeatable, ResourceKind, RobustOperation};
use ironwmi_wsman::{
    AssociationFilter, AssociationKind, EnumerationPage, Instance, Reference, Request, Settings, Value, WsOption,
    request, response,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ironwmi_wmio::{CimBaseType, CimType, CimValue};
use ironwmi_wsman::response::Identity;
use ironwmi_wsman::schema::{self, ClassSchema, PropertySchema, TypedInstance};

use crate::error::{Error, Result};
use crate::http_proxy::HttpProxy;
use crate::kdc::{KdcNetwork, KdcProxyConfig};
use crate::row::{self, Home, Row, RowValue};
use crate::scope::WithContext;
#[cfg(feature = "winrm-credssp")]
use ironmsrpc_tokio::connector::sspi::credssp::NtlmDelegation;
use ironmsrpc_tokio::connector::sspi::network_client::NetworkClient;
use ironwmi_pdu::{CimStatus, WbemContext, hresult};
pub use ironwmi_winrm::context_options;
use ironwmi_winrm::digest::DigestClient;
use ironwmi_winrm::http::{Reply, ReplyReader, base64_encode};
use ironwmi_winrm::{HttpError, HttpSecurity};

/// The default WinRM HTTP port.
pub const HTTP_PORT: u16 = 5985;
/// The port of Intel AMT.
pub const AMT_HTTP_PORT: u16 = 16992;
/// The port of Intel AMT with TLS.
pub const AMT_HTTPS_PORT: u16 = 16993;
/// The default WinRM HTTPS port.
pub const HTTPS_PORT: u16 = 5986;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

type Stream = Box<dyn Io>;

/// A connection to the WinRM server that the caller opened, such as the outbound connection of a gateway (which
/// chose the target, may reach it through an agent tunnel, and audits it): the client authenticates over it as
/// over a connection of its own.
pub struct UpstreamStream {
    stream: Stream,
    /// `Some` when the caller already ran TLS with the server, with the server certificate if known.
    tls: Option<Option<Vec<u8>>>,
}

impl core::fmt::Debug for UpstreamStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UpstreamStream")
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl UpstreamStream {
    /// A byte stream to the server, at the TCP level: the client runs over it what it would over its own TCP
    /// connection (the TLS handshake of [`WinRmConnector::https`], CredSSP, or plain HTTP with message
    /// encryption).
    pub fn plain<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            stream: Box::new(stream),
            tls: None,
        }
    }

    /// A stream on which the caller already ran the TLS handshake with the server (WinRM HTTPS, port 5986): the
    /// client sends HTTPS requests without message encryption. `certificate` is the server's certificate (DER),
    /// to which the authentication is bound (channel bindings, required when the server's
    /// `CbtHardeningLevel` is `Strict`); `None` sends no channel bindings.
    pub fn tls<S>(stream: S, certificate: Option<Vec<u8>>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            stream: Box::new(stream),
            tls: Some(certificate),
        }
    }

    /// Whether the caller already ran TLS on the stream.
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }
}

/// A future of a [`Dial`].
pub type DialFuture = core::pin::Pin<Box<dyn Future<Output = std::io::Result<UpstreamStream>> + Send>>;

/// Opens the connections of a client to the server instead of a TCP connection of its own: the first, and those
/// that replace a lost connection (the server closes idle connections). Implemented by closures returning a
/// future.
pub trait Dial: Send + Sync + 'static {
    /// Opens a connection to the server.
    fn dial(&self) -> DialFuture;
}

impl<F, Fut> Dial for F
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::io::Result<UpstreamStream>> + Send + 'static,
{
    fn dial(&self) -> DialFuture {
        Box::pin(self())
    }
}

/// A WinRM client for one server and one WMI namespace, over one authenticated HTTP connection.
pub struct WinRmClient {
    stream: Stream,
    /// What the client logged in with, except with CredSSP and Digest.
    security: Option<HttpSecurity>,
    /// The TLS session of CredSSP, which then seals the messages.
    #[cfg(feature = "winrm-credssp")]
    credssp: Option<Box<crate::credssp::CredSspSession>>,
    /// HTTP Digest on each request, instead of `security`.
    digest: Option<DigestClient>,
    /// WinRM message encryption (HTTP); off over TLS.
    encrypt: bool,
    settings: Settings,
    host: String,
    namespace: String,
    batch_size: u32,
    /// Class definitions fetched for typing, by lowercase name.
    classes: HashMap<String, ClassSchema>,
    /// How to open the connection again.
    connector: Connector,
    /// The longest a request may wait for its response.
    timeout: Duration,
    /// That of the request under way.
    request_timeout: Duration,
    /// The connection must be replaced before the next request (lost, timed out, or closed by the server).
    broken: bool,
    /// The last request could not be written whole: the server never processed it.
    unsent: bool,
    /// The connection was lost once the last request was sent: the server may have processed it.
    lost: bool,
    /// When the server answered last, or else when the connection opened.
    last_used: tokio::time::Instant,
}

/// How to open (and open again) the connection of a client.
#[derive(Clone)]
struct Connector {
    server: String,
    port: u16,
    credentials: Credentials,
    transport: Transport,
    kdc_proxy: KdcProxyConfig,
    /// The service principal name, when it is not `HTTP/server`.
    spn: Option<String>,
    /// The path of the service.
    path: String,
    /// The language of the server's texts, when it is not that of [`Settings`].
    locale: Option<String>,
    /// The largest answer, when it is not that of [`Settings`].
    max_envelope_size: Option<u32>,
    /// What a TCP connection to `server:port` goes through.
    http_proxy: Option<HttpProxy>,
    /// Opens the connections instead of a TCP connection to `server:port`.
    dial: Option<std::sync::Arc<dyn Dial>>,
    /// The caller supplies the connections: never open one to `server:port` without `dial`.
    supplied: bool,
    /// HTTP Digest, for a server that is not Windows.
    digest: bool,
    /// How long a connection may be idle and still get a request.
    idle_timeout: Option<Duration>,
    /// Asks for an answer again when the connection is lost.
    robust: bool,
    /// Whether the server said that it keeps answers for a client that lost its connection: for WMI, and for shells. The
    /// clients of a connector, and of its clones, share what they learned.
    keeps_answers: std::sync::Arc<[AtomicBool; 2]>,
}

#[derive(Clone)]
enum Transport {
    Http,
    #[cfg(feature = "winrm-tls")]
    Https(std::sync::Arc<rustls::ClientConfig>),
    #[cfg(feature = "winrm-credssp")]
    CredSsp(NtlmDelegation),
}

/// How to connect a [`WinRmClient`], for the settings the `connect` functions leave at their defaults:
///
/// ```no_run
/// # async fn f(credentials: ironwmi_tokio::Credentials) -> Result<(), Box<dyn std::error::Error>> {
/// use ironwmi_tokio::{KdcProxyConfig, WinRmConnector};
///
/// let credentials = ironwmi_tokio::Credentials {
///     kdc_url: Some("https://gateway.example.com/KdcProxy".into()),
///     ..credentials
/// };
/// let ca = std::fs::read("enterprise-ca.pem")?;
/// let client = WinRmConnector::http("server.example.com", credentials)
///     .with_kdc_proxy(KdcProxyConfig {
///         ca_certificate: Some(ca),
///         ..KdcProxyConfig::default()
///     })
///     .connect("root\\cimv2")
///     .await?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct WinRmConnector(Connector);

impl core::fmt::Debug for WinRmConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WinRmConnector")
            .field("server", &self.0.server)
            .field("port", &self.0.port)
            .field("kdc_proxy", &self.0.kdc_proxy)
            .finish_non_exhaustive()
    }
}

impl WinRmConnector {
    /// HTTP with message encryption, as [`WinRmClient::connect`].
    pub fn http(host: &str, credentials: Credentials) -> Self {
        Self(Connector::new(host, HTTP_PORT, credentials, Transport::Http))
    }

    /// HTTPS, as [`WinRmClient::connect_https`].
    #[cfg(feature = "winrm-tls")]
    pub fn https(host: &str, credentials: Credentials, tls: std::sync::Arc<rustls::ClientConfig>) -> Self {
        Self(Connector::new(host, HTTPS_PORT, credentials, Transport::Https(tls)))
    }

    /// CredSSP, as [`WinRmClient::connect_credssp`].
    #[cfg(feature = "winrm-credssp")]
    pub fn credssp(host: &str, credentials: Credentials) -> Self {
        Self(Connector::new(
            host,
            HTTP_PORT,
            credentials,
            Transport::CredSsp(NtlmDelegation::Refused),
        ))
    }

    /// Lets a CredSSP server that authenticated with NTLM get the credentials; by default, only one that authenticated with
    /// Kerberos does. It has no effect on the other transports.
    ///
    /// NTLM proves that the server can check the password, not what its name is, and the certificate of CredSSP is not
    /// verified. So allow it only on a network where the connection reaches the right server. It is needed where Kerberos
    /// is not possible: an address instead of the name of the server, a local account, or a KDC out of reach.
    #[cfg(feature = "winrm-credssp")]
    #[must_use]
    pub fn allow_ntlm_delegation(mut self) -> Self {
        if let Transport::CredSsp(delegation) = &mut self.0.transport {
            *delegation = NtlmDelegation::Allowed;
        }
        self
    }

    /// Intel AMT (port 16992): [`WinRmConnector::with_digest`] over HTTP. The password does not go over the connection, but
    /// everything else does, in clear.
    pub fn amt(host: &str, credentials: Credentials) -> Self {
        Self(Connector::new(host, AMT_HTTP_PORT, credentials, Transport::Http)).with_digest()
    }

    /// Intel AMT over TLS (port 16993).
    #[cfg(feature = "winrm-tls")]
    pub fn amt_https(host: &str, credentials: Credentials, tls: std::sync::Arc<rustls::ClientConfig>) -> Self {
        Self(Connector::new(host, AMT_HTTPS_PORT, credentials, Transport::Https(tls))).with_digest()
    }

    /// Authenticates with HTTP Digest, and leaves out of the requests what only Windows has: for other servers that speak
    /// WS-Management, such as Intel AMT. The messages are not encrypted without TLS. Classes whose names begin with `CIM_`,
    /// `AMT_` and `IPS_` have the resource URIs of their schemas. Such servers have no WQL: give
    /// [`WinRmClient::enumerate`] options without a query.
    #[must_use]
    pub fn with_digest(mut self) -> Self {
        self.0.digest = true;
        self
    }

    /// How a KDC proxy is reached when the KDC URL of the credentials is `https://server/KdcProxy` (or
    /// `http://`); also used when the client reconnects.
    #[must_use]
    pub fn with_kdc_proxy(mut self, config: KdcProxyConfig) -> Self {
        self.0.kdc_proxy = config;
        self
    }

    /// Connects to the server through an HTTP proxy, which may have an account of its own. A dialer of
    /// [`WinRmConnector::with_dialer`] is used instead of it, not through it.
    #[must_use]
    pub fn with_http_proxy(mut self, proxy: HttpProxy) -> Self {
        self.0.http_proxy = Some(proxy);
        self
    }

    /// The service principal name of the server, for Kerberos: `HTTP/server` by default. When services on several ports have
    /// accounts of their own, their names have the port: `HTTP/server.example.com:5985`.
    #[must_use]
    pub fn with_spn(mut self, spn: impl Into<String>) -> Self {
        self.0.spn = Some(spn.into());
        self
    }

    /// The path of the service on the server: `/wsman` by default.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.0.path = path.into();
        self
    }

    /// The language of the server's messages, and the format of the values that it writes as text: `en-US` by default.
    #[must_use]
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.0.locale = Some(locale.into());
        self
    }

    /// The largest answer, in octets: [`WinRmClient::set_max_envelope_size`]. The server has a limit of its own, by default the
    /// same: `MaxEnvelopeSizekb` in the configuration of WinRM.
    #[must_use]
    pub fn with_max_envelope_size(mut self, octets: u32) -> Self {
        self.0.max_envelope_size = Some(octets);
        self
    }

    /// How long a connection may be idle and still get a request (100 s by default); the next request opens another one
    /// then. `None` for any time. WinRM closes the ones that are idle for about two minutes: a request that crosses such an
    /// end is lost, and nobody knows whether the server ran it.
    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.idle_timeout = timeout;
        self
    }

    /// When the connection is lost after a request was sent, asks for its answer over another one, for up to three minutes
    /// after the request, instead of failing (robust connections, [MS-WSMV] 3.1.4.1.39). Off by default.
    ///
    /// Only when the server said in an answer before, to a client of this connector or of a clone, that it can do this, as Windows Server 2012 and later do; and only for
    /// the requests whose answers Windows keeps: those of WMI, and the `Command`, `Send` and `Receive` of a shell. No other
    /// request is ever sent twice.
    #[must_use]
    pub fn with_robust_connections(mut self) -> Self {
        self.0.robust = true;
        self
    }

    /// Opens the connections with `dial` instead of TCP connections to the server: the host given to the
    /// connector still names the server (its SPN `HTTP/server`, the TLS server name, the `wsman` URL).
    #[must_use]
    pub fn with_dialer(mut self, dial: impl Dial) -> Self {
        self.0.dial = Some(std::sync::Arc::new(dial));
        self
    }

    /// As [`WinRmConnector::with_dialer`], with a shared dialer.
    #[must_use]
    pub fn with_shared_dialer(mut self, dial: std::sync::Arc<dyn Dial>) -> Self {
        self.0.dial = Some(dial);
        self
    }

    /// Opens the connection, authenticates, and works in `namespace`.
    pub async fn connect(self, namespace: &str) -> Result<WinRmClient> {
        WinRmClient::open(self.0, namespace).await?.checked().await
    }

    /// As [`WinRmConnector::connect`], over a connection the caller opened (see [`UpstreamStream`]). When it is
    /// lost, the client opens the next one with the dialer of [`WinRmConnector::with_dialer`]; without one,
    /// requests then fail.
    pub async fn connect_over(mut self, stream: UpstreamStream, namespace: &str) -> Result<WinRmClient> {
        self.0.supplied = true;
        WinRmClient::open_over(self.0, stream, namespace).await?.checked().await
    }
}

/// How long a connection may be idle and still get a request, by default.
const IDLE_TIMEOUT: Duration = Duration::from_secs(100);

/// The longest a TCP connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// What the values themselves tell of their class: anything but dates and references is text.
fn untyped(instance: &Instance) -> ClassSchema {
    fn type_of(value: &Value) -> CimType {
        match value {
            Value::Array(items) => CimType {
                array: true,
                ..items
                    .iter()
                    .find(|item| !matches!(item, Value::Null))
                    .map_or(CimType::scalar(CimBaseType::String), type_of)
            },
            Value::DateTime(_) | Value::Interval(_) => CimBaseType::DateTime.into(),
            _ => CimBaseType::String.into(),
        }
    }

    let property = |(name, value): &(String, Value)| PropertySchema {
        name: name.clone(),
        ty: type_of(value),
        class: None,
        embedded: false,
        key: false,
        input: false,
        output: false,
    };
    ClassSchema {
        name: instance.class_name.clone().unwrap_or_default(),
        superclass: None,
        properties: instance.properties.iter().map(property).collect(),
        methods: Vec::new(),
    }
}

/// What a request waits for on top of the operation timeout the server applies.
const TIMEOUT_MARGIN: Duration = Duration::from_secs(30);

pub(crate) async fn tcp_connect(server: &str, port: u16) -> Result<TcpStream> {
    tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((server, port)))
        .await
        .map_err(|_| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection timed out",
            ))
        })?
        .map_err(Error::Io)
}

impl core::fmt::Debug for WinRmClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WinRmClient")
            .field("endpoint", &self.settings.to)
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

pub(crate) fn http_error(message: impl Into<String>) -> Error {
    Error::Http(message.into().into())
}

fn no_answer() -> Error {
    Error::Timeout("no response in time".to_owned())
}

fn denied(message: &str) -> Error {
    Error::Http(HttpError::with_hresult(message, hresult::ACCESS_DENIED))
}

fn not_logged_in() -> Error {
    Error::Http(HttpError::with_hresult("the client did not log in", hresult::FAIL))
}

pub(crate) fn refused(message: &str) -> Error {
    Error::Http(HttpError::with_hresult(message, hresult::INVALID_ARGUMENT))
}

/// Runs a part of a login where it may wait. The library may talk to the KDC meanwhile, and Windows' own lets the logins of an
/// account wait for each other.
pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Http(HttpError::with_hresult(format!("the login failed: {e}"), hresult::FAIL)))?
}

/// [`HttpSecurity::step`], where it may wait.
pub(crate) async fn login_step(
    mut security: HttpSecurity,
    server_token: Option<Vec<u8>>,
    network: std::sync::Arc<dyn NetworkClient + Send + Sync>,
) -> Result<(HttpSecurity, Vec<u8>)> {
    blocking(move || {
        let token = security.step(server_token.as_deref(), network.as_ref())?;
        Ok((security, token))
    })
    .await
}

fn unexpected_status(status: u16) -> Error {
    Error::Http(ironwmi_winrm::status_error(status))
}

impl WinRmClient {
    /// Connects to `host` (`server` or `server:port`) over HTTP and authenticates with the package of
    /// `credentials`: NTLM, Kerberos (SPN `HTTP/server`, so give the server's FQDN) or Negotiate. Messages are
    /// protected with WinRM message encryption. `namespace` is the WMI namespace of the queries, such as
    /// `root\\cimv2`.
    pub async fn connect(host: &str, credentials: Credentials, namespace: &str) -> Result<Self> {
        Self::open(Connector::new(host, HTTP_PORT, credentials, Transport::Http), namespace).await
    }

    /// Connects to `host` (`server` or `server:port`, port 5986 by default) over HTTPS with the TLS settings
    /// `tls`, then authenticates as [`WinRmClient::connect`] does; TLS protects the messages.
    #[cfg(feature = "winrm-tls")]
    pub async fn connect_https(
        host: &str,
        credentials: Credentials,
        namespace: &str,
        tls: std::sync::Arc<rustls::ClientConfig>,
    ) -> Result<Self> {
        Self::open(
            Connector::new(host, HTTPS_PORT, credentials, Transport::Https(tls)),
            namespace,
        )
        .await
    }

    /// Opens a connection and authenticates on it.
    async fn open(connector: Connector, namespace: &str) -> Result<Self> {
        let stream = match &connector.dial {
            Some(dial) => dial.dial().await.map_err(Error::Io)?,
            None if connector.supplied => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "the connection the caller supplied is lost, and no dialer opens another",
                )));
            }
            None => UpstreamStream::plain(match &connector.http_proxy {
                Some(proxy) => tokio::time::timeout(CONNECT_TIMEOUT, proxy.connect(&connector.server, connector.port))
                    .await
                    .map_err(|_| no_answer())??,
                None => tcp_connect(&connector.server, connector.port).await?,
            }),
        };
        Self::open_over(connector, stream, namespace).await
    }

    /// Authenticates on a connection to the server.
    async fn open_over(connector: Connector, upstream: UpstreamStream, namespace: &str) -> Result<Self> {
        let UpstreamStream { stream, tls } = upstream;
        if let Some(certificate) = tls {
            #[cfg(feature = "winrm-credssp")]
            if matches!(connector.transport, Transport::CredSsp(_)) {
                return Err(http_error("CredSSP runs its own TLS session: supply a plain stream"));
            }
            return Box::pin(Self::start(stream, "https", connector, namespace, true, certificate)).await;
        }
        match &connector.transport {
            Transport::Http => Box::pin(Self::start(stream, "http", connector, namespace, false, None)).await,
            #[cfg(feature = "winrm-tls")]
            Transport::Https(tls) => {
                let name = rustls::pki_types::ServerName::try_from(connector.server.clone())
                    .map_err(|e| http_error(format!("invalid server name: {e}")))?;
                let stream = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio_rustls::TlsConnector::from(std::sync::Arc::clone(tls)).connect(name, stream),
                )
                .await
                .map_err(|_| {
                    Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TLS handshake timed out",
                    ))
                })?
                .map_err(Error::Io)?;
                let certificate = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .map(|der| der.as_ref().to_vec());
                Box::pin(Self::start(
                    Box::new(stream),
                    "https",
                    connector,
                    namespace,
                    true,
                    certificate,
                ))
                .await
            }
            #[cfg(feature = "winrm-credssp")]
            Transport::CredSsp(delegation) => {
                let delegation = *delegation;
                let server = connector.server.clone();
                if connector.digest {
                    return Err(http_error("CredSSP and Digest cannot be used together"));
                }
                let backend = connector.credentials.checked_backend();
                if backend.map_err(|e| refused(&e.to_string()))? == SspiBackend::System {
                    return Err(refused(
                        "CredSSP works with sspi-rs only, which needs an account and its password",
                    ));
                }
                let credssp = crate::credssp::CredSspSession::new(&server)?;
                let mut client = Self::new(stream, "http", connector, namespace);
                client.credssp = Some(Box::new(credssp));
                let credentials = client.connector.credentials.clone();
                Box::pin(client.authenticate_credssp(&credentials, delegation)).await?;
                Ok(client)
            }
        }
    }

    fn new(stream: Stream, scheme: &str, connector: Connector, namespace: &str) -> Self {
        let (server, port) = (&connector.server, connector.port);
        let mut settings = Settings::new(format!("{scheme}://{server}:{port}{}", connector.path));
        if let Some(locale) = &connector.locale {
            settings.locale.clone_from(locale);
        }
        if let Some(octets) = connector.max_envelope_size {
            settings.max_envelope_size = octets;
        }
        let timeout = Duration::from_secs(u64::from(settings.operation_timeout)) + TIMEOUT_MARGIN;
        Self {
            stream,
            security: None,
            digest: None,
            #[cfg(feature = "winrm-credssp")]
            credssp: None,
            encrypt: true,
            settings,
            host: format!("{server}:{port}"),
            namespace: namespace.to_owned(),
            batch_size: 100,
            classes: HashMap::new(),
            connector,
            timeout,
            broken: false,
            unsent: false,
            lost: false,
            last_used: tokio::time::Instant::now(),
            request_timeout: timeout,
        }
    }

    async fn start(
        stream: Stream,
        scheme: &str,
        connector: Connector,
        namespace: &str,
        tls: bool,
        tls_certificate: Option<Vec<u8>>,
    ) -> Result<Self> {
        let mut client = Self::new(stream, scheme, connector, namespace);
        client.encrypt = !tls;
        if client.connector.digest {
            let account = &client.connector.credentials;
            if account.username.is_empty() {
                return Err(refused("Digest needs an account and its password"));
            }
            let user = match &account.domain {
                Some(domain) if !domain.is_empty() => format!("{domain}\\{}", account.username),
                _ => account.username.clone(),
            };
            client.digest = Some(DigestClient::new(user, account.password.clone()));
            client.encrypt = false;
            client.settings.is_standard = true;
            return Ok(client);
        }
        let (credentials, spn) = (client.connector.credentials.clone(), client.connector.spn());
        let security = blocking(move || {
            let mut security = HttpSecurity::new(&credentials, spn)?;
            if let Some(certificate) = &tls_certificate {
                security.bind_to_certificate(certificate);
            }
            Ok(security)
        })
        .await?;
        client.security = Some(client.authenticate(security).await?);
        Ok(client)
    }

    /// Connects to `host` (`server` or `server:port`) over HTTP and authenticates with CredSSP, which
    /// delegates the credentials to the server (so that the WMI providers can reach other machines with
    /// them). CredSSP must be enabled on the server (`WSMan:\\localhost\\Service\\Auth\\CredSSP`). Messages
    /// are sealed with the TLS session of CredSSP.
    ///
    /// The server must authenticate with Kerberos, which needs its full name: see
    /// [`WinRmConnector::allow_ntlm_delegation`].
    #[cfg(feature = "winrm-credssp")]
    pub async fn connect_credssp(host: &str, credentials: Credentials, namespace: &str) -> Result<Self> {
        Self::open(
            Connector::new(
                host,
                HTTP_PORT,
                credentials,
                Transport::CredSsp(NtlmDelegation::Refused),
            ),
            namespace,
        )
        .await
    }

    /// The TLS handshake, then the CredSSP exchange, in `CredSSP` authorization headers.
    #[cfg(feature = "winrm-credssp")]
    async fn authenticate_credssp(&mut self, credentials: &Credentials, delegation: NtlmDelegation) -> Result<()> {
        use crate::credssp::CredSspExchange;

        for _ in 0..8 {
            let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
            if !session.is_handshaking() {
                break;
            }
            let records = session.outgoing()?;
            let reply = self
                .exchange(Some(&format!("CredSSP {}", base64_encode(&records))), None, &[])
                .await?;
            if reply.status == 401 && !reply.offers("CredSSP") {
                return Err(http_error(
                    "the server does not offer CredSSP (WSMan:\\localhost\\Service\\Auth\\CredSSP is off)",
                ));
            }
            let token = reply
                .token("CredSSP")
                .ok_or_else(|| http_error(format!("CredSSP TLS handshake: HTTP {} without token", reply.status)))?;
            let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
            session.incoming(&token)?;
        }
        let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
        if session.is_handshaking() {
            return Err(http_error("CredSSP TLS handshake did not complete"));
        }
        let network = self.connector.network();
        let public_key = session.server_public_key()?;
        let mut exchange = CredSspExchange::new(credentials, self.connector.spn(), public_key, delegation, network)?;
        let mut server_request: Option<Vec<u8>> = None;
        for _ in 0..8 {
            let (request, last);
            (exchange, request, last) = blocking(move || {
                let (request, last) = exchange.step(server_request.as_deref())?;
                Ok((exchange, request, last))
            })
            .await?;
            let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
            let mut records = session.outgoing()?;
            records.extend(session.wrap(&request)?);
            let reply = self
                .exchange(Some(&format!("CredSSP {}", base64_encode(&records))), None, &[])
                .await?;
            if last {
                if reply.status == 401 {
                    return Err(denied("CredSSP authentication failed (401)"));
                }
                if !(200..300).contains(&reply.status) {
                    return Err(unexpected_status(reply.status));
                }
                return Ok(());
            }
            let token = reply
                .token("CredSSP")
                .ok_or_else(|| http_error(format!("CredSSP: HTTP {} without token", reply.status)))?;
            let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
            server_request = Some(session.incoming(&token)?);
        }
        Err(denied("CredSSP authentication did not complete"))
    }

    /// Connects with NTLM, whatever the package of `credentials`.
    pub async fn connect_ntlm(host: &str, credentials: Credentials, namespace: &str) -> Result<Self> {
        let credentials = Credentials {
            package: AuthPackage::Ntlm,
            ..credentials
        };
        Self::connect(host, credentials, namespace).await
    }

    /// Sets the maximum number of instances per enumeration response (100 by default).
    pub fn set_batch_size(&mut self, batch_size: u32) {
        self.batch_size = batch_size.max(1);
    }

    /// Sets the longest a request waits for its response (by default the operation timeout, 60 s, plus 30 s).
    /// A request that times out fails, and the next one opens a new connection.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Sets `w:OperationTimeout`, how long the server may work on a request before it answers with a
    /// `w:TimedOut` fault (60 s by default, at most the server's `MaxTimeoutms`); whole seconds, at least one.
    /// The request timeout becomes this plus 30 s.
    pub fn set_operation_timeout(&mut self, timeout: Duration) {
        self.settings.operation_timeout = u32::try_from(timeout.as_secs()).unwrap_or(u32::MAX).max(1);
        self.timeout = Duration::from_secs(u64::from(self.settings.operation_timeout)) + TIMEOUT_MARGIN;
    }

    /// Sets the options (`w:OptionSet`) sent with every request, after a request's own: the WMI context of
    /// the calls, as `wmi:` options ([`WsOption::wmi_int`]`("__ProviderArchitecture", 32)` and
    /// [`WsOption::wmi_bool`]`("__RequiredArchitecture", true)` for the 32-bit registry view). Empty to send
    /// none.
    pub fn set_options(&mut self, options: Vec<WsOption>) {
        self.settings.options = options;
    }

    pub(crate) fn replace_options(&mut self, options: Vec<WsOption>) -> Vec<WsOption> {
        std::mem::replace(&mut self.settings.options, options)
    }

    /// This client with another WMI context, or none, instead of [`WinRmClient::set_options`] until the value returned is
    /// dropped: for one call, say, whose provider takes options, as that of `MSFT_NetFirewallRule` the ports of a new rule.
    pub fn with_context(&mut self, context: Option<&WbemContext>) -> WithContext<'_, Self> {
        WithContext::new(self, context.map_or_else(Vec::new, |c| context_options(&c.properties)))
    }

    /// Sets `w:MaxEnvelopeSize`, the largest response envelope the server may send, in octets (512 000 by
    /// default). WinRM puts fewer instances in an enumeration page to fit, answers `w:EncodingLimit` when one
    /// instance does not fit, and refuses sizes below 8192.
    pub fn set_max_envelope_size(&mut self, octets: u32) {
        self.settings.max_envelope_size = octets;
    }

    /// Opens a new connection and authenticates on it, keeping the settings of the client. [`WinRmClient::send`]
    /// does it when the connection was lost.
    pub async fn reconnect(&mut self) -> Result<()> {
        tracing::debug!(server = %self.connector.server, "WinRM: opening a new connection");
        let fresh = Self::open(self.connector.clone(), &self.namespace).await?;
        self.stream = fresh.stream;
        self.security = fresh.security;
        #[cfg(feature = "winrm-credssp")]
        {
            self.credssp = fresh.credssp;
        }
        self.encrypt = fresh.encrypt;
        self.last_used = fresh.last_used;
        self.broken = false;
        self.unsent = false;
        self.lost = false;
        Ok(())
    }

    /// The WMI namespace of the client.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The token exchange in `Authorization` / `WWW-Authenticate` headers, on empty POSTs.
    async fn authenticate(&mut self, mut security: HttpSecurity) -> Result<HttpSecurity> {
        let scheme = security.scheme();
        let network = self.connector.network();
        let mut server_token: Option<Vec<u8>> = None;
        for _ in 0..8 {
            let token;
            (security, token) = login_step(security, server_token, std::sync::Arc::clone(&network)).await?;
            if token.is_empty() && security.is_complete() {
                return Ok(security);
            }
            let header = format!("{scheme} {}", base64_encode(&token));
            let reply = self.exchange(Some(&header), None, &[]).await?;
            let reply_token = reply.token(scheme);
            if reply.status == 401 {
                if security.is_complete() || reply_token.is_none() {
                    return Err(denied("authentication failed (401)"));
                }
                server_token = reply_token;
                continue;
            }
            if !(200..300).contains(&reply.status) {
                return Err(unexpected_status(reply.status));
            }
            // Mutual authentication: the last token comes with the success.
            if let Some(token) = reply_token
                && !security.is_complete()
            {
                (security, _) = login_step(security, Some(token), std::sync::Arc::clone(&network)).await?;
            }
            // A server that skips the rest did not prove what it is.
            if !security.is_complete() {
                break;
            }
            return Ok(security);
        }
        Err(denied("authentication did not complete"))
    }

    /// Sends one request envelope, encrypted, and returns the decrypted response envelope.
    ///
    /// The connection is opened again (and authenticated) first when it was lost: the last request failed, or
    /// the server closed the connection since, as it does with idle ones, or is about to
    /// ([`WinRmConnector::with_idle_timeout`]). A request that was sent whole is never
    /// sent again: when the connection closes before the response, the server may have processed it, and this
    /// fails, unless [`WinRmConnector::with_robust_connections`] gets the response.
    pub async fn send(&mut self, request: &Request) -> Result<String> {
        let message_id = format!("uuid:{}", ironmsrpc_tokio::dcom::new_cid());
        self.send_envelope(request.envelope(&self.settings, &message_id).into_bytes())
            .await
    }

    /// Sends the request envelope `envelope` as it is, and returns the response envelope as it is, faults
    /// included: for a proxy that relays requests, after checking them with
    /// [`RequestInfo`](ironwmi_wsman::inspect::RequestInfo). Give the envelope the `a:To` of
    /// [`WinRmClient::endpoint`] (see [`replace_text`](ironwmi_wsman::inspect::replace_text)).
    ///
    /// A request whose `w:OperationTimeout` is longer than that of this client has as much more time, a day at most.
    pub async fn forward(&mut self, envelope: &str) -> Result<String> {
        const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

        let asked = ironwmi_wsman::xml::parse(envelope)
            .ok()
            .and_then(|e| request::parse_duration(&e.path(&["Header", "OperationTimeout"])?.text))
            .map_or(Duration::ZERO, |ms| {
                Duration::from_millis(ms).min(MAX_TIMEOUT) + TIMEOUT_MARGIN
            });
        self.send_within(envelope.as_bytes().to_vec(), self.timeout.max(asked))
            .await
    }

    /// The address requests go to, such as `http://server:5985/wsman`.
    pub fn endpoint(&self) -> &str {
        &self.settings.to
    }

    /// What the server is (`Identify`, DSP0226 11), asked on the authenticated connection: WinRM then gives
    /// its OS version and the enabled security profiles. [`identify`] asks without credentials.
    pub async fn identify(&mut self) -> Result<Identity> {
        let document = self.send_envelope(request::identify_envelope().into_bytes()).await?;
        Identity::decode(&document).map_err(Error::WsMan)
    }

    /// Whether the server closed the connection since the last response, is about to, or sent something unasked: no
    /// request goes over it then.
    async fn is_stale(&mut self) -> bool {
        if self.connector.is_reusable()
            && (self.connector.idle_timeout).is_some_and(|limit| self.last_used.elapsed() >= limit)
        {
            return true;
        }
        // Lets a single-threaded runtime see what happened to the socket while its thread was busy.
        tokio::task::yield_now().await;
        let mut octet = [0; 1];
        let mut buffer = tokio::io::ReadBuf::new(&mut octet);
        let stream = &mut self.stream;
        core::future::poll_fn(|cx| {
            core::task::Poll::Ready(core::pin::Pin::new(&mut *stream).poll_read(cx, &mut buffer).is_ready())
        })
        .await
    }

    /// Sends an envelope, opening a new connection first or once after as [`WinRmClient::send`] says.
    async fn send_envelope(&mut self, plain: Vec<u8>) -> Result<String> {
        self.send_within(plain, self.timeout).await
    }

    async fn send_within(&mut self, plain: Vec<u8>, timeout: Duration) -> Result<String> {
        self.request_timeout = timeout;
        if self.broken || self.is_stale().await {
            self.reconnect().await?;
        }
        if self.connector.robust
            && let Some(request) = RobustRequest::new(&plain)
        {
            return self.send_robust(request).await;
        }
        self.send_twice(plain).await
    }

    /// Sends an envelope, once more when the server cannot have processed it.
    async fn send_twice(&mut self, plain: Vec<u8>) -> Result<String> {
        match self.send_once(plain.clone()).await {
            Err(error) if self.unsent => {
                tracing::debug!(%error, "WinRM: connection closed before the request was sent, retrying");
                self.reconnect().await?;
                self.send_once(plain).await
            }
            result => result,
        }
    }

    /// Sends a request, and asks for its answer again when the connection is lost.
    async fn send_robust(&mut self, request: RobustRequest) -> Result<String> {
        // The server cannot have lost the connection earlier, and it keeps the answer for longer than this from then on.
        let deadline = tokio::time::Instant::now() + robust::RETRY;
        let known = std::sync::Arc::clone(&self.connector.keeps_answers);
        let [management, shell] = &*known;
        let keeps_answers = match request.repeatable.kind {
            ResourceKind::Management => management,
            ResourceKind::Shell => shell,
        };
        let first = request.envelope(false)?;
        match self.send_twice(first).await {
            Ok(messages) => {
                let answer = robust::answer(messages).map_err(Error::WsMan)?;
                let named = robust::take_operation(&answer).ok().flatten();
                let keeps = named.is_some_and(|(operation, _)| operation.id == request.id);
                keeps_answers.store(keeps, Ordering::Relaxed);
                Ok(answer)
            }
            Err(error) if self.lost && request.repeatable.is_saved && keeps_answers.load(Ordering::Relaxed) => {
                tracing::debug!(%error, "WinRM: connection lost, asking for the answer again");
                let again = request.envelope(true)?;
                match self.ask_again(again, deadline).await {
                    Some(answer) => {
                        let answer = answer.and_then(|messages| robust::answer(messages).map_err(Error::WsMan))?;
                        if is_not_understood(&answer) {
                            // Another server than before, or its option was turned off.
                            keeps_answers.store(false, Ordering::Relaxed);
                            return Err(error);
                        }
                        // Not used again: with the next request on it, the server would forget this one, and run the lost
                        // original if that still arrives.
                        self.broken = true;
                        self.stream = Box::new(tokio::io::empty());
                        Ok(answer)
                    }
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Asks for an answer over new connections until `deadline`; `None` when there is none to be had.
    async fn ask_again(&mut self, envelope: Vec<u8>, deadline: tokio::time::Instant) -> Option<Result<String>> {
        const MAX_PAUSE: Duration = Duration::from_secs(10);

        let mut pause = Duration::from_millis(250);
        while self.connector.is_reusable() {
            // Closed first: Windows does not give the answer before the end of the connection that had the request.
            self.broken = true;
            self.stream = Box::new(tokio::io::empty());
            match tokio::time::timeout_at(deadline, self.reconnect()).await {
                Ok(Ok(())) => match self.send_once(envelope.clone()).await {
                    Err(error) if self.lost || self.unsent => {
                        tracing::debug!(%error, "WinRM: connection lost again");
                    }
                    result => return Some(result),
                },
                // The network may come back.
                Ok(Err(Error::Io(error))) => tracing::debug!(%error, "WinRM: no new connection yet"),
                Ok(Err(error)) => {
                    tracing::debug!(%error, "WinRM: no new connection");
                    return None;
                }
                Err(_) => return None,
            }
            if tokio::time::Instant::now() + pause >= deadline {
                return None;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(MAX_PAUSE);
        }
        None
    }

    /// The client, once the server took the password, when that is not known yet.
    async fn checked(mut self) -> Result<Self> {
        if self.digest.is_some() {
            Box::pin(self.exchange_digest(&[])).await?;
        }
        Ok(self)
    }

    /// The resource URI of `class`.
    pub(crate) fn resource_uri(&self, class: &str) -> String {
        request::standard_resource_uri(class)
            .filter(|_| self.settings.is_standard)
            .unwrap_or_else(|| ironwmi_wsman::wmi_resource_uri(&self.namespace, class))
    }

    /// Sends a request with HTTP Digest, again when the server gives a challenge: it did not process the first one then.
    async fn exchange_digest(&mut self, plain: &[u8]) -> Result<Reply> {
        const CONTENT_TYPE: Option<&str> = Some("application/soap+xml;charset=UTF-8");
        for _ in 0..4 {
            let digest = self.digest.as_mut().ok_or_else(|| http_error("no Digest"))?;
            let authorization = digest.authorization("POST", &self.connector.path);
            // Nothing of the message before the server gave a challenge.
            let body = if authorization.is_some() { plain } else { &[] };
            let reply = self.exchange(authorization.as_deref(), CONTENT_TYPE, body).await?;
            if reply.status != 401 {
                if authorization.is_some() {
                    return Ok(reply);
                }
                return Err(http_error("the server asks for no authentication"));
            }
            let fields = reply.headers.iter();
            let fields = fields.filter(|(name, _)| name.eq_ignore_ascii_case("www-authenticate"));
            let digest = self.digest.as_mut().ok_or_else(|| http_error("no Digest"))?;
            if !digest.challenged(fields.map(|(_, value)| value.as_str()), authorization.is_some()) {
                return Err(denied("Digest authentication failed (401)"));
            }
            if self.broken {
                self.reconnect().await?;
            }
        }
        Err(denied("authentication did not complete"))
    }

    async fn send_once(&mut self, mut plain: Vec<u8>) -> Result<String> {
        if self.digest.is_some() {
            // Boxed, as it is rare and large.
            let reply = Box::pin(self.exchange_digest(&plain)).await?;
            return reply.into_envelope().map_err(Error::Http);
        }
        if !self.encrypt {
            let reply = self
                .exchange(None, Some("application/soap+xml;charset=UTF-8"), &plain)
                .await?;
            return reply.into_envelope().map_err(Error::Http);
        }
        #[cfg(feature = "winrm-credssp")]
        if self.credssp.is_some() {
            return self.send_credssp(&plain).await;
        }
        let plain_length = plain.len();
        let security = self.security.as_mut().ok_or_else(not_logged_in)?;
        let signature = security.seal(&mut plain)?;
        let protocol = security.protocol();
        let body = encryption::encode(protocol, plain_length, &signature, &plain);
        let reply = self.exchange(None, Some(&protocol.content_type()), &body).await?;
        // After an answer that cannot be read, the sequence numbers may not match any more.
        let envelope = self.open_sealed(&reply);
        self.broken |= envelope.is_err();
        envelope
    }

    fn open_sealed(&mut self, reply: &Reply) -> Result<String> {
        if !reply
            .header("content-type")
            .is_some_and(|t| t.starts_with("multipart/"))
        {
            return Err(unexpected_status(reply.status));
        }
        let security = self.security.as_mut().ok_or_else(not_logged_in)?;
        let mut envelope = Vec::new();
        // Several when the server sends an answer again: a message about the connection comes before it.
        for encrypted in encryption::decode_all(&reply.body).map_err(Error::WsMan)? {
            let mut signature = encrypted.signature.to_vec();
            let mut sealed = encrypted.sealed.to_vec();
            security.unseal(&mut signature, &mut sealed)?;
            sealed.truncate(encrypted.plain_length);
            envelope.append(&mut sealed);
        }
        String::from_utf8(envelope).map_err(|_| http_error("response envelope is not UTF-8"))
    }

    /// Sends an envelope sealed with the CredSSP TLS session, in parts of at most 16 KiB.
    #[cfg(feature = "winrm-credssp")]
    async fn send_credssp(&mut self, plain: &[u8]) -> Result<String> {
        use crate::credssp::TRAILER_LEN;
        use ironwmi_wsman::encryption::Protocol;

        const PART: usize = 16 * 1024;
        let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
        let closing = b"--Encrypted Boundary--\r\n";
        let chunks: Vec<&[u8]> = plain.chunks(PART).collect();
        let mut body = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let wrapped = session.wrap(chunk)?;
            let (signature, sealed) = wrapped.split_at(TRAILER_LEN.min(wrapped.len()));
            let mut part = encryption::encode(Protocol::CredSsp, chunk.len(), signature, sealed);
            if i + 1 < chunks.len() {
                part.truncate(part.len() - closing.len());
            }
            body.extend_from_slice(&part);
        }
        let content_type = if chunks.len() > 1 {
            Protocol::CredSsp
                .content_type()
                .replace("multipart/encrypted", "multipart/x-multi-encrypted")
        } else {
            Protocol::CredSsp.content_type()
        };
        let reply = self.exchange(None, Some(&content_type), &body).await?;
        if !reply
            .header("content-type")
            .is_some_and(|t| t.starts_with("multipart/"))
        {
            self.broken = true;
            return Err(unexpected_status(reply.status));
        }
        let session = self.credssp.as_mut().ok_or_else(|| http_error("no CredSSP session"))?;
        // After an error, the TLS session has not read all the records: a new connection is needed.
        let envelope = session.open(&reply.body).inspect_err(|_| self.broken = true)?;
        String::from_utf8(envelope).map_err(|_| http_error("response envelope is not UTF-8"))
    }

    /// Runs a WQL query and returns all its instances (`Enumerate`, then `Pull` until the end).
    pub async fn query(&mut self, wql: &str) -> Result<Vec<Instance>> {
        let enumerate = request::enumerate_wql(&self.namespace, wql, self.batch_size);
        self.enumerate_all(&enumerate).await
    }

    /// Runs a WQL query as [`WinRmClient::query`] does, and has the server give the object path of each
    /// instance too, in [`Instance::reference`] (`EnumerateObjectAndEPR` mode).
    pub async fn query_with_references(&mut self, wql: &str) -> Result<Vec<Instance>> {
        let enumerate = request::enumerate_wql_with_references(&self.namespace, wql, self.batch_size);
        self.enumerate_all(&enumerate).await
    }

    /// The instances associated with the instance of `class` with `selectors`, like WQL `ASSOCIATORS OF`
    /// (DSP0227 association query).
    pub async fn associators(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        filter: &AssociationFilter,
    ) -> Result<Vec<Instance>> {
        let object = Reference::new(&self.namespace, class, selectors);
        let enumerate = request::enumerate_associated(
            &self.namespace,
            &object,
            AssociationKind::Associators,
            filter,
            self.batch_size,
        );
        self.enumerate_all(&enumerate).await
    }

    /// The association instances that refer to the instance of `class` with `selectors`, like WQL
    /// `REFERENCES OF` (DSP0227 association query).
    pub async fn references(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        filter: &AssociationFilter,
    ) -> Result<Vec<Instance>> {
        let object = Reference::new(&self.namespace, class, selectors);
        let enumerate = request::enumerate_associated(
            &self.namespace,
            &object,
            AssociationKind::References,
            filter,
            self.batch_size,
        );
        self.enumerate_all(&enumerate).await
    }

    /// Sends an `Enumerate`, then `Pull`s until the end.
    /// Enumerates with explicit options: the instances of `class`, or with `options.wql` the results of the
    /// query (`class` is then ignored); every page is read, pulling `options.max_elements` at a time.
    pub async fn enumerate(&mut self, class: &str, options: &request::EnumerateOptions) -> Result<Vec<Instance>> {
        let class = if options.wql.is_some() { "*" } else { class };
        let uri = self.resource_uri(class);
        let enumerate = request::enumerate_with(&uri, options);
        self.enumerate_pages(&enumerate, options.max_elements).await
    }

    async fn enumerate_all(&mut self, enumerate: &Request) -> Result<Vec<Instance>> {
        self.enumerate_pages(enumerate, self.batch_size).await
    }

    async fn enumerate_pages(&mut self, enumerate: &Request, batch_size: u32) -> Result<Vec<Instance>> {
        let resource_uri = enumerate.resource_uri.clone();
        let mut page = EnumerationPage::decode(&self.send(enumerate).await?).map_err(Error::WsMan)?;
        let mut instances = core::mem::take(&mut page.items);
        let mut empty = 0;
        while let Some(context) = page.context.take() {
            let pull = request::pull(&resource_uri, &context, batch_size);
            page = EnumerationPage::decode(&self.send(&pull).await?).map_err(Error::WsMan)?;
            page.check_progress(&mut empty).map_err(Error::WsMan)?;
            instances.append(&mut page.items);
        }
        Ok(instances)
    }

    /// Gets the instance of `class` with `selectors` (none for a singleton).
    pub async fn get(&mut self, class: &str, selectors: &[(&str, &str)]) -> Result<Instance> {
        let uri = self.resource_uri(class);
        response::instance(&self.send(&request::get(&uri, selectors)).await?).map_err(Error::WsMan)
    }

    /// Calls `method` on `class` (no selectors: a static method) or on its instance with `selectors`.
    pub async fn invoke(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        method: &str,
        parameters: &[(&str, Value)],
    ) -> Result<Instance> {
        let uri = self.resource_uri(class);
        let request = request::invoke(&uri, selectors, method, parameters);
        response::method_output(&self.send(&request).await?).map_err(Error::WsMan)
    }

    /// The definition of `class` (CIM-XML metadata, with qualifiers and inherited properties), fetched once
    /// per client.
    pub async fn class_schema(&mut self, class: &str) -> Result<ClassSchema> {
        let key = class.to_lowercase();
        if let Some(schema) = self.classes.get(&key) {
            return Ok(schema.clone());
        }
        let document = self.send(&request::get_class(&self.namespace, class)).await?;
        let schema = schema::decode_class(&document).map_err(Error::WsMan)?;
        self.classes.insert(key, schema.clone());
        Ok(schema)
    }

    /// Runs a WQL query and types the values of its instances with their class definitions (the class
    /// after `FROM` for a query that selects properties).
    pub async fn query_typed(&mut self, wql: &str) -> Result<Vec<TypedInstance>> {
        let instances = self.query(wql).await?;
        let mut typed = Vec::with_capacity(instances.len());
        for instance in &instances {
            let class = instance
                .class_name
                .clone()
                .or_else(|| schema::wql_class(wql).map(str::to_owned))
                .ok_or_else(|| http_error("no class to type the instance with"))?;
            let schema = self.class_schema(&class).await?;
            typed.push(TypedInstance::new(&schema, instance));
        }
        Ok(typed)
    }

    /// Runs a WQL query and returns its instances as [`crate::WmiClient`] gives them too: typed, with embedded objects, with
    /// their path and their keys, and with each property selected that has no value, some of which WinRM leaves out.
    pub async fn query_rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        let instances = self.query_with_references(wql).await?;
        let selected = schema::wql_properties(wql);
        let mut rows = Vec::with_capacity(instances.len());
        for instance in &instances {
            let reference = instance.reference.as_ref();
            // Selected properties come without their class.
            let class = instance.class_name.as_deref();
            let class = class.or_else(|| reference.map(Reference::class_name).filter(|class| !class.is_empty()));
            let class = class.or_else(|| schema::wql_class(wql));
            let row = self.row(class, instance, selected.as_deref()).await?;
            let path = reference.and_then(|reference| self.path_of(reference));
            rows.push(row.with_path(path));
        }
        Ok(rows)
    }

    /// Where the objects of this client are.
    pub(crate) fn home(&self) -> Home<'_> {
        Home {
            server_name: &self.connector.server,
            namespace: &self.namespace,
        }
    }

    /// The path of an object, as rows have it.
    pub(crate) fn path_of(&self, reference: &Reference) -> Option<String> {
        // Paths among the keys are in the right form already.
        row::object_path(&row::path_of(reference), &self.namespace, |_| None)
    }

    /// Recursion bounded by the depth of the XML.
    pub(crate) async fn row(
        &mut self,
        class: Option<&str>,
        instance: &Instance,
        selected: Option<&[String]>,
    ) -> Result<Row> {
        let class = class.ok_or_else(|| http_error("no class to type the instance with"))?;
        let schema = self.class_schema(class).await?;
        self.row_of(&schema, instance, selected).await
    }

    /// As [`WinRmClient::row`], but the namespace may not have the class, or not for this user.
    pub(crate) async fn embedded_row(&mut self, instance: &Instance) -> Result<Row> {
        let schema = match &instance.class_name {
            Some(class) => match self.class_schema(class).await {
                Ok(schema) => schema,
                Err(error @ Error::WsMan(ironwmi_wsman::Error::Fault(_)))
                    if [CimStatus::INVALID_CLASS, CimStatus::NOT_FOUND, CimStatus::ACCESS_DENIED]
                        .contains(&error.cim_status()) =>
                {
                    untyped(instance)
                }
                Err(error) => return Err(error),
            },
            None => untyped(instance),
        };
        self.row_of(&schema, instance, None).await
    }

    /// The values of `instance` with the types of `schema`.
    pub(crate) async fn row_of(
        &mut self,
        schema: &ClassSchema,
        instance: &Instance,
        selected: Option<&[String]>,
    ) -> Result<Row> {
        // As `Instance::get` finds them: the first, whatever the case.
        let mut values = HashMap::new();
        for (name, value) in &instance.properties {
            values.entry(name.to_ascii_lowercase()).or_insert(value);
        }
        let mut properties = Vec::with_capacity(schema.properties.len());
        for property in &schema.properties {
            let value = values.get(&property.name.to_ascii_lowercase()).copied();
            let is_selected = selected.is_none_or(|s| s.iter().any(|n| n.eq_ignore_ascii_case(&property.name)));
            if value.is_none() && !is_selected {
                continue;
            }
            let items = match value {
                Some(Value::Array(items)) => items.as_slice(),
                Some(value) => core::slice::from_ref(value),
                None => &[],
            };
            let value = if items.iter().any(|item| matches!(item, Value::Instance(_))) {
                let mut rows = Vec::with_capacity(items.len());
                for item in items {
                    if let Value::Instance(embedded) = item {
                        rows.push(Box::pin(self.embedded_row(embedded)).await?);
                    }
                }
                if property.ty.array || rows.len() != 1 {
                    Some(RowValue::Objects(rows))
                } else {
                    rows.pop().map(RowValue::Object)
                }
            } else if items.iter().any(|item| matches!(item, Value::Reference(_))) {
                let paths = items.iter().map(|item| match item {
                    Value::Reference(reference) => CimValue::Reference(row::path_of(reference)),
                    _ => CimValue::Null,
                });
                let value = if property.ty.array {
                    Some(CimValue::Array(paths.collect()))
                } else {
                    paths.into_iter().next()
                };
                value.and_then(|v| row::from_cim(&v, self.home()))
            } else {
                let value = value.and_then(|v| v.to_cim(property.ty));
                value.and_then(|v| row::from_cim(&v, self.home()))
            };
            properties.push((property.name.clone(), value));
        }
        Ok(Row::new(self.home(), schema.name.clone(), properties))
    }

    /// Calls `method` with typed input parameters and returns the typed output parameters
    /// (`ReturnValue` first), using the class definition.
    pub async fn invoke_typed(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        method: &str,
        parameters: &[(&str, CimValue)],
    ) -> Result<Vec<(String, Option<CimValue>)>> {
        let schema = self.class_schema(class).await?;
        let signature = schema
            .method(method)
            .ok_or_else(|| http_error(format!("{class} has no method {method}")))?
            .clone();
        let mut inputs = Vec::with_capacity(parameters.len());
        for (name, value) in parameters {
            let value = Value::from_cim_in(value, &self.namespace)
                .ok_or_else(|| http_error(format!("parameter {name} cannot be sent over WinRM")))?;
            inputs.push((*name, value));
        }
        let output = self.invoke(class, selectors, &signature.name, &inputs).await?;
        Ok(signature.type_output(&output))
    }

    /// Subscribes to the WQL event query `wql` (WS-Eventing, pull delivery), such as
    /// `SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'`. Read the
    /// events with [`WinRmClient::next_events`] and end with [`WinRmClient::unsubscribe`].
    pub async fn subscribe(&mut self, wql: &str) -> Result<WinRmSubscription> {
        self.subscribe_expiring(wql, None).await
    }

    /// [`WinRmClient::subscribe`] for a subscription that ends after `expires_ms` milliseconds unless
    /// renewed ([`WinRmClient::renew`]); `None` lets the server choose (WinRM: 10 minutes).
    pub async fn subscribe_expiring(&mut self, wql: &str, expires_ms: Option<u32>) -> Result<WinRmSubscription> {
        let request = request::subscribe_wql_expiring(&self.namespace, wql, expires_ms);
        let resource_uri = request.resource_uri.clone();
        let subscription = response::Subscription::decode(&self.send(&request).await?).map_err(Error::WsMan)?;
        Ok(WinRmSubscription {
            resource_uri,
            context: subscription.context,
            manager: subscription.manager,
            expires_ms: subscription.expires_ms,
        })
    }

    /// Extends `subscription` by `expires_ms` milliseconds (WS-Eventing `Renew`); returns the lifetime the
    /// server granted, when it says. WinRM refuses to renew (`e:UnableToRenew`): subscribe again before
    /// [`WinRmSubscription::expires_ms`] is over.
    pub async fn renew(&mut self, subscription: &mut WinRmSubscription, expires_ms: u32) -> Result<Option<u64>> {
        let request = request::renew(&subscription.manager_for_requests(), expires_ms);
        let granted = response::renewed(&self.send(&request).await?).map_err(Error::WsMan)?;
        subscription.expires_ms = granted;
        Ok(granted)
    }

    /// Waits at most `timeout_ms` milliseconds (less than the operation timeout, 60 s) for up to `max` events
    /// of `subscription`; returns the events received, possibly none.
    pub async fn next_events(
        &mut self,
        subscription: &mut WinRmSubscription,
        max: u32,
        timeout_ms: u32,
    ) -> Result<Vec<Instance>> {
        let request = request::pull_events(&subscription.resource_uri, &subscription.context, max, timeout_ms);
        let page = response::events(&self.send(&request).await?, &subscription.context).map_err(Error::WsMan)?;
        if let Some(context) = page.context {
            subscription.context = context;
        }
        Ok(page.items)
    }

    /// Ends `subscription`.
    pub async fn unsubscribe(&mut self, subscription: WinRmSubscription) -> Result<()> {
        let manager = subscription.manager_for_requests();
        response::body(&self.send(&request::unsubscribe(&manager)).await?).map_err(Error::WsMan)?;
        Ok(())
    }

    /// Creates an instance of `class` with `properties` (WS-Transfer `Create`) and returns its reference.
    pub async fn create(&mut self, class: &str, properties: &[(&str, Value)]) -> Result<Reference> {
        let uri = self.resource_uri(class);
        let request = request::create(&uri, ironwmi_wsman::instance_xml(class, &uri, properties));
        response::created(&self.send(&request).await?).map_err(Error::WsMan)
    }

    /// Replaces the properties `properties` of the instance of `class` with `selectors` (WS-Transfer `Put`)
    /// and returns the updated instance.
    pub async fn put(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        properties: &[(&str, Value)],
    ) -> Result<Instance> {
        let request = self.put_request(class, selectors, properties);
        response::instance(&self.send(&request).await?).map_err(Error::WsMan)
    }

    pub(crate) fn put_request(&self, class: &str, selectors: &[(&str, &str)], properties: &[(&str, Value)]) -> Request {
        let uri = self.resource_uri(class);
        // Servers other than Windows take no `xsi:nil`: a property without a value is left out.
        let is_standard = self.settings.is_standard;
        let properties = properties
            .iter()
            .filter(|(_, value)| !is_standard || *value != Value::Null);
        let properties: Vec<_> = properties.cloned().collect();
        request::put(&uri, selectors, ironwmi_wsman::instance_xml(class, &uri, &properties))
    }

    /// Deletes the instance of `class` with `selectors` (WS-Transfer `Delete`).
    pub async fn delete(&mut self, class: &str, selectors: &[(&str, &str)]) -> Result<()> {
        let uri = self.resource_uri(class);
        response::body(&self.send(&request::delete(&uri, selectors)).await?).map_err(Error::WsMan)?;
        Ok(())
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<()> {
        self.stream.shutdown().await.map_err(Error::Io)
    }

    async fn exchange(
        &mut self,
        authorization: Option<&str>,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Reply> {
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ironwmi\r\nConnection: Keep-Alive\r\nContent-Length: {}\r\n",
            self.connector.path,
            self.host,
            body.len()
        );
        if let Some(authorization) = authorization {
            head.push_str(&format!("Authorization: {authorization}\r\n"));
        }
        if let Some(content_type) = content_type {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        head.push_str("\r\n");
        let mut message = head.into_bytes();
        message.extend_from_slice(body);
        let mut unsent = true;
        let mut ended = false;
        // Broken until the reply has been read: if this future is dropped half way (a caller's own timeout),
        // the reply of this request would otherwise be read as that of the next one.
        self.broken = true;
        let stream = &mut self.stream;
        let result = tokio::time::timeout(self.request_timeout, async {
            stream.write_all(&message).await.map_err(Error::Io)?;
            unsent = false;
            // A stream that buffers writes (a gateway's tunnel, TLS) sends nothing until flushed.
            stream.flush().await.map_err(Error::Io)?;
            read_reply_until(stream, &mut ended).await
        })
        .await
        .unwrap_or_else(|_| Err(no_answer()));
        // A connection that failed, or that the server closed, is not used again.
        let failed = matches!(&result, Err(Error::Io(e)) if e.kind() != std::io::ErrorKind::TimedOut);
        self.unsent = unsent && failed;
        self.lost = !unsent && (failed || (ended && result.is_err()));
        self.broken = result.as_ref().map_or(true, Reply::closes);
        self.last_used = tokio::time::Instant::now();
        result
    }
}

/// Asks `host` (`server` or `server:port`) over HTTP what it is (`Identify`, DSP0226 11), without
/// authenticating: a way to tell whether WinRM listens there, and its WS-Management stack version. WinRM gives
/// no OS version and no security profiles to such a request.
pub async fn identify(host: &str) -> Result<Identity> {
    let (server, port) = split_host(host, HTTP_PORT);
    let tcp = tcp_connect(server, port).await?;
    identify_on(Box::new(tcp), server, port).await
}

/// [`identify`] over HTTPS (port 5986 by default) with the TLS settings `tls`.
#[cfg(feature = "winrm-tls")]
pub async fn identify_https(host: &str, tls: std::sync::Arc<rustls::ClientConfig>) -> Result<Identity> {
    let (server, port) = split_host(host, HTTPS_PORT);
    let tcp = tcp_connect(server, port).await?;
    let name = rustls::pki_types::ServerName::try_from(server.to_owned())
        .map_err(|e| http_error(format!("invalid server name: {e}")))?;
    let stream = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(tls).connect(name, tcp),
    )
    .await
    .map_err(|_| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "TLS handshake timed out",
        ))
    })?
    .map_err(Error::Io)?;
    identify_on(Box::new(stream), server, port).await
}

async fn identify_on(mut stream: Stream, server: &str, port: u16) -> Result<Identity> {
    let body = request::identify_envelope();
    let message = format!(
        "POST /wsman HTTP/1.1\r\nHost: {server}:{port}\r\nUser-Agent: ironwmi\r\nWSMANIDENTIFY: unauthenticated\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let timeout = Duration::from_secs(60);
    let reply = tokio::time::timeout(timeout, async {
        stream.write_all(message.as_bytes()).await.map_err(Error::Io)?;
        stream.flush().await.map_err(Error::Io)?;
        read_reply(&mut stream).await
    })
    .await
    .map_err(|_| no_answer())??;
    let _ = stream.shutdown().await;
    if reply.status == 401 {
        return Err(denied("the server refuses unauthenticated Identify requests (401)"));
    }
    let document = reply.into_envelope().map_err(Error::Http)?;
    Identity::decode(&document).map_err(Error::WsMan)
}

impl Connector {
    fn new(host: &str, default_port: u16, credentials: Credentials, transport: Transport) -> Self {
        let (server, port) = split_host(host, default_port);
        Self {
            server: server.to_owned(),
            port,
            credentials: credentials.with_current_logon(),
            transport,
            kdc_proxy: KdcProxyConfig::default(),
            spn: None,
            path: "/wsman".to_owned(),
            locale: None,
            max_envelope_size: None,
            http_proxy: None,
            dial: None,
            supplied: false,
            digest: false,
            idle_timeout: Some(IDLE_TIMEOUT),
            robust: false,
            keeps_answers: std::sync::Arc::default(),
        }
    }

    fn spn(&self) -> String {
        self.spn.clone().unwrap_or_else(|| format!("HTTP/{}", self.server))
    }

    /// Whether it can open another connection: not when the caller gave the only one.
    fn is_reusable(&self) -> bool {
        !self.supplied || self.dial.is_some()
    }

    /// What reaches the KDC: a KDC proxy for `http(s)://` KDC URLs, over HTTPS trusted as the WinRM server
    /// unless configured otherwise.
    fn network(&self) -> std::sync::Arc<dyn NetworkClient + Send + Sync> {
        #[cfg_attr(not(feature = "winrm-tls"), expect(unused_mut, reason = "set only with TLS"))]
        let mut config = self.kdc_proxy.clone();
        #[cfg(feature = "winrm-tls")]
        if let (None, None, Transport::Https(tls)) = (&config.tls, &config.ca_certificate, &self.transport) {
            config.tls = Some(std::sync::Arc::clone(tls));
        }
        std::sync::Arc::new(KdcNetwork::new(config))
    }
}

/// The runtime-agnostic client's: a bare IPv6 address (`::1`) is a host, not `:` and port 1.
use ironwmi_winrm::split_host;

/// A pull-mode event subscription of a [`WinRmClient`].
#[derive(Debug, Clone)]
pub struct WinRmSubscription {
    resource_uri: String,
    context: String,
    manager: response::SubscriptionManager,
    expires_ms: Option<u64>,
}

impl WinRmSubscription {
    /// The lifetime the server last granted, in milliseconds from its `Subscribe` or `Renew` response.
    pub fn expires_ms(&self) -> Option<u64> {
        self.expires_ms
    }

    /// The subscription manager, addressed to the subscription's resource URI when it names none.
    fn manager_for_requests(&self) -> response::SubscriptionManager {
        let mut manager = self.manager.clone();
        if manager.resource_uri.is_empty() {
            manager.resource_uri.clone_from(&self.resource_uri);
        }
        manager
    }
}

/// Whether a server without robust connections refused to tell the answer of a request.
fn is_not_understood(answer: &str) -> bool {
    ironwmi_wsman::xml::parse(answer).is_ok_and(|envelope| {
        let code = envelope.path(&["Body", "Fault", "Code", "Value"]);
        code.is_some_and(|code| code.text.trim().rsplit(':').next() == Some("MustUnderstand"))
    })
}

/// A request that the server may be asked about again.
struct RobustRequest {
    envelope: String,
    id: String,
    repeatable: Repeatable,
}

impl RobustRequest {
    /// `None` when there is nothing to put the number in, or when it has one.
    fn new(plain: &[u8]) -> Option<Self> {
        let request = Self {
            envelope: core::str::from_utf8(plain).ok()?.to_owned(),
            id: ironmsrpc_tokio::dcom::new_cid().to_string().to_ascii_uppercase(),
            repeatable: Repeatable::of(core::str::from_utf8(plain).ok()?)?,
        };
        request.envelope(false).is_ok().then_some(request)
    }

    fn envelope(&self, is_repeated: bool) -> Result<Vec<u8>> {
        let operation = RobustOperation {
            id: self.id.clone(),
            is_repeated,
        };
        robust::put_operation(&self.envelope, &operation)
            .map(String::into_bytes)
            .ok_or_else(|| http_error("no header for the OperationID"))
    }
}

/// Reads one HTTP response.
async fn read_reply(stream: &mut Stream) -> Result<Reply> {
    read_reply_until(stream, &mut false).await
}

/// Reads one HTTP response, and tells whether the connection ended there.
async fn read_reply_until(stream: &mut Stream, ended: &mut bool) -> Result<Reply> {
    let mut reader = ReplyReader::default();
    let mut chunk = vec![0; 8192];
    loop {
        let n = stream.read(&mut chunk).await.map_err(Error::Io)?;
        if n == 0 {
            *ended = true;
            return Ok(reader.end()?);
        }
        if let Some(reply) = reader.push(chunk.get(..n).unwrap_or_default())? {
            return Ok(reply);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A bare IPv6 address used to be split at its last colon: `::1` was host `:`, port 1.
    #[test]
    fn hosts_and_ports() {
        let connector = |host: &str| {
            let c = Connector::new(
                host,
                HTTP_PORT,
                Credentials::new("a".to_owned(), "b".to_owned()),
                Transport::Http,
            );
            (c.server, c.port)
        };
        assert_eq!(connector("::1"), ("::1".to_owned(), HTTP_PORT));
        assert_eq!(connector("2001:db8::5"), ("2001:db8::5".to_owned(), HTTP_PORT));
        assert_eq!(connector("[::1]:5986"), ("[::1]".to_owned(), 5986));
        assert_eq!(connector("server:8080"), ("server".to_owned(), 8080));
    }

    #[tokio::test]
    async fn service_name_path_and_locale() {
        let credentials = Credentials::new("a".to_owned(), "b".to_owned());
        let plain = WinRmConnector::http("server", credentials.clone());
        assert_eq!(plain.0.spn(), "HTTP/server");
        let connector = plain
            .with_digest()
            .with_spn("HTTP/server:5985")
            .with_path("/other")
            .with_locale("fr-CA");
        assert_eq!(connector.0.spn(), "HTTP/server:5985");

        let (client, mut server) = tokio::io::duplex(1 << 16);
        let connecting = tokio::spawn(
            connector
                .clone()
                .connect_over(UpstreamStream::plain(client), "root\\cimv2"),
        );
        let mut head = [0; 26];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"POST /other HTTP/1.1\r\nHost");
        drop(server);
        assert!(connecting.await.unwrap().is_err());

        let stream = Box::new(tokio::io::empty());
        let client = WinRmClient::new(stream, "http", connector.0, "root\\cimv2");
        assert_eq!(client.endpoint(), "http://server:5985/other");
        assert_eq!(client.settings.locale, "fr-CA");
    }

    /// Answers each request on `server` with what `answers` gives, after `pause`.
    async fn answer(mut server: tokio::io::DuplexStream, pause: Duration, answer: &'static str) {
        let mut buffer = vec![0; 65536];
        while let Ok(1..) = server.read(&mut buffer).await {
            tokio::time::sleep(pause).await;
            if server.write_all(answer.as_bytes()).await.is_err() {
                break;
            }
        }
    }

    // It was taken for authenticated: over HTTPS, where nothing else tells, it could be anyone.
    #[tokio::test]
    async fn a_server_that_skips_the_authentication_is_refused() {
        for (answer_text, expected) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "did not complete"),
            ("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n", "503"),
        ] {
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(answer(server, Duration::ZERO, answer_text));
            let connector = WinRmConnector::http("server", Credentials::new("a".to_owned(), "b".to_owned()));
            let stream = UpstreamStream::tls(client, None);
            let error = connector.connect_over(stream, "root\\cimv2").await.unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    // A proxy gave up on a request before the time that the client asked for.
    #[tokio::test]
    async fn a_forwarded_request_has_the_time_it_asks_for() {
        for (timeout, is_answered) in [("PT1S", true), ("", false)] {
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(answer(
                server,
                Duration::from_millis(600),
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<a/>",
            ));
            let credentials = Credentials::new("a".to_owned(), "b".to_owned());
            let connector = Connector::new("server", HTTP_PORT, credentials, Transport::Http);
            let mut client = WinRmClient::new(Box::new(client), "http", connector, "root\\cimv2");
            client.encrypt = false;
            client.set_timeout(Duration::from_millis(100));
            let envelope = format!("<e><Header><OperationTimeout>{timeout}</OperationTimeout></Header></e>");
            let answer = client.forward(&envelope).await;
            assert_eq!(answer.is_ok(), is_answered, "{answer:?}");
        }
    }

    // A request that crosses the end of an idle connection is lost, and a PowerShell session with it.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_is_idle_for_long_is_replaced() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let default = Some(IDLE_TIMEOUT);
        for (idle, has_dialer, connections) in [
            (default, true, [1, 1, 1, 2]),
            (Some(Duration::from_secs(99)), true, [1, 1, 2, 3]),
            (None, true, [1, 1, 1, 1]),
            // The caller gave the only connection.
            (default, false, [1, 1, 1, 1]),
        ] {
            let opened = std::sync::Arc::new(AtomicUsize::new(0));
            let count = std::sync::Arc::clone(&opened);
            let open = move || {
                count.fetch_add(1, Ordering::SeqCst);
                let (client, server) = tokio::io::duplex(1 << 16);
                // Always the same challenge: only the first request of a connection is answered twice.
                tokio::spawn(async move {
                    let mut server = server;
                    let mut buffer = vec![0; 65536];
                    while let Ok(n @ 1..) = server.read(&mut buffer).await {
                        let asked = String::from_utf8_lossy(buffer.get(..n).unwrap_or_default()).into_owned();
                        let answer: &[u8] = if asked.contains("Authorization: Digest") {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<a/>"
                        } else {
                            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n"
                        };
                        if server.write_all(answer).await.is_err() {
                            break;
                        }
                    }
                });
                UpstreamStream::plain(client)
            };
            let credentials = Credentials::new("a".to_owned(), "b".to_owned());
            let mut connector = WinRmConnector::http("server", credentials)
                .with_digest()
                .with_idle_timeout(idle);
            let first = open();
            if has_dialer {
                connector = connector.with_dialer(move || core::future::ready(Ok(open())));
            }
            let mut client = connector.connect_over(first, "root\\cimv2").await.unwrap();
            for (seconds, expected) in [0, 60, 99, 100].into_iter().zip(connections) {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                assert_eq!(client.forward("<e/>").await.unwrap(), "<a/>");
                assert_eq!(opened.load(Ordering::SeqCst), expected, "{idle:?}, {seconds} s");
            }
        }
    }

    // For as long as the server keeps the answer, and no longer: then it would run the request again.
    #[tokio::test(start_paused = true)]
    async fn an_answer_is_asked_for_while_the_server_has_it() {
        const ID: &str = r#"<p:OperationID>uuid:"#;

        for (failures, is_answered) in [(0, true), (5, true), (usize::MAX, false)] {
            let dials = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (dialed, seen) = (std::sync::Arc::clone(&dials), std::sync::Arc::clone(&requests));
            let open = move || {
                let (client, mut server) = tokio::io::duplex(1 << 16);
                let seen = std::sync::Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut buffer = vec![0; 65536];
                    let mut asked = String::new();
                    while let Ok(n @ 1..) = server.read(&mut buffer).await {
                        asked += &String::from_utf8_lossy(buffer.get(..n).unwrap_or_default());
                        let is_whole = asked.contains("Content-Length: 0\r\n") || asked.ends_with("</s:Envelope>");
                        if !is_whole {
                            continue;
                        }
                        let answer = if let Some((_, id)) = asked.split_once("uuid:") {
                            let id = id.get(..36).unwrap_or_default().to_owned();
                            let count = {
                                let mut seen = seen.lock().unwrap();
                                seen.push((id.clone(), asked.contains(r#"mustUnderstand="true">uuid:"#)));
                                seen.len()
                            };
                            // The answer to the second one is lost.
                            if count == 2 {
                                break;
                            }
                            let body = format!("<e><Header>{ID}{id}</p:OperationID></Header></e>");
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                        } else if asked.contains("Authorization: Digest") {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned()
                        } else {
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n".to_owned()
                        };
                        asked.clear();
                        if server.write_all(answer.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
                UpstreamStream::plain(client)
            };
            let first = open();
            let dial = move || {
                let count = dialed.fetch_add(1, Ordering::SeqCst);
                let answer = if count < failures {
                    Err(std::io::ErrorKind::NetworkUnreachable.into())
                } else {
                    Ok(open())
                };
                core::future::ready(answer)
            };
            let connector = WinRmConnector::http("server", Credentials::new("a".to_owned(), "b".to_owned()))
                .with_digest()
                .with_robust_connections()
                .with_dialer(dial);
            let mut client = connector.connect_over(first, "root\\cimv2").await.unwrap();
            let request = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:w=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\" xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\"><s:Header><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process</w:ResourceURI><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</a:Action></s:Header><s:Body/></s:Envelope>";
            client.forward(request).await.unwrap();
            let start = tokio::time::Instant::now();
            let answer = client.forward(request).await;
            assert_eq!(answer.is_ok(), is_answered, "{failures}: {answer:?}");
            let requests = requests.lock().unwrap().clone();
            if is_answered {
                assert_eq!(dials.load(Ordering::SeqCst), failures + 1);
                let [(first, false), (second, false), (third, true)] = &*requests else {
                    panic!("{requests:?}");
                };
                assert_eq!(second, third);
                assert_ne!(first, second);
            } else {
                assert!(start.elapsed() <= robust::RETRY && start.elapsed() > robust::RETRY / 2);
                assert_eq!(requests.len(), 2);
                assert!(
                    !answer.unwrap_err().to_string().contains("unreachable"),
                    "how the request failed"
                );
            }
        }
    }

    /// Reads a reply that a peer writes, then hangs up (or keeps the connection open with `hold`).
    async fn reply_of(data: Vec<u8>, hold: bool) -> Result<Reply> {
        use tokio::io::AsyncWriteExt as _;
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let writer = tokio::spawn(async move {
            // A peer that never stops sending would block here; the reader must give up first.
            let _ = server.write_all(&data).await;
            if hold {
                loop {
                    if server.write_all(&[b'a'; 4096]).await.is_err() {
                        break;
                    }
                }
            }
        });
        let mut stream: Stream = Box::new(client);
        let reply = read_reply(&mut stream).await;
        drop(stream);
        let _ = writer.await;
        reply
    }

    // A close-delimited body used to read as empty, an invalid Content-Length as 0, and 100 Continue as the reply.
    #[tokio::test]
    async fn reply_framing() {
        let close = reply_of(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<s:Envelope/>".to_vec(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(close.body, b"<s:Envelope/>");
        assert!(
            reply_of(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n\r\n0123456789abcdef".to_vec(),
                false
            )
            .await
            .is_err()
        );
        let interim = reply_of(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            false,
        )
        .await
        .unwrap();
        assert_eq!((interim.status, interim.body.as_slice()), (200, &b"ok"[..]));
    }

    #[tokio::test]
    async fn hostile_replies_are_refused() {
        let ok = reply_of(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n".to_vec(),
            false,
        )
        .await
        .unwrap();
        assert_eq!((ok.status, ok.body.as_slice()), (200, &b"abcde"[..]));
        // A chunk size near usize::MAX must neither overflow nor be buffered.
        let huge = reply_of(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n".to_vec(),
            true,
        )
        .await;
        assert!(huge.is_err_and(|e| e.to_string().contains("too large")));
        // A chunk size line that never ends.
        let endless = reply_of(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(), true).await;
        assert!(endless.is_err_and(|e| e.to_string().contains("too long")));
        let length = reply_of(
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n".to_vec(),
            true,
        )
        .await;
        assert!(length.is_err_and(|e| e.to_string().contains("too large")));
        // A head that never ends.
        assert!(reply_of(b"HTTP/1.1 200 OK\r\n".to_vec(), true).await.is_err());
    }
}
