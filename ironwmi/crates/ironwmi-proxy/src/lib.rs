#![doc = include_str!("../README.md")]

#[cfg(feature = "dcom")]
pub mod dcom;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ironwmi_server::{BoxFuture, ServerConfig, Service, Session, WinRmServer};
use ironwmi_tokio::{WinRmClient, WinRmConnector};
use ironwmi_wsman::Fault;
use ironwmi_wsman::inspect::{self, RequestInfo};

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Forward it as it is.
    Allow,
    /// Answer it with a `w:AccessDenied` fault giving this reason; nothing reaches the server.
    Deny(String),
    /// Forward this envelope instead (see [`inspect::replace_text`]).
    Rewrite(String),
}

/// The rules of a proxy: checked for each request before it is forwarded, and for each response before it
/// goes back. Called on the connection's task: keep it quick (no blocking I/O).
pub trait Policy: Send + Sync + 'static {
    /// Decides on the request `envelope` of `user` (`DOMAIN\user` or `user`, as authenticated by the proxy),
    /// read as `request`.
    fn request(&self, user: &str, request: &RequestInfo, envelope: &str) -> Decision;

    /// Sees, and may change, the response to a forwarded request. Leaves it as it is by default.
    fn response(&self, user: &str, request: &RequestInfo, response: &mut String) {
        let _ = (user, request, response);
    }
}

impl<F> Policy for F
where
    F: Fn(&str, &RequestInfo, &str) -> Decision + Send + Sync + 'static,
{
    fn request(&self, user: &str, request: &RequestInfo, envelope: &str) -> Decision {
        self(user, request, envelope)
    }
}

/// A policy that forwards everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl Policy for AllowAll {
    fn request(&self, _user: &str, _request: &RequestInfo, _envelope: &str) -> Decision {
        Decision::Allow
    }
}

/// Where the requests of a user go, and with which credentials: the proxy authenticates to the server on the
/// user's behalf (credential injection), so the user never holds the server's credentials.
pub trait Upstream: Send + Sync + 'static {
    /// The connection settings for `user`; `None` refuses the user's requests.
    fn connector(&self, user: &str) -> Option<WinRmConnector>;
}

/// The same server and credentials for every user.
impl Upstream for WinRmConnector {
    fn connector(&self, _user: &str) -> Option<WinRmConnector> {
        Some(self.clone())
    }
}

impl<F> Upstream for F
where
    F: Fn(&str) -> Option<WinRmConnector> + Send + Sync + 'static,
{
    fn connector(&self, user: &str) -> Option<WinRmConnector> {
        self(user)
    }
}

/// A WinRM proxy: it authenticates clients as the WinRM server would (NTLM, message encryption, over the
/// HTTP layer of ironwmi-server), checks each request with its [`Policy`], and forwards it on a connection of
/// its own to the server [`Upstream`] gives, authenticated with other credentials. Each client connection
/// gets its own server connection, opened at its first request.
#[derive(Debug)]
pub struct WinRmProxy {
    server: WinRmServer,
}

impl WinRmProxy {
    /// Listens on `127.0.0.1` on a free port, accepting the accounts of `config`.
    pub async fn start(config: ServerConfig, upstream: impl Upstream, policy: impl Policy) -> io::Result<Self> {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        Self::bind(address, config, upstream, policy).await
    }

    /// Listens on `address`.
    pub async fn bind(
        address: SocketAddr,
        config: ServerConfig,
        upstream: impl Upstream,
        policy: impl Policy,
    ) -> io::Result<Self> {
        let service = Arc::new(ProxyService {
            upstream: Arc::new(upstream),
            policy: Arc::new(policy),
        });
        Ok(Self {
            server: WinRmServer::bind_service(address, config, service).await?,
        })
    }

    /// Listens on `address` over HTTPS, with the certificate chain `chain` (DER, the proxy's first) and its
    /// PKCS #8 key `key`; clients bind their authentication to the certificate (channel bindings), and TLS
    /// protects the messages.
    pub async fn bind_tls(
        address: SocketAddr,
        config: ServerConfig,
        upstream: impl Upstream,
        policy: impl Policy,
        chain: Vec<Vec<u8>>,
        key: Vec<u8>,
    ) -> io::Result<Self> {
        let service = Arc::new(ProxyService {
            upstream: Arc::new(upstream),
            policy: Arc::new(policy),
        });
        Ok(Self {
            server: WinRmServer::bind_service_tls(address, config, service, chain, key).await?,
        })
    }

    /// The listening address.
    pub fn address(&self) -> SocketAddr {
        self.server.address()
    }
}

/// The proxy without a listener: it serves connections the caller accepted, on any Tokio byte stream, such
/// as the WebSocket of a client that Devolutions Gateway hands over (see [`ironwmi_server::compat`] to adapt
/// a `futures` stream).
#[derive(Clone)]
pub struct ProxyHandler {
    config: Arc<ServerConfig>,
    service: Arc<ProxyService>,
}

impl core::fmt::Debug for ProxyHandler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyHandler").finish_non_exhaustive()
    }
}

impl ProxyHandler {
    /// A proxy accepting the accounts of `config`, forwarding to `upstream` what `policy` allows.
    pub fn new(config: ServerConfig, upstream: impl Upstream, policy: impl Policy) -> Self {
        Self {
            config: Arc::new(config),
            service: Arc::new(ProxyService {
                upstream: Arc::new(upstream),
                policy: Arc::new(policy),
            }),
        }
    }

    /// Serves one client connection on `stream` until the client closes it. `channel_bindings`: as
    /// [`ironwmi_server::serve_connection`] says (None over plain HTTP, the gateway's case).
    pub async fn serve<S>(&self, stream: S, channel_bindings: Option<&[u8]>) -> io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        ironwmi_server::serve_connection(stream, &self.config, self.service.as_ref(), channel_bindings).await
    }
}

struct ProxyService {
    upstream: Arc<dyn Upstream>,
    policy: Arc<dyn Policy>,
}

impl Service for ProxyService {
    fn session(&self, user: &str) -> Box<dyn Session> {
        Box::new(ProxySession {
            user: user.to_owned(),
            upstream: Arc::clone(&self.upstream),
            policy: Arc::clone(&self.policy),
            client: None,
        })
    }
}

/// The requests of one client connection, and its server connection.
struct ProxySession {
    user: String,
    upstream: Arc<dyn Upstream>,
    policy: Arc<dyn Policy>,
    client: Option<WinRmClient>,
}

impl Session for ProxySession {
    fn respond<'a>(&'a mut self, envelope: &'a str) -> BoxFuture<'a, String> {
        Box::pin(self.relay(envelope))
    }
}

fn fault(subcode: &str, reason: String) -> Fault {
    Fault {
        code: "s:Receiver".to_owned(),
        subcode: Some(subcode.to_owned()),
        reason,
        wsman_code: None,
        message: None,
    }
}

impl ProxySession {
    async fn relay(&mut self, envelope: &str) -> String {
        let request = match RequestInfo::parse(envelope) {
            Ok(request) => request,
            Err(error) => {
                let mut fault = fault("w:SchemaValidationError", format!("unreadable request: {error}"));
                fault.code = "s:Sender".to_owned();
                return inspect::fault_envelope("", &fault);
            }
        };
        let deny = |reason: &str| inspect::fault_envelope(&request.message_id, &inspect::access_denied(reason));
        let envelope = match self.policy.request(&self.user, &request, envelope) {
            Decision::Allow => envelope.to_owned(),
            Decision::Rewrite(envelope) => envelope,
            Decision::Deny(reason) => {
                tracing::info!(user = %self.user, action = %request.action, resource = %request.resource_uri, %reason, "request denied");
                return deny(&reason);
            }
        };
        if self.client.is_none() {
            let Some(connector) = self.upstream.connector(&self.user) else {
                return deny("no server for this user");
            };
            let namespace = request.namespace.as_deref().unwrap_or("root/cimv2");
            match connector.connect(namespace).await {
                Ok(client) => self.client = Some(client),
                Err(error) => {
                    tracing::warn!(user = %self.user, %error, "connecting to the server failed");
                    let fault = fault("w:InternalError", format!("the proxy cannot reach the server: {error}"));
                    return inspect::fault_envelope(&request.message_id, &fault);
                }
            }
        }
        let Some(client) = self.client.as_mut() else {
            return deny("no server connection");
        };
        let envelope = inspect::replace_text(&envelope, &["Header", "To"], client.endpoint()).unwrap_or(envelope);
        match client.forward(&envelope).await {
            Ok(mut response) => {
                self.policy.response(&self.user, &request, &mut response);
                response
            }
            Err(error) => {
                tracing::warn!(user = %self.user, %error, "forwarding failed");
                let fault = fault("w:InternalError", format!("the server did not answer: {error}"));
                inspect::fault_envelope(&request.message_id, &fault)
            }
        }
    }
}
