#![doc = include_str!("../README.md")]

#[cfg(feature = "dcom")]
pub mod dcom;

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub use ironwmi_server::{AuthMethod, ClientIdentity, KerberosService};
use ironwmi_server::{BoxFuture, ServerConfig, Service, Session, WinRmServer};
use ironwmi_tokio::{WinRmClient, WinRmConnector};

pub use ironwmi_tokio::{Dial, DialFuture, UpstreamStream};
use ironwmi_wsman::Fault;
use ironwmi_wsman::inspect::{self, Operation, RequestInfo};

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

/// Both policies in turn: the first refusal wins; a rewrite by the first is what the second sees. Responses
/// go through the first, then the second.
impl<A: Policy, B: Policy> Policy for (A, B) {
    fn request(&self, user: &str, request: &RequestInfo, envelope: &str) -> Decision {
        match self.0.request(user, request, envelope) {
            Decision::Allow => self.1.request(user, request, envelope),
            // The second judges the rewritten request, not the original one (whose classes, operation and
            // selectors may no longer be those forwarded).
            Decision::Rewrite(rewritten) => {
                let Ok(rewritten_request) = RequestInfo::parse(&rewritten) else {
                    return Decision::Deny("the rewritten request is not a valid WS-Management request".to_owned());
                };
                match self.1.request(user, &rewritten_request, &rewritten) {
                    Decision::Allow => Decision::Rewrite(rewritten),
                    other => other,
                }
            }
            deny @ Decision::Deny(_) => deny,
        }
    }

    fn response(&self, user: &str, request: &RequestInfo, response: &mut String) {
        self.0.response(user, request, response);
        self.1.response(user, request, response);
    }
}

/// A policy that lets only reads through, on either transport: gets, enumerations and data queries
/// (`Identify`, logins and refreshers too); no writes, method calls or event subscriptions. A
/// [`Policy`] for WinRM and, with feature `dcom`, a [`dcom::WmiPolicy`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ReadOnly;

impl Policy for ReadOnly {
    fn request(&self, user: &str, request: &RequestInfo, _envelope: &str) -> Decision {
        if request.operation.is_read_only() {
            Decision::Allow
        } else {
            Decision::Deny(format!("{user} may only read"))
        }
    }
}

/// A policy that refuses the requests naming one of its classes (compared without case), on either
/// transport: as the class of the resource, of an object path, in a WQL query (`FROM`, `ISA`, `ASSOCIATORS OF`)
/// or of a refresher's target. A [`Policy`] for WinRM and, with feature `dcom`, a [`dcom::WmiPolicy`].
///
/// A request on a resource whose class cannot be read (an object the proxy cannot decode, a resource URI that is
/// not a WMI class's, a query it cannot parse) is refused when classes are denied, and the refusal logged; with no
/// class denied, everything goes through.
#[derive(Debug, Clone, Default)]
pub struct DeniedClasses {
    classes: Vec<String>,
}

impl DeniedClasses {
    pub fn new<I, S>(classes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            classes: classes.into_iter().map(Into::into).collect(),
        }
    }

    /// The first of `named` that is denied.
    pub fn denied<'a>(&self, named: &'a [String]) -> Option<&'a str> {
        named
            .iter()
            .find(|class| self.classes.iter().any(|denied| denied.eq_ignore_ascii_case(class)))
            .map(String::as_str)
    }
}

/// The action of the message Windows' WinRM client sends on its `FullDuplex` resource when an operation ends.
const END_ACTION: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsman/End";

impl Policy for DeniedClasses {
    fn request(&self, _user: &str, request: &RequestInfo, _envelope: &str) -> Decision {
        if self.classes.is_empty() {
            return Decision::Allow;
        }
        let classes = request.classes();
        if let Some(class) = self.denied(&classes) {
            return Decision::Deny(format!("access to {class} is denied"));
        }
        // Pulls, releases, unsubscriptions and the `End` Windows' client sends when an operation is over continue
        // an operation already judged; Identify names nothing.
        let names_a_resource = !matches!(
            request.operation,
            Operation::Pull | Operation::Release | Operation::Unsubscribe | Operation::Identify
        ) && request.action != END_ACTION;
        if request.readable_classes().is_none() || (names_a_resource && classes.is_empty()) {
            tracing::warn!(
                operation = ?request.operation,
                resource_uri = %request.resource_uri,
                "WinRM request refused: its class cannot be read"
            );
            return Decision::Deny("the class of this request cannot be read".to_owned());
        }
        Decision::Allow
    }
}

/// Where the requests of a user go, and with which credentials: the proxy authenticates to the server on the
/// user's behalf (credential injection), so the user never holds the server's credentials.
pub trait Upstream: Send + Sync + 'static {
    /// The connection settings for `user` ([`ClientIdentity::name`]); `None` refuses the user's requests.
    fn connector(&self, user: &str) -> Option<WinRmConnector>;

    /// The connection settings for the client the proxy authenticated (account, domain or realm, and method:
    /// Basic, NTLM or Kerberos); by default [`Upstream::connector`] with [`ClientIdentity::name`].
    fn connector_for(&self, identity: &ClientIdentity) -> Option<WinRmConnector> {
        self.connector(&identity.name())
    }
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
            route: Route::Own,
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
            route: Route::Own,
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
                route: Route::Own,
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

    /// As [`ProxyHandler::serve`], forwarding over `upstream`, a connection to the server the caller opened
    /// (such as a gateway's outbound connection, to the target it selected): the proxy does not dial. It
    /// authenticates over it with the credentials of the connector [`Upstream`] gives for the client's user
    /// (NTLM or Kerberos, with its KDC proxy; CredSSP for a [`WinRmConnector::credssp`] connector) as it would
    /// over its own connection: the TLS handshake of a [`WinRmConnector::https`] connector over an
    /// [`UpstreamStream::plain`] stream, none over an [`UpstreamStream::tls`] one. The server and port of the
    /// connector name the server (SPN `HTTP/server`, TLS server name); its port is not dialed.
    ///
    /// The server closes idle connections: when `upstream` is lost, the next connection comes from the dialer of
    /// the connector ([`WinRmConnector::with_dialer`]), and without one the client's requests then fail. See
    /// [`ProxyHandler::serve_dialing`] to supply every connection.
    pub async fn serve_over<S>(
        &self,
        stream: S,
        channel_bindings: Option<&[u8]>,
        upstream: UpstreamStream,
    ) -> io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let service = self
            .service
            .with_route(Route::Stream(Arc::new(Mutex::new(Some(upstream)))));
        ironwmi_server::serve_connection(stream, &self.config, &service, channel_bindings).await
    }

    /// As [`ProxyHandler::serve_over`], with every connection to the server opened by `dial`: the first, at the
    /// client's first request, and those replacing a lost one.
    pub async fn serve_dialing<S>(&self, stream: S, channel_bindings: Option<&[u8]>, dial: impl Dial) -> io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let service = self.service.with_route(Route::Dial(Arc::new(dial)));
        ironwmi_server::serve_connection(stream, &self.config, &service, channel_bindings).await
    }
}

/// How the proxy reaches the server for one client connection.
#[derive(Clone)]
enum Route {
    /// A TCP connection of its own (or the connector's dialer).
    Own,
    /// The connection the caller supplied, used once.
    Stream(Arc<Mutex<Option<UpstreamStream>>>),
    /// Connections from the caller's dialer.
    Dial(Arc<dyn Dial>),
}

struct ProxyService {
    upstream: Arc<dyn Upstream>,
    policy: Arc<dyn Policy>,
    route: Route,
}

impl ProxyService {
    fn with_route(&self, route: Route) -> Self {
        Self {
            upstream: Arc::clone(&self.upstream),
            policy: Arc::clone(&self.policy),
            route,
        }
    }
}

impl Service for ProxyService {
    fn session(&self, user: &str) -> Box<dyn Session> {
        // ironwmi-server calls session_for; a bare name is an NTLM client.
        self.session_for(&ClientIdentity {
            user: user.to_owned(),
            domain: None,
            method: AuthMethod::Ntlm,
        })
    }

    fn session_for(&self, identity: &ClientIdentity) -> Box<dyn Session> {
        Box::new(ProxySession {
            user: identity.name(),
            identity: identity.clone(),
            upstream: Arc::clone(&self.upstream),
            policy: Arc::clone(&self.policy),
            route: self.route.clone(),
            client: None,
        })
    }
}

/// The requests of one client connection, and its server connection.
struct ProxySession {
    /// [`ClientIdentity::name`] of `identity`, as policies get it.
    user: String,
    identity: ClientIdentity,
    upstream: Arc<dyn Upstream>,
    policy: Arc<dyn Policy>,
    route: Route,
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
        cim_error: None,
    }
}

impl ProxySession {
    async fn relay(&mut self, envelope: &str) -> String {
        let request = match RequestInfo::parse(envelope) {
            Ok(request) => request,
            Err(error) => {
                tracing::info!(user = %self.user, %error, "unreadable request");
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
            let Some(connector) = self.upstream.connector_for(&self.identity) else {
                return deny("no server for this user");
            };
            let namespace = request.namespace.as_deref().unwrap_or("root/cimv2");
            let connected = match &self.route {
                Route::Own => connector.connect(namespace).await,
                Route::Dial(dial) => connector.with_shared_dialer(Arc::clone(dial)).connect(namespace).await,
                Route::Stream(slot) => {
                    let stream = slot.lock().ok().and_then(|mut slot| slot.take());
                    let Some(stream) = stream else {
                        let fault = fault("w:InternalError", "the connection to the server was used".to_owned());
                        return inspect::fault_envelope(&request.message_id, &fault);
                    };
                    connector.connect_over(stream, namespace).await
                }
            };
            match connected {
                Ok(client) => self.client = Some(client),
                Err(error) => {
                    // The client learns neither the address of the server nor what it says of the credentials.
                    tracing::warn!(user = %self.user, %error, "connecting to the server failed");
                    let fault = fault("w:InternalError", "the proxy cannot reach the server".to_owned());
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
                let fault = fault("w:InternalError", "the server did not answer".to_owned());
                inspect::fault_envelope(&request.message_id, &fault)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ironwmi_wsman::inspect::{RequestInfo, replace_text};
    use ironwmi_wsman::request;

    use super::{Decision, DeniedClasses, END_ACTION, Policy};

    struct ToDenied;
    impl Policy for ToDenied {
        fn request(&self, _user: &str, _request: &RequestInfo, envelope: &str) -> Decision {
            Decision::Rewrite(
                replace_text(
                    envelope,
                    &["Body", "Enumerate", "Filter"],
                    "SELECT * FROM Win32_Process",
                )
                .unwrap(),
            )
        }
    }

    // A request on a resource whose class could not be read went through a class policy.
    #[test]
    fn a_request_whose_class_cannot_be_read_is_denied_by_a_class_policy() {
        let settings = ironwmi_wsman::Settings::new("http://proxy:5985/wsman");
        let parse = |request: ironwmi_wsman::Request| {
            let envelope = request.envelope(&settings, "uuid:1");
            (RequestInfo::parse(&envelope).unwrap(), envelope)
        };
        let deny = DeniedClasses::new(["Win32_Process"]);
        let shell = parse(request::get(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd",
            &[],
        ));
        let unreadable = parse(request::enumerate_wql("root\\cimv2", "SELECT", 10));
        for (request, envelope) in [&shell, &unreadable] {
            assert!(matches!(deny.request("alice", request, envelope), Decision::Deny(_)));
            // No class denied: transparent.
            assert_eq!(
                DeniedClasses::default().request("alice", request, envelope),
                Decision::Allow
            );
        }
        // Operations naming no resource, and readable ones, go through.
        let envelope = request::identify_envelope();
        let identify = RequestInfo::parse(&envelope).unwrap();
        assert_eq!(deny.request("alice", &identify, &envelope), Decision::Allow);
        let end = format!(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
             xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
             xmlns:w=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\"><s:Header>\
             <a:Action>{END_ACTION}</a:Action><a:MessageID>uuid:2</a:MessageID>\
             <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wsman/FullDuplex</w:ResourceURI>\
             </s:Header><s:Body/></s:Envelope>"
        );
        let end_request = RequestInfo::parse(&end).unwrap();
        assert_eq!(deny.request("alice", &end_request, &end), Decision::Allow);
        let (query, envelope) = parse(request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Service", 10));
        assert_eq!(deny.request("alice", &query, &envelope), Decision::Allow);
    }

    // Where the server reads a class that the policy cannot be sure of, the class of the resource does not vouch for it.
    #[test]
    fn what_the_policy_cannot_read_for_sure_is_denied() {
        let settings = ironwmi_wsman::Settings::new("http://proxy:5985/wsman");
        let deny = DeniedClasses::new(["Win32_Process"]);
        let allowed = |envelope: String| {
            deny.request("alice", &RequestInfo::parse(&envelope).unwrap(), &envelope) == Decision::Allow
        };
        let query = |wql: &str| {
            request::enumerate_wql("root\\cimv2", wql, 10)
                .envelope(&settings, "uuid:1")
                .replace("root/cimv2/*", "root/cimv2/Win32_Service")
        };
        assert!(!allowed(query("SELECT")));
        assert!(!allowed(query(
            r#"ASSOCIATORS OF {Win32_Process.Handle="4} WHERE ResultClass = Win32_Service"#
        )));
        assert!(!allowed(
            query("SELECT * FROM Win32_Process").replace(request::WQL_DIALECT, "http://example.com/dialect")
        ));
        for class in ["Win32%5FProcess", "Win32_Process?Handle=4", "cimv2\\Win32_Process"] {
            let uri = format!("{}root/cimv2/{class}", request::WMI_RESOURCE_PREFIX);
            assert!(
                !allowed(request::get(&uri, &[]).envelope(&settings, "uuid:1")),
                "{class}"
            );
        }
        for wql in [
            "SELECT * FROM Win32_Service WHERE Name = 'Win32_Process' AND State<>'Stopped'",
            "select*from Win32_Service",
            "SELECT * FROM meta_class WHERE __this ISA \"CIM_Service\"",
            r"ASSOCIATORS OF {\\.\root\cimv2:Win32_Service.Name='a}b'} WHERE ClassDefsOnly",
            "REFERENCES OF {Win32_Service='a'}WHERE ResultClass=Win32_DependentService",
            "SELECT * FROM __InstanceModificationEvent WITHIN 1 WHERE TargetInstance ISA \"Win32_Service\" GROUP WITHIN 5 HAVING NumberOfEvents > 3",
            r"SELECT * FROM RegistryKeyChangeEvent WHERE Hive = 'HKEY_LOCAL_MACHINE' AND KeyPath = 'SOFTWARE\\Win32_Process'",
        ] {
            assert!(allowed(query(wql)), "{wql}");
        }
    }

    // The second policy used to judge the original request: a rewrite to a denied class went through.
    #[test]
    fn the_second_policy_sees_the_rewritten_request() {
        let envelope = request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Service", 10)
            .envelope(&ironwmi_wsman::Settings::new("http://proxy:5985/wsman"), "uuid:1");
        let original = RequestInfo::parse(&envelope).unwrap();
        let chain = (ToDenied, DeniedClasses::new(["Win32_Process"]));
        assert!(matches!(
            chain.request("alice", &original, &envelope),
            Decision::Deny(_)
        ));
    }
}
