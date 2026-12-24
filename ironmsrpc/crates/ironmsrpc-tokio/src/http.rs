//! `ncacn_http`: RPC over HTTP ([MS-RPCH]).
//!
//! - [`HttpTransport::through_proxy`]: RPC over HTTP v2 through an RPC proxy (`/rpc/rpcproxy.dll`): an IN channel
//!   (`RPC_IN_DATA`) and an OUT channel (`RPC_OUT_DATA`) on two HTTP connections, set up with CONN/A1, CONN/B1,
//!   CONN/A3 and CONN/C2. The caller provides the two connections (TCP, or TLS for `https`).
//! - [`HttpTransport::direct`]: RPC over HTTP v2 straight to the server's `ncacn_http` endpoint (port 593 for the
//!   endpoint mapper), the client playing the proxies' part: CONN/A2 on the OUT connection, CONN/B2 on the IN
//!   connection, then CONN/C1.
//! - [`connect_v1`]: RPC over HTTP v1 to the server's endpoint: after the legacy server response, plain
//!   connection-oriented RPC on one TCP connection.
//!
//! - The server side, for an RPC server or a proxy accepting RPC over HTTP: [`HttpChannels`] pairs the IN and
//!   OUT connections of v2 virtual connections into an [`HttpServerTransport`]; [`accept_v1`] serves v1.
//! - The RPC proxy's side: [`RpcProxyChannels`] takes the client's `RPC_IN_DATA` and `RPC_OUT_DATA`
//!   connections, authenticates them ([`HttpAuthenticator`]) and pairs them into a [`ProxiedConnection`].
//! - HTTP authentication to the proxy: Basic ([`ProxyOptions::authorization`]), NTLM or Negotiate
//!   ([`ProxyOptions::auth`], a [`ProxyAuth`]).
//!
//! The transport acknowledges what it receives on the OUT channel (flow control). Through a proxy reached with
//! [`HttpTransport::connect_proxy`], it recycles channels ([MS-RPCH] 3.2.2.5.5 to 3.2.2.5.12): the IN channel
//! when its content length is nearly used up, the OUT channel when the proxy asks. Opened on two given streams
//! ([`HttpTransport::through_proxy`]) or straight to the server ([`HttpTransport::direct`]), it cannot open new
//! connections, and a virtual connection lasts as long as its channels.

use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, FlowControlAck, RtsCommand, RtsPdu};

use crate::flow::{SendWindow, acknowledge_sent, read_acks, receive_window};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, oneshot, watch};
use tokio::time::Instant;

use crate::dcom::new_cid;
pub use crate::http_auth::{
    ChannelBinding, HttpAcceptor, HttpAuthStep, HttpAuthenticator, ProxyAuth, ProxyAuthFactory, tls_server_end_point,
};
pub use crate::http_proxy::{
    ChannelRecycling, ProxiedConnection, ProxyServerReader, ProxyServerTransport, ProxyServerWriter, RpcProxyChannels,
};
use crate::http_server::{AbortOnDrop, drain};
pub use crate::http_server::{HttpChannels, HttpServerReader, HttpServerTransport, HttpServerWriter, accept_v1};
use crate::transport::{StreamTransport, TcpTransport, Transport, TransportReader, TransportWriter, read_pdu};
use crate::{Error, Result};

type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// The legacy server response ([MS-RPCH] 2.1.1.2.1, 2.1.2.2.1).
const LEGACY_SERVER_RESPONSE: &[u8] = b"ncacn_http/1.0";
/// The receive window of the OUT channel.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The content length of the IN channel request, and the lifetime of the channels.
const CHANNEL_LIFETIME: u32 = 0x4000_0000;
/// Connection time-out announced to the server, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;
/// The body of an echo request, as Windows clients send it ([MS-RPCH] 2.1.2.1.5, note 12).
const ECHO_BODY: [u8; 4] = [0xF8, 0xE8, 0x18, 0x08];
/// Keep-alive interval asked of the inbound proxy, in milliseconds.
const KEEPALIVE: u32 = 300_000;

/// The smallest content length of an IN channel request ([MS-RPCH] 2.1.2.1.1).
const MIN_CHANNEL_LIFETIME: u32 = 128 * 1024;
/// What the IN channel keeps for the PDUs that close it (IN_R1/A5) and the acknowledgments sent meanwhile.
const IN_RESERVE: u64 = 4096;
/// How long the proxy may take to answer, by default (`ProxyOptions::timeout`).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// The IN channel, shared by the writer and the acknowledgments of the OUT channel.
struct InChannel {
    writer: BoxWrite,
    /// What the IN channel request's content length still allows, through a proxy.
    remaining: Option<u64>,
    /// The latest acknowledgment, kept for the successor while the channel recycles for want of room.
    deferred_ack: Option<Vec<u8>>,
    /// Read what the proxy answers on the connection, and on its predecessor's: these stay open with their reading.
    readings: Vec<AbortOnDrop>,
}

impl InChannel {
    async fn write(&mut self, pdu: &[u8]) -> Result<()> {
        if let Some(remaining) = &mut self.remaining {
            let len = pdu.len() as u64;
            if len > *remaining {
                return Err(Error::protocol("the IN channel's content length is used up"));
            }
            *remaining -= len;
        }
        self.writer.write_all(pdu).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

type SharedIn = Arc<Mutex<InChannel>>;

/// Where flow control acknowledgments of the OUT channel go.
enum AckSink {
    /// Through the IN channel, to the outbound proxy.
    InChannel(SharedIn),
    /// Straight to the server, on the OUT connection.
    OutConnection(BoxWrite),
}

/// A connection to the RPC proxy.
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ProxyStream for T {}

/// A connection to the RPC proxy, with the certificate of a TLS proxy.
pub struct ProxyConnection {
    pub stream: Box<dyn ProxyStream>,
    /// The proxy's TLS certificate (DER), to which the authentication of the connection is bound
    /// (`tls-server-end-point` channel binding, as an RPC proxy with Extended Protection requires).
    pub server_certificate: Option<Vec<u8>>,
}

impl ProxyConnection {
    /// A connection without TLS, or whose authentication is not bound to it.
    pub fn new(stream: impl ProxyStream + 'static) -> Self {
        Self {
            stream: Box::new(stream),
            server_certificate: None,
        }
    }

    /// A TLS connection to the proxy, whose certificate is `server_certificate` (DER).
    pub fn tls(stream: impl ProxyStream + 'static, server_certificate: Vec<u8>) -> Self {
        Self {
            stream: Box::new(stream),
            server_certificate: Some(server_certificate),
        }
    }

    /// The `SEC_CHANNEL_BINDINGS` of the connection, if it is TLS.
    fn channel_bindings(&self) -> Option<Vec<u8>> {
        self.server_certificate.as_deref().map(tls_server_end_point)
    }
}

impl core::fmt::Debug for ProxyConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyConnection")
            .field("tls", &self.server_certificate.is_some())
            .finish_non_exhaustive()
    }
}

/// The future of [`ProxyConnector::connect`].
pub type ProxyConnecting<'a> = Pin<Box<dyn Future<Output = io::Result<ProxyConnection>> + Send + 'a>>;

/// Opens connections to the RPC proxy (TCP, or TLS for `https`): the two channels of the virtual connection,
/// then one for each recycled channel.
pub trait ProxyConnector: Send + Sync {
    fn connect(&self) -> ProxyConnecting<'_>;
}

/// Plain TCP connections to the proxy (`http`).
#[derive(Debug, Clone)]
pub struct TcpProxyConnector {
    pub host: String,
    pub port: u16,
}

impl TcpProxyConnector {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

impl ProxyConnector for TcpProxyConnector {
    fn connect(&self) -> ProxyConnecting<'_> {
        Box::pin(async move {
            let stream = TcpStream::connect((self.host.as_str(), self.port)).await?;
            stream.set_nodelay(true)?;
            Ok(ProxyConnection::new(stream))
        })
    }
}

/// TLS connections to the proxy (`https`), with rustls; their authentication is bound to the proxy's
/// certificate.
#[cfg(feature = "kdc-proxy")]
#[derive(Debug, Clone)]
pub struct TlsProxyConnector {
    pub host: String,
    pub port: u16,
    /// An extra trusted certificate (DER, or PEM with one or more certificates), on top of the system's roots.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, not the system's roots.
    pub exclude_system_roots: bool,
}

#[cfg(feature = "kdc-proxy")]
impl TlsProxyConnector {
    /// Connections to `host:port` (443 for IIS), verified against the system's roots.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            ca_certificate: None,
            exclude_system_roots: false,
        }
    }

    /// Trusts `ca_certificate` (DER or PEM) too, or only it with `exclusive`.
    #[must_use]
    pub fn with_ca_certificate(mut self, ca_certificate: Vec<u8>, exclusive: bool) -> Self {
        self.ca_certificate = Some(ca_certificate);
        self.exclude_system_roots = exclusive;
        self
    }
}

#[cfg(feature = "kdc-proxy")]
impl ProxyConnector for TlsProxyConnector {
    fn connect(&self) -> ProxyConnecting<'_> {
        Box::pin(async move {
            let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
            tcp.set_nodelay(true)?;
            let options = crate::kdc_proxy::KdcProxyOptions {
                ca_certificate: self.ca_certificate.clone(),
                exclude_system_roots: self.exclude_system_roots,
                ..Default::default()
            };
            let tls = crate::kdc_proxy::tls::connect(tcp, &self.host, &options).await?;
            let certificate = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.to_vec())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the RPC proxy sent no certificate"))?;
            Ok(ProxyConnection::tls(tls, certificate))
        })
    }
}

/// What the two halves of a virtual connection through a proxy share to recycle its channels.
struct Recycler {
    connector: Arc<dyn ProxyConnector>,
    options: ProxyOptions,
    connection: Uuid,
    /// The writer's IN channel recycling, waiting for IN_R1/A4 or IN_R2/A4 on the OUT channel.
    /// The IN channel's new receive window goes with it.
    in_a4: StdMutex<Option<oneshot::Sender<Option<u32>>>>,
    /// Since when the reader waits for a PDU; `None` while nobody receives.
    receiving_since: StdMutex<Option<Instant>>,
}

/// The reader waits for a PDU until this is dropped.
struct Receiving(Option<Arc<Recycler>>);

impl Receiving {
    fn new(recycler: Option<Arc<Recycler>>) -> Self {
        if let Some(recycler) = &recycler {
            recycler.set_receiving(Some(Instant::now()));
        }
        Self(recycler)
    }
}

impl Drop for Receiving {
    fn drop(&mut self) {
        if let Some(recycler) = &self.0 {
            recycler.set_receiving(None);
        }
    }
}

impl Recycler {
    fn set_receiving(&self, since: Option<Instant>) {
        *self.receiving_since.lock().unwrap_or_else(PoisonError::into_inner) = since;
    }

    /// Waits for IN_R1/A4, which the reader takes from the OUT channel. The time during which nobody receives does not
    /// count: the answer may have come, behind a response that its caller takes its time with.
    async fn in_answer(&self, mut answer: oneshot::Receiver<Option<u32>>) -> Result<Option<u32>> {
        let limit = self.options.recycle_timeout;
        let start = Instant::now();
        let mut deadline = start + limit;
        loop {
            if let Ok(answer) = tokio::time::timeout_at(deadline, &mut answer).await {
                return answer.map_err(|_| Error::protocol("the OUT channel ended during the IN channel recycling"));
            }
            let since = *self.receiving_since.lock().unwrap_or_else(PoisonError::into_inner);
            deadline = since.map_or_else(Instant::now, |since| since.max(start)) + limit;
            if deadline <= Instant::now() {
                return Err(Error::protocol("the proxy did not answer the IN channel recycling"));
            }
        }
    }

    /// Opens a connection to the proxy and authenticates it, within the recycling time-out: a connection that
    /// never completes (a dropped SYN, a proxy that does not answer the authentication) fails the recycling.
    async fn open(&self, method: &str) -> Result<Box<dyn ProxyStream>> {
        let open = async {
            let connection = self.connector.connect().await?;
            let bindings = connection.channel_bindings();
            let mut stream = connection.stream;
            if let Some(auth) = &self.options.auth {
                auth.authenticate(&mut stream, bindings.as_deref(), |a| self.options.echo(method, a))
                    .await?;
            }
            Ok(stream)
        };
        tokio::time::timeout(self.options.recycle_timeout, open)
            .await
            .map_err(|_| Error::protocol("the successor channel to the RPC proxy did not open in time"))?
    }
}

/// Where the reader is in the recycling of the OUT channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutState {
    /// Waiting for OUT_R1/A6 or OUT_R2/A6.
    A6,
    /// Waiting for OUT_R1/A10.
    A10,
    /// Waiting for OUT_R2/B3.
    B3,
}

/// The successor OUT channel, while it is being set up.
struct OutSuccessor {
    cookie: Uuid,
    read: BoxRead,
    write: BoxWrite,
    state: OutState,
}

/// RPC over HTTP v2: a virtual connection made of an IN and an OUT channel.
pub struct HttpTransport {
    reader: HttpReader,
    writer: HttpWriter,
}

impl core::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpTransport").finish_non_exhaustive()
    }
}

/// How to reach the server through an RPC proxy.
#[derive(Clone)]
pub struct ProxyOptions {
    /// The `Host` header: the proxy's name.
    pub proxy_host: String,
    /// The server and its `ncacn_http` port, as the proxy resolves them (`server:593`).
    pub server: String,
    pub port: u16,
    /// The proxy's path, by default `/rpc/rpcproxy.dll`.
    pub path: String,
    /// An `Authorization` header value for the proxy (`Basic ...`), sent with each request, if it needs one.
    pub authorization: Option<String>,
    /// NTLM or Negotiate authentication of each connection to the proxy, before its channel request.
    pub auth: Option<ProxyAuth>,
    /// The content length of IN channel requests: the IN channel is recycled when it is used up. 1 GiB by default,
    /// as Windows clients; at least 128 KiB.
    pub channel_lifetime: u32,
    /// How long the opening of the virtual connection may take, with the authentication of its channels; 30 s
    /// by default.
    pub timeout: Duration,
    /// How long each step of a channel recycling may wait for the proxy before the virtual connection fails; 30 s
    /// by default.
    pub recycle_timeout: Duration,
}

/// Without the password of `authorization`, nor the path, which can have a token in it.
impl core::fmt::Debug for ProxyOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyOptions")
            .field("proxy_host", &self.proxy_host)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("authorization", &self.authorization.as_ref().map(|_| "<redacted>"))
            .field("auth", &self.auth)
            .field("channel_lifetime", &self.channel_lifetime)
            .field("timeout", &self.timeout)
            .field("recycle_timeout", &self.recycle_timeout)
            .finish_non_exhaustive()
    }
}

impl ProxyOptions {
    pub fn new(proxy_host: impl Into<String>, server: impl Into<String>, port: u16) -> Self {
        Self {
            proxy_host: proxy_host.into(),
            server: server.into(),
            port,
            path: String::from("/rpc/rpcproxy.dll"),
            authorization: None,
            auth: None,
            channel_lifetime: CHANNEL_LIFETIME,
            timeout: ANSWER_TIMEOUT,
            recycle_timeout: ANSWER_TIMEOUT,
        }
    }

    fn request(&self, method: &str, content_length: u32) -> Vec<u8> {
        self.head(method, content_length, self.authorization.as_deref())
    }

    /// An echo request ([MS-RPCH] 2.1.2.1.5) carrying an authentication leg, with the body of Windows clients
    /// (IIS answers an empty one with 500).
    fn echo(&self, method: &str, authorization: &str) -> Vec<u8> {
        let mut request = self.head(method, ECHO_BODY.len() as u32, Some(authorization));
        request.extend_from_slice(&ECHO_BODY);
        request
    }

    fn head(&self, method: &str, content_length: u32, authorization: Option<&str>) -> Vec<u8> {
        let mut request = format!(
            "{method} {}?{}:{} HTTP/1.1\r\nAccept: application/rpc\r\nCache-Control: no-cache\r\n\
             Connection: Keep-Alive\r\nContent-Length: {content_length}\r\nHost: {}\r\nPragma: No-cache\r\n\
             User-Agent: MSRPC\r\n",
            self.path, self.server, self.port, self.proxy_host
        );
        if let Some(authorization) = authorization {
            request.push_str("Authorization: ");
            request.push_str(authorization);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        request.into_bytes()
    }
}

async fn read_legacy_response<R: AsyncRead + Unpin>(stream: &mut R) -> Result<()> {
    let mut banner = [0; LEGACY_SERVER_RESPONSE.len()];
    stream.read_exact(&mut banner).await?;
    if banner != LEGACY_SERVER_RESPONSE {
        return Err(Error::protocol(
            "the server did not send the ncacn_http legacy server response",
        ));
    }
    Ok(())
}

/// Reads an RTS PDU, skipping pings and acknowledgments.
async fn read_rts<R: AsyncRead + Unpin>(stream: &mut R, what: &str) -> Result<RtsPdu> {
    loop {
        let pdu = read_pdu(stream).await?;
        if !RtsPdu::is_rts(&pdu) {
            return Err(Error::protocol(format!("a data PDU instead of {what}")));
        }
        let rts = RtsPdu::decode(&pdu)?;
        if rts.flags & (rts::flags::PING | rts::flags::OTHER_CMD) != 0 {
            continue;
        }
        return Ok(rts);
    }
}

/// Reads an HTTP response header; fails unless the status is 200.
async fn read_http_response<R: AsyncRead + Unpin>(stream: &mut R) -> Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err(Error::protocol("HTTP response header too long"));
        }
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status = head.lines().next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(Error::protocol(format!("the RPC proxy answered {status}")));
    }
    Ok(())
}

impl HttpTransport {
    /// RPC over HTTP v2 through an RPC proxy, on two connections to it (`in_channel` and `out_channel`). The
    /// channels are not recycled: use [`connect_proxy`](Self::connect_proxy) for virtual connections that outlive
    /// them.
    pub async fn through_proxy<I, O>(in_channel: I, out_channel: O, options: &ProxyOptions) -> Result<Self>
    where
        I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        tokio::time::timeout(
            options.timeout,
            Self::open_through_proxy(
                ProxyConnection::new(in_channel),
                ProxyConnection::new(out_channel),
                options,
                None,
            ),
        )
        .await
        .map_err(|_| Error::protocol("the RPC proxy did not open the virtual connection in time"))?
    }

    /// RPC over HTTP v2 through an RPC proxy, on connections from `connector`: two for the virtual connection,
    /// and one for each channel it recycles. Reading must go on while writing (as [`RpcClient`](crate::RpcClient)
    /// does): the recycling of the IN channel waits for the proxy's answer on the OUT channel.
    pub async fn connect_proxy(connector: Arc<dyn ProxyConnector>, options: &ProxyOptions) -> Result<Self> {
        tokio::time::timeout(options.timeout, async {
            let out_channel = connector.connect().await?;
            let in_channel = connector.connect().await?;
            Self::open_through_proxy(in_channel, out_channel, options, Some(connector)).await
        })
        .await
        .map_err(|_| Error::protocol("the RPC proxy did not open the virtual connection in time"))?
    }

    async fn open_through_proxy(
        in_channel: ProxyConnection,
        out_channel: ProxyConnection,
        options: &ProxyOptions,
        connector: Option<Arc<dyn ProxyConnector>>,
    ) -> Result<Self> {
        let (in_bindings, out_bindings) = (in_channel.channel_bindings(), out_channel.channel_bindings());
        let (mut in_channel, mut out_channel) = (in_channel.stream, out_channel.stream);
        let lifetime = options.channel_lifetime;
        if lifetime < MIN_CHANNEL_LIFETIME {
            return Err(Error::protocol("the IN channel lifetime is below 128 KiB"));
        }
        if let Some(auth) = &options.auth {
            auth.authenticate(&mut out_channel, out_bindings.as_deref(), |a| {
                options.echo("RPC_OUT_DATA", a)
            })
            .await?;
            auth.authenticate(&mut in_channel, in_bindings.as_deref(), |a| {
                options.echo("RPC_IN_DATA", a)
            })
            .await?;
        }
        let connection = new_cid();
        let in_cookie = new_cid();
        let out_cookie = new_cid();
        let (in_read, mut in_write) = tokio::io::split(in_channel);
        let (mut out_read, mut out_write) = tokio::io::split(out_channel);

        let mut out_request = options.request("RPC_OUT_DATA", 76);
        out_request.extend_from_slice(&RtsPdu::conn_a1(connection, out_cookie, RECEIVE_WINDOW).encode());
        out_write.write_all(&out_request).await?;
        out_write.flush().await?;
        let b1 = RtsPdu::conn_b1(connection, in_cookie, lifetime, KEEPALIVE, new_cid()).encode();
        let mut in_request = options.request("RPC_IN_DATA", lifetime);
        in_request.extend_from_slice(&b1);
        in_write.write_all(&in_request).await?;
        in_write.flush().await?;

        read_http_response(&mut out_read).await?;
        read_rts(&mut out_read, "CONN/A3").await?;
        let c2 = read_rts(&mut out_read, "CONN/C2").await?;
        if c2.commands.len() != 3 {
            return Err(Error::protocol("unexpected RTS PDU instead of CONN/C2"));
        }
        // The inbound proxy's receive window, for the IN channel ([MS-RPCH] 3.2.2.5.6).
        let in_window = Arc::new(SendWindow::new(
            in_cookie,
            receive_window(&c2).unwrap_or(RECEIVE_WINDOW),
        ));
        // The proxy answers the IN channel only on errors: drain it so that it does not fill up.
        let reading = AbortOnDrop(tokio::spawn(drain(Box::new(in_read))));
        // The OUT channel's request body is complete: nothing else is written on it.
        drop(out_write);
        let in_channel = Arc::new(Mutex::new(InChannel {
            writer: Box::new(in_write),
            remaining: Some(u64::from(lifetime) - b1.len() as u64),
            deferred_ack: None,
            readings: vec![reading],
        }));
        let recycler = connector.map(|connector| {
            Arc::new(Recycler {
                connector,
                options: options.clone(),
                connection,
                in_a4: StdMutex::new(None),
                receiving_since: StdMutex::new(None),
            })
        });
        let in_recycling = recycler.clone().map(|recycler| {
            Arc::new(InRecycling {
                recycler,
                in_channel: Arc::clone(&in_channel),
                in_window: Arc::clone(&in_window),
                in_cookie: Mutex::new(in_cookie),
                started: AtomicBool::new(false),
                failure: watch::Sender::new(None),
            })
        });
        Ok(Self {
            reader: HttpReader {
                out: Box::new(out_read),
                acks: AckSink::InChannel(Arc::clone(&in_channel)),
                in_window: Arc::clone(&in_window),
                out_cookie,
                received: 0,
                unacknowledged: 0,
                recycler,
                in_recycling: in_recycling.clone(),
                successor: None,
                ack_failure: None,
            },
            writer: HttpWriter {
                in_channel,
                in_window,
                in_recycling,
            },
        })
    }

    /// RPC over HTTP v2 directly to the server's `ncacn_http` endpoint, such as port 593.
    pub async fn direct(host: &str, port: u16) -> Result<Self> {
        let out_channel = TcpStream::connect((host, port)).await?;
        out_channel.set_nodelay(true)?;
        let in_channel = TcpStream::connect((host, port)).await?;
        in_channel.set_nodelay(true)?;
        let client = in_channel.local_addr().ok().map(|a| a.ip());
        Self::open_direct(in_channel, out_channel, client).await
    }

    /// Like [`direct`](Self::direct), on two connections to that endpoint that the caller opened: through a tunnel or,
    /// in tests, in memory.
    pub async fn direct_on<I, O>(in_channel: I, out_channel: O) -> Result<Self>
    where
        I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::open_direct(in_channel, out_channel, None).await
    }

    /// `client` is the address that the server is told, if it is known.
    async fn open_direct<I, O>(in_channel: I, out_channel: O, client: Option<IpAddr>) -> Result<Self>
    where
        I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let connection = new_cid();
        let in_cookie = new_cid();
        let out_cookie = new_cid();
        let client = client.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let (mut out_read, mut out_write) = tokio::io::split(out_channel);
        let (mut in_read, mut in_write) = tokio::io::split(in_channel);
        read_legacy_response(&mut out_read).await?;
        read_legacy_response(&mut in_read).await?;

        out_write
            .write_all(&RtsPdu::conn_a2(connection, out_cookie, CHANNEL_LIFETIME, RECEIVE_WINDOW).encode())
            .await?;
        out_write.flush().await?;
        in_write
            .write_all(
                &RtsPdu::conn_b2(
                    connection,
                    in_cookie,
                    RECEIVE_WINDOW,
                    CONNECTION_TIMEOUT,
                    new_cid(),
                    client,
                )
                .encode(),
            )
            .await?;
        in_write.flush().await?;
        let c1 = read_rts(&mut out_read, "CONN/C1").await?;
        if c1.commands.len() != 3 {
            return Err(Error::protocol("unexpected RTS PDU instead of CONN/C1"));
        }
        // The server answers CONN/B2 with CONN/B3 on the IN connection, with its receive window, then acknowledges
        // what it receives there.
        let b3 = read_rts(&mut in_read, "CONN/B3").await?;
        let in_window = Arc::new(SendWindow::new(
            in_cookie,
            receive_window(&b3).unwrap_or(RECEIVE_WINDOW),
        ));
        let reading = AbortOnDrop(tokio::spawn(read_acks(Box::new(in_read), Arc::clone(&in_window))));
        Ok(Self {
            reader: HttpReader {
                out: Box::new(out_read),
                acks: AckSink::OutConnection(Box::new(out_write)),
                in_window: Arc::clone(&in_window),
                out_cookie,
                received: 0,
                unacknowledged: 0,
                recycler: None,
                in_recycling: None,
                successor: None,
                ack_failure: None,
            },
            writer: HttpWriter {
                in_channel: Arc::new(Mutex::new(InChannel {
                    writer: Box::new(in_write),
                    remaining: None,
                    deferred_ack: None,
                    readings: vec![reading],
                })),
                in_window,
                in_recycling: None,
            },
        })
    }
}

/// Reads and drops what a channel sends back.
/// The OUT channel.
pub struct HttpReader {
    out: BoxRead,
    acks: AckSink,
    /// The IN channel's window, which the acknowledgments on the OUT channel open.
    in_window: Arc<SendWindow>,
    out_cookie: Uuid,
    received: u32,
    unacknowledged: u32,
    recycler: Option<Arc<Recycler>>,
    in_recycling: Option<Arc<InRecycling>>,
    /// The successor OUT channel, during its recycling.
    successor: Option<OutSuccessor>,
    /// Why the acknowledgments can no longer go: the server may have closed the connection after its last answers, which
    /// are still read.
    ack_failure: Option<io::Error>,
}

impl core::fmt::Debug for HttpReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpReader")
            .field("received", &self.received)
            .field("recycling", &self.successor.as_ref().map(|s| s.state))
            .finish_non_exhaustive()
    }
}

/// The IN channel.
pub struct HttpWriter {
    in_channel: SharedIn,
    in_window: Arc<SendWindow>,
    in_recycling: Option<Arc<InRecycling>>,
}

/// The recycling of the IN channel, which the writer does before a PDU that would not fit, and the reader starts
/// when its acknowledgments use the content length up while nothing is sent.
struct InRecycling {
    recycler: Arc<Recycler>,
    in_channel: SharedIn,
    in_window: Arc<SendWindow>,
    /// The channel's cookie. Locked for a whole recycling, and from the room that an RPC PDU takes in the window to its
    /// writing. Not while the writer waits for room: the proxy may be waiting itself for an acknowledgment that only the
    /// successor of a channel that is used up can carry.
    in_cookie: Mutex<Uuid>,
    /// The reader asked for a recycling that has not begun.
    started: AtomicBool,
    /// Why a recycling that the reader asked for failed, for the reader.
    failure: watch::Sender<Option<String>>,
}

impl core::fmt::Debug for HttpWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpWriter").finish_non_exhaustive()
    }
}

impl Transport for HttpTransport {
    type Reader = HttpReader;
    type Writer = HttpWriter;

    fn split(self) -> (Self::Reader, Self::Writer) {
        (self.reader, self.writer)
    }
}

/// The RTS PDUs of channel recycling the client receives on the OUT channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recycling {
    /// OUT_R1/A2 or OUT_R2/A2: the proxy recycles the OUT channel.
    OutA2,
    OutR1A6,
    OutR1A10,
    OutR2A6,
    OutR2B3,
    /// IN_R1/A4 or IN_R2/A4: the proxy took the successor IN channel.
    InA4,
}

impl Recycling {
    fn of(rts: &RtsPdu) -> Option<Self> {
        let to_client =
            matches!(rts.commands.first(), Some(RtsCommand::Destination(d)) if *d == rts::destination::CLIENT);
        let ance = rts.commands.contains(&RtsCommand::Ance);
        let count = rts.commands.len();
        Some(match rts.flags {
            rts::flags::RECYCLE_CHANNEL if to_client => Self::OutA2,
            rts::flags::OUT_CHANNEL if to_client => Self::OutR1A6,
            rts::flags::NONE if to_client && ance => Self::OutR2A6,
            rts::flags::NONE if to_client && (count == 1 || count == 4) => Self::InA4,
            rts::flags::NONE if ance && count == 1 => Self::OutR1A10,
            rts::flags::EOF if ance && count == 1 => Self::OutR2B3,
            _ => return None,
        })
    }
}

impl HttpReader {
    /// Acknowledges the data received once half of the window is used ([MS-RPCH] 3.2.1.1.5.1.2).
    async fn acknowledge(&mut self, len: u32) -> Result<()> {
        self.received = self.received.wrapping_add(len);
        self.unacknowledged = self.unacknowledged.saturating_add(len);
        if self.unacknowledged < RECEIVE_WINDOW / 2 {
            return Ok(());
        }
        self.unacknowledged = 0;
        let ack = FlowControlAck {
            bytes_received: self.received,
            available_window: RECEIVE_WINDOW,
            channel_cookie: self.out_cookie,
        };
        tracing::debug!(
            bytes_received = self.received,
            "flow control acknowledgment of the OUT channel"
        );
        match &mut self.acks {
            AckSink::InChannel(in_channel) => {
                let pdu = RtsPdu::flow_control_ack_to(rts::destination::OUT_PROXY, ack).encode();
                let mut in_channel = in_channel.lock().await;
                match &self.in_recycling {
                    // It counts everything received, so it stands for those before it. The proxy sends no more
                    // than the window until it comes, however long the successor takes.
                    Some(recycling) if in_channel.remaining.is_some_and(|r| r < IN_RESERVE / 2) => {
                        in_channel.deferred_ack = Some(pdu);
                        recycling.start();
                        Ok(())
                    }
                    _ => in_channel.write(&pdu).await,
                }
            }
            AckSink::OutConnection(writer) => {
                writer.write_all(&RtsPdu::flow_control_ack(ack).encode()).await?;
                writer.flush().await?;
                Ok(())
            }
        }
    }

    /// Sends an RTS PDU to the server through the IN channel.
    async fn send_in(&mut self, pdu: &RtsPdu) -> Result<()> {
        match &mut self.acks {
            AckSink::InChannel(in_channel) => in_channel.lock().await.write(&pdu.encode()).await,
            AckSink::OutConnection(_) => Err(Error::protocol("channel recycling on a direct virtual connection")),
        }
    }

    fn successor(&mut self, expected: OutState, what: &str) -> Result<&mut OutSuccessor> {
        match &mut self.successor {
            Some(successor) if successor.state == expected => Ok(successor),
            _ => Err(Error::protocol(format!(
                "{what} out of the OUT channel recycling sequence"
            ))),
        }
    }

    async fn recycle(&mut self, step: Recycling, rts: &RtsPdu) -> Result<()> {
        match step {
            Recycling::InA4 => {
                let waiting = self
                    .recycler
                    .as_ref()
                    .and_then(|r| r.in_a4.lock().unwrap_or_else(PoisonError::into_inner).take());
                let Some(waiting) = waiting else {
                    return Err(Error::protocol("IN_R1/A4 without an IN channel recycling"));
                };
                let _ = waiting.send(receive_window(rts));
            }
            Recycling::OutA2 => {
                let Some(recycler) = self.recycler.clone() else {
                    return Err(Error::protocol(
                        "the proxy recycles the OUT channel, which takes a virtual connection opened with connect_proxy",
                    ));
                };
                if self.successor.is_some() {
                    return Err(Error::protocol("OUT_R1/A2 during an OUT channel recycling"));
                }
                // OUT_R1/A3 on a new OUT channel request, whose body is OUT_R1/A3 then OUT_R1/A11 (or OUT_R2/C1).
                let cookie = new_cid();
                let stream = recycler.open("RPC_OUT_DATA").await?;
                let (read, mut write) = tokio::io::split(stream);
                let a3 = RtsPdu::out_r1_a3(recycler.connection, self.out_cookie, cookie, RECEIVE_WINDOW).encode();
                let length = a3.len() + RtsPdu::out_r1_a10().encode().len();
                let mut request = recycler
                    .options
                    .request("RPC_OUT_DATA", u32::try_from(length).unwrap_or(u32::MAX));
                request.extend_from_slice(&a3);
                write.write_all(&request).await?;
                write.flush().await?;
                tracing::debug!(%cookie, "recycling the OUT channel");
                self.successor = Some(OutSuccessor {
                    cookie,
                    read: Box::new(read),
                    write: Box::new(write),
                    state: OutState::A6,
                });
            }
            Recycling::OutR1A6 => {
                let cookie = self.successor(OutState::A6, "OUT_R1/A6")?.cookie;
                self.send_in(&RtsPdu::out_r1_a7(cookie)).await?;
                self.successor(OutState::A6, "OUT_R1/A6")?.state = OutState::A10;
            }
            Recycling::OutR2A6 => {
                let cookie = self.successor(OutState::A6, "OUT_R2/A6")?.cookie;
                self.send_in(&RtsPdu::out_r2_a7(cookie)).await?;
                let successor = self.successor(OutState::A6, "OUT_R2/A6")?;
                successor.write.write_all(&RtsPdu::out_r2_c1().encode()).await?;
                successor.write.flush().await?;
                successor.state = OutState::B3;
            }
            Recycling::OutR1A10 => {
                let successor = self.successor(OutState::A10, "OUT_R1/A10")?;
                successor.write.write_all(&RtsPdu::out_r1_a10().encode()).await?;
                successor.write.flush().await?;
                self.switch_out().await?;
            }
            Recycling::OutR2B3 => {
                self.successor(OutState::B3, "OUT_R2/B3")?;
                self.switch_out().await?;
            }
        }
        Ok(())
    }

    /// How long a step of the OUT channel recycling may take.
    fn recycle_timeout(&self) -> Duration {
        self.recycler
            .as_ref()
            .map_or(ANSWER_TIMEOUT, |recycler| recycler.options.recycle_timeout)
    }

    /// Makes the successor OUT channel the OUT channel, and closes the predecessor.
    async fn switch_out(&mut self) -> Result<()> {
        let Some(mut successor) = self.successor.take() else {
            return Err(Error::protocol("no successor OUT channel"));
        };
        tokio::time::timeout(self.recycle_timeout(), read_http_response(&mut successor.read))
            .await
            .map_err(|_| Error::protocol("the proxy did not answer the successor OUT channel"))??;
        // Both halves of the predecessor are dropped: its connection closes.
        self.out = successor.read;
        self.out_cookie = successor.cookie;
        self.received = 0;
        self.unacknowledged = 0;
        tracing::debug!(cookie = %self.out_cookie, "OUT channel recycled");
        Ok(())
    }
}

impl TransportReader for HttpReader {
    async fn receive(&mut self) -> Result<Vec<u8>> {
        let _receiving = Receiving::new(self.recycler.clone());
        let recycling = self.in_recycling.clone();
        let failure = async {
            match recycling {
                Some(recycling) => recycling.failed().await,
                None => core::future::pending().await,
            }
        };
        let received = tokio::select! {
            biased;
            received = self.receive_pdu() => received,
            error = failure => Err(error),
        };
        if received.is_err() {
            self.end();
        }
        received
    }
}

/// The recycling of the IN channel does not go on without a reader.
impl Drop for HttpReader {
    fn drop(&mut self) {
        if self.recycler.is_some() {
            self.end();
        }
    }
}

impl HttpReader {
    /// The OUT channel is no longer read, and the acknowledgments of the IN channel and the answers to its recycling
    /// come there: who waits for one fails.
    fn end(&self) {
        self.in_window.close();
        if let Some(recycler) = &self.recycler {
            recycler.in_a4.lock().unwrap_or_else(PoisonError::into_inner).take();
        }
    }

    async fn receive_pdu(&mut self) -> Result<Vec<u8>> {
        loop {
            // While the OUT channel recycles, the proxy owes the next step: bounded, as the IN channel's is.
            let pdu = if let Some(failure) = &self.ack_failure {
                // A server that is still there would wait for the acknowledgments.
                tokio::time::timeout(self.recycle_timeout(), read_pdu(&mut self.out))
                    .await
                    .map_err(|_| Error::Io(io::Error::new(failure.kind(), failure.to_string())))??
            } else if self.successor.is_some() {
                tokio::time::timeout(self.recycle_timeout(), read_pdu(&mut self.out))
                    .await
                    .map_err(|_| Error::protocol("the proxy did not go on with the OUT channel recycling"))??
            } else {
                read_pdu(&mut self.out).await?
            };
            if !RtsPdu::is_rts(&pdu) {
                if self.ack_failure.is_none() {
                    match self.acknowledge(u32::try_from(pdu.len()).unwrap_or(u32::MAX)).await {
                        Err(Error::Io(error)) => {
                            tracing::debug!(%error, "the OUT channel can no longer be acknowledged");
                            self.ack_failure = Some(error);
                        }
                        result => result?,
                    }
                }
                return Ok(pdu);
            }
            let rts = RtsPdu::decode(&pdu)?;
            if acknowledge_sent(&rts, &self.in_window) {
                continue;
            }
            match Recycling::of(&rts) {
                Some(step) => {
                    tracing::trace!(?step, "channel recycling");
                    self.recycle(step, &rts).await?;
                }
                None if rts.flags & rts::flags::RECYCLE_CHANNEL != 0 => {
                    return Err(Error::protocol(format!("an unexpected recycling RTS PDU: {rts:?}")));
                }
                None => tracing::trace!(?rts, "RTS PDU on the OUT channel"),
            }
        }
    }
}

impl InRecycling {
    /// Waits until a recycling that the reader asked for fails.
    async fn failed(&self) -> Error {
        let mut failure = self.failure.subscribe();
        match failure.wait_for(Option::is_some).await.as_deref() {
            Ok(Some(error)) => Error::protocol(format!("the IN channel could not be recycled: {error}")),
            _ => Error::protocol("the IN channel could not be recycled"),
        }
    }

    /// Whether what the IN channel's content length allows is less than `needed`.
    async fn is_due(&self, needed: u64) -> bool {
        self.in_channel
            .lock()
            .await
            .remaining
            .is_some_and(|remaining| remaining < needed)
    }

    /// Recycles the IN channel on a task of its own: the caller reads the proxy's answer.
    fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut in_cookie = this.in_cookie.lock().await;
            // From here on, another start waits for this one and looks again.
            this.started.store(false, Ordering::Release);
            // The writer may have done it meanwhile.
            if this.is_due(IN_RESERVE).await
                && let Err(error) = this.recycle(&mut in_cookie).await
            {
                // The next one to send learns it, and so does the reader: without the acknowledgments, the rest of the
                // responses would come one window at a time, each after a long wait.
                tracing::debug!(%error, "the IN channel could not be recycled");
                this.in_window.close();
                this.failure.send_if_modified(|failure| {
                    // Another recycling may have been asked for during this one, and fails because of it.
                    let is_first = failure.is_none();
                    failure.get_or_insert_with(|| error.to_string());
                    is_first
                });
            }
        });
    }

    /// Recycles the IN channel ([MS-RPCH] 3.2.2.5.12, 3.2.2.5.5): IN_R1/A1 on a new IN channel request, then,
    /// once the proxy answers IN_R1/A4 on the OUT channel, IN_R1/A5 as the last PDU of the predecessor.
    async fn recycle(&self, in_cookie: &mut Uuid) -> Result<()> {
        let recycler = &self.recycler;
        let successor = new_cid();
        let stream = recycler.open("RPC_IN_DATA").await?;
        let (read, mut write) = tokio::io::split(stream);
        let lifetime = recycler.options.channel_lifetime;
        let a1 = RtsPdu::in_r1_a1(recycler.connection, *in_cookie, successor).encode();
        let mut request = recycler.options.request("RPC_IN_DATA", lifetime);
        request.extend_from_slice(&a1);
        let (answered, answer) = oneshot::channel();
        *recycler.in_a4.lock().unwrap_or_else(PoisonError::into_inner) = Some(answered);
        if self.in_window.is_closed() {
            return Err(Error::protocol(
                "the OUT channel ended: the IN channel cannot be recycled",
            ));
        }
        tracing::debug!(%successor, "recycling the IN channel");
        write.write_all(&request).await?;
        write.flush().await?;
        let reading = AbortOnDrop(tokio::spawn(drain(Box::new(read))));
        let window = recycler.in_answer(answer).await?;
        let mut in_channel = self.in_channel.lock().await;
        in_channel.write(&RtsPdu::in_r1_a5(successor).encode()).await?;
        // The predecessor's connection closes once the proxy closes it (its reading half is drained).
        in_channel.writer = Box::new(write);
        let older = in_channel.readings.len().saturating_sub(1);
        in_channel.readings.drain(..older);
        in_channel.readings.push(reading);
        in_channel.remaining = Some(u64::from(lifetime) - a1.len() as u64);
        if let Some(ack) = in_channel.deferred_ack.take() {
            in_channel.write(&ack).await?;
        }
        drop(in_channel);
        *in_cookie = successor;
        // A new channel instance, with its own count, and the window IN_R1/A4 gave.
        self.in_window.reset(successor, window);
        tracing::debug!(%successor, "IN channel recycled");
        Ok(())
    }
}

impl TransportWriter for HttpWriter {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        let deadline = SendWindow::deadline();
        loop {
            let mut in_cookie = match &self.in_recycling {
                Some(recycling) => Some((recycling, recycling.in_cookie.lock().await)),
                None => None,
            };
            if let Some((recycling, in_cookie)) = &mut in_cookie
                && recycling.is_due((pdu.len() as u64).saturating_add(IN_RESERVE)).await
            {
                recycling.recycle(in_cookie).await?;
            }
            // RPC PDUs only: RTS PDUs are not flow controlled.
            let Some(changed) = self.in_window.try_reserve(pdu.len(), deadline)? else {
                return self.in_channel.lock().await.write(pdu).await;
            };
            drop(in_cookie);
            changed.await;
        }
    }

    async fn close(self) -> Result<()> {
        Ok(self.in_channel.lock().await.writer.shutdown().await?)
    }
}

/// RPC over HTTP v1 straight to the server's `ncacn_http` endpoint: plain RPC after the legacy server response.
pub async fn connect_v1(host: &str, port: u16) -> Result<TcpTransport> {
    let stream = TcpStream::connect((host, port)).await?;
    stream.set_nodelay(true)?;
    open_v1(stream).await
}

/// [`connect_v1`] on a connection that is open.
pub(crate) async fn open_v1<S>(mut stream: S) -> Result<StreamTransport<S>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    read_legacy_response(&mut stream).await?;
    Ok(StreamTransport::new(stream))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use ironmsrpc_pdu::rts::RtsCommand;
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    use super::*;

    #[test]
    fn debug_shows_no_secret() {
        let mut options = ProxyOptions::new("proxy.example.com", "server", 593);
        options.path = String::from("/made-up-token/rpcproxy.dll");
        options.authorization = Some(String::from("Basic made-up"));
        let shown = format!("{options:?}");
        assert!(shown.contains("proxy.example.com"), "{shown}");
        assert!(!shown.contains("made-up"), "{shown}");
    }

    async fn read_request<R: AsyncRead + Unpin>(stream: &mut BufReader<R>) -> (String, Vec<String>) {
        let mut request_line = String::new();
        stream.read_line(&mut request_line).await.unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            headers.push(line.trim_end().to_owned());
        }
        (request_line.trim_end().to_owned(), headers)
    }

    fn data_pdu(len: u16) -> Vec<u8> {
        let mut pdu = vec![0; usize::from(len)];
        pdu[..4].copy_from_slice(&[5, 0, 2, 3]);
        pdu[4] = 0x10;
        pdu[8..10].copy_from_slice(&len.to_le_bytes());
        pdu
    }

    /// Dropped without `close`, a client left its IN connection open, and a task reading it, until the proxy closed
    /// it.
    #[tokio::test]
    async fn a_dropped_client_closes_its_in_channel() {
        let (in_client, in_proxy) = tokio::io::duplex(1 << 16);
        let (out_client, out_proxy) = tokio::io::duplex(1 << 16);
        let proxy = tokio::spawn(async move {
            let mut out = BufReader::new(out_proxy);
            read_request(&mut out).await;
            read_pdu(&mut out).await.unwrap();
            let mut in_channel = BufReader::new(in_proxy);
            read_request(&mut in_channel).await;
            read_pdu(&mut in_channel).await.unwrap();
            let mut response = b"HTTP/1.1 200 Success\r\nContent-Length: 1073741824\r\n\r\n".to_vec();
            let timeout = RtsCommand::ConnectionTimeout(120_000);
            response.extend_from_slice(&RtsPdu::new(rts::flags::NONE, vec![timeout.clone()]).encode());
            let c2 = vec![RtsCommand::Version(1), RtsCommand::ReceiveWindowSize(0x1_0000), timeout];
            response.extend_from_slice(&RtsPdu::new(rts::flags::NONE, c2).encode());
            out.write_all(&response).await.unwrap();
            (in_channel, out)
        });
        let options = ProxyOptions::new("proxy", "server", 593);
        let transport = HttpTransport::through_proxy(in_client, out_client, &options)
            .await
            .unwrap();
        let (mut in_channel, _out) = proxy.await.unwrap();
        drop(transport);
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(10), in_channel.read_to_end(&mut rest)).await;
        assert!(ended.is_ok(), "the IN connection stays open");
    }

    #[tokio::test]
    async fn virtual_connection_through_a_proxy() {
        let (in_client, in_proxy) = tokio::io::duplex(1 << 20);
        let (out_client, out_proxy) = tokio::io::duplex(1 << 20);
        let proxy = tokio::spawn(async move {
            let (out_read, mut out_write) = tokio::io::split(out_proxy);
            let mut out_read = BufReader::new(out_read);
            let (line, headers) = read_request(&mut out_read).await;
            assert_eq!(line, "RPC_OUT_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1");
            assert!(headers.contains(&String::from("Content-Length: 76")));
            assert!(headers.contains(&String::from("Authorization: Basic dXNlcjpwYXNz")));
            let a1 = RtsPdu::decode(&read_pdu(&mut out_read).await.unwrap()).unwrap();
            assert_eq!(a1.commands.len(), 4);
            let out_cookie = match a1.commands[2] {
                RtsCommand::Cookie(cookie) => cookie,
                _ => panic!("no OUT channel cookie"),
            };

            let (in_read, _in_write) = tokio::io::split(in_proxy);
            let mut in_read = BufReader::new(in_read);
            let (line, headers) = read_request(&mut in_read).await;
            assert_eq!(line, "RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1");
            assert!(headers.contains(&format!("Content-Length: {CHANNEL_LIFETIME}")));
            let b1 = RtsPdu::decode(&read_pdu(&mut in_read).await.unwrap()).unwrap();
            assert_eq!(b1.commands.len(), 6);

            let mut response =
                b"HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: 1073741824\r\n\r\n".to_vec();
            response.extend_from_slice(
                &RtsPdu::new(rts::flags::NONE, vec![RtsCommand::ConnectionTimeout(120_000)]).encode(),
            );
            response.extend_from_slice(
                &RtsPdu::new(
                    rts::flags::NONE,
                    vec![
                        RtsCommand::Version(1),
                        RtsCommand::ReceiveWindowSize(0x1_0000),
                        RtsCommand::ConnectionTimeout(120_000),
                    ],
                )
                .encode(),
            );
            // A ping, then data: 40 PDUs of 1000 bytes, past half of the receive window.
            response.extend_from_slice(&RtsPdu::new(rts::flags::PING, Vec::new()).encode());
            for _ in 0..40 {
                response.extend_from_slice(&data_pdu(1000));
            }
            out_write.write_all(&response).await.unwrap();

            // A request on the IN channel, then the acknowledgment for the OUT channel.
            assert_eq!(read_pdu(&mut in_read).await.unwrap(), data_pdu(24));
            let ack = RtsPdu::decode(&read_pdu(&mut in_read).await.unwrap()).unwrap();
            assert_eq!(ack.commands[0], RtsCommand::Destination(rts::destination::OUT_PROXY));
            match ack.commands[1] {
                RtsCommand::FlowControlAck(ack) => {
                    assert_eq!(ack.bytes_received, 33_000);
                    assert_eq!(ack.channel_cookie, out_cookie);
                }
                _ => panic!("no FlowControlAck"),
            }
        });

        let mut options = ProxyOptions::new("proxy", "server", 593);
        options.authorization = Some(String::from("Basic dXNlcjpwYXNz"));
        let transport = HttpTransport::through_proxy(in_client, out_client, &options)
            .await
            .unwrap();
        let (mut reader, mut writer) = transport.split();
        writer.send(&data_pdu(24)).await.unwrap();
        for _ in 0..40 {
            assert_eq!(reader.receive().await.unwrap(), data_pdu(1000));
        }
        proxy.await.unwrap();
    }

    type ProxyEnd = BufReader<tokio::io::DuplexStream>;

    /// Connections in memory to a proxy that the test plays.
    struct Scripted(tokio::sync::mpsc::UnboundedSender<ProxyEnd>);

    impl ProxyConnector for Scripted {
        fn connect(&self) -> ProxyConnecting<'_> {
            let (client, proxy) = tokio::io::duplex(1 << 20);
            self.0.send(BufReader::new(proxy)).unwrap();
            Box::pin(async move { Ok(ProxyConnection::new(client)) })
        }
    }

    /// A virtual connection whose IN channel, of 128 KiB, has carried 125 000 bytes in PDUs: a little more is left
    /// than what it keeps for itself. The time-out of a recycling is one second.
    struct NearlyUsedUp {
        reader: HttpReader,
        /// Taken by a test that sends on a task of its own.
        writer: Option<HttpWriter>,
        in_channel: ProxyEnd,
        out_channel: ProxyEnd,
        connections: tokio::sync::mpsc::UnboundedReceiver<ProxyEnd>,
    }

    impl NearlyUsedUp {
        /// The proxy acknowledges the first `acknowledged` PDUs of 5000 bytes.
        async fn new(acknowledged: u32) -> Self {
            let (accepted, mut connections) = tokio::sync::mpsc::unbounded_channel();
            let mut options = ProxyOptions::new("proxy", "server", 593);
            options.channel_lifetime = MIN_CHANNEL_LIFETIME;
            options.recycle_timeout = Duration::from_secs(1);
            let proxy = async {
                let mut out_channel = connections.recv().await.unwrap();
                read_request(&mut out_channel).await;
                read_pdu(&mut out_channel).await.unwrap();
                let mut in_channel = connections.recv().await.unwrap();
                read_request(&mut in_channel).await;
                let b1 = RtsPdu::decode(&read_pdu(&mut in_channel).await.unwrap()).unwrap();
                let mut response = b"HTTP/1.1 200 Success\r\nContent-Length: 1073741824\r\n\r\n".to_vec();
                let timeout = RtsCommand::ConnectionTimeout(120_000);
                response.extend_from_slice(&RtsPdu::new(rts::flags::NONE, vec![timeout.clone()]).encode());
                let c2 = vec![RtsCommand::Version(1), RtsCommand::ReceiveWindowSize(0x1_0000), timeout];
                response.extend_from_slice(&RtsPdu::new(rts::flags::NONE, c2).encode());
                out_channel.write_all(&response).await.unwrap();
                (in_channel, out_channel, crate::flow::channel_cookie(&b1).unwrap())
            };
            let opening = HttpTransport::connect_proxy(Arc::new(Scripted(accepted)), &options);
            let (transport, (mut in_channel, mut out_channel, channel_cookie)) = tokio::join!(opening, proxy);
            let (mut reader, mut writer) = transport.unwrap().split();
            for sent in 1..=25 {
                writer.send(&data_pdu(5000)).await.unwrap();
                read_pdu(&mut in_channel).await.unwrap();
                if sent <= acknowledged {
                    let ack = FlowControlAck {
                        bytes_received: sent * 5000,
                        available_window: 0x1_0000,
                        channel_cookie,
                    };
                    out_channel
                        .write_all(&RtsPdu::flow_control_ack(ack).encode())
                        .await
                        .unwrap();
                    // The reader takes the acknowledgment on its way to a PDU.
                    out_channel.write_all(&data_pdu(24)).await.unwrap();
                    reader.receive().await.unwrap();
                }
            }
            Self {
                reader,
                writer: Some(writer),
                in_channel,
                out_channel,
                connections,
            }
        }

        /// Responses, until their acknowledgments have used the IN channel up; then takes its successor, up to
        /// IN_R1/A4 and a last response, which are not received.
        async fn download(&mut self) -> ProxyEnd {
            let mut successor = loop {
                for _ in 0..7 {
                    self.out_channel.write_all(&data_pdu(5000)).await.unwrap();
                    self.reader.receive().await.unwrap();
                }
                tokio::select! {
                    acknowledgment = read_pdu(&mut self.in_channel) => assert!(is_acknowledgment(&acknowledgment.unwrap())),
                    successor = self.connections.recv() => break successor.unwrap(),
                }
            };
            read_request(&mut successor).await;
            let a1 = RtsPdu::decode(&read_pdu(&mut successor).await.unwrap()).unwrap();
            assert_ne!(a1.flags & rts::flags::RECYCLE_CHANNEL, 0);
            self.out_channel
                .write_all(&RtsPdu::in_r1_a4(1, 0x1_0000, 120_000).encode())
                .await
                .unwrap();
            self.out_channel.write_all(&data_pdu(24)).await.unwrap();
            successor
        }
    }

    fn is_acknowledgment(pdu: &[u8]) -> bool {
        let is_ack = |command: &RtsCommand| matches!(command, RtsCommand::FlowControlAck(_));
        RtsPdu::is_rts(pdu) && RtsPdu::decode(pdu).unwrap().commands.iter().any(is_ack)
    }

    /// The acknowledgments use the IN channel up while a sender waits for room in the window of the proxy, which takes
    /// nothing before the client acknowledged the response. The recycling used to wait for the sender, for 30 s.
    #[tokio::test(start_paused = true)]
    async fn a_sender_that_waits_for_room_lets_the_in_channel_recycle() {
        let mut proxied = NearlyUsedUp::new(12).await;
        // The window has room for 536 bytes, and the channel for this PDU and its reserve.
        let mut writer = proxied.writer.take().unwrap();
        let sending = tokio::spawn(async move { writer.send(&data_pdu(1000)).await });
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!sending.is_finished());
        let recycled = tokio::time::timeout(Duration::from_secs(1), async {
            let mut successor = proxied.download().await;
            proxied.reader.receive().await.unwrap();
            assert!(is_acknowledgment(&read_pdu(&mut successor).await.unwrap()));
            assert_eq!(read_pdu(&mut successor).await.unwrap(), data_pdu(1000));
            sending.await.unwrap().unwrap();
        });
        recycled.await.expect("the recycling waits for the sender");
    }

    /// A caller that takes its time with a response stops receiving, also while the IN channel recycles: the answer of
    /// the proxy waits for it. The virtual connection used to fail after the time-out of the recycling.
    #[tokio::test(start_paused = true)]
    async fn a_recycling_waits_for_a_caller_that_does_not_receive() {
        let mut proxied = NearlyUsedUp::new(25).await;
        let mut successor = proxied.download().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(proxied.reader.receive().await.unwrap(), data_pdu(24));
        assert!(is_acknowledgment(&read_pdu(&mut successor).await.unwrap()));
        proxied.writer.as_mut().unwrap().send(&data_pdu(24)).await.unwrap();
        assert_eq!(read_pdu(&mut successor).await.unwrap(), data_pdu(24));
    }

    /// Nobody will take the answer once the reader is gone.
    #[tokio::test(start_paused = true)]
    async fn a_recycling_ends_with_the_reader() {
        let mut proxied = NearlyUsedUp::new(25).await;
        let mut writer = proxied.writer.take().unwrap();
        let sending = tokio::spawn(async move { writer.send(&data_pdu(5000)).await });
        let _successor = proxied.connections.recv().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(!sending.is_finished());
        drop(proxied.reader);
        let sent = tokio::time::timeout(Duration::from_millis(500), sending).await;
        assert!(sent.expect("the sender still waits").unwrap().is_err());
    }

    /// While a caller receives, the proxy has to answer in time.
    #[tokio::test(start_paused = true)]
    async fn a_recycling_that_the_proxy_does_not_answer_fails() {
        let mut proxied = NearlyUsedUp::new(25).await;
        let successor = async {
            for _ in 0..7 * 100 {
                proxied.out_channel.write_all(&data_pdu(5000)).await.unwrap();
            }
            let successor = proxied.connections.recv().await.unwrap();
            core::future::pending::<()>().await;
            drop(successor);
        };
        let received = async { while proxied.reader.receive().await.is_ok() {} };
        let ended = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                () = successor => {}
                () = received => {}
            }
        });
        ended.await.expect("the reader still waits");
        assert!(proxied.writer.as_mut().unwrap().send(&data_pdu(24)).await.is_err());
    }
}
