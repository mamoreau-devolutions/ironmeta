//! The RPC over HTTP proxy's end of the client's virtual connection ([MS-RPCH] 3.2.3, 3.2.4): what an RPC proxy
//! (`/rpc/rpcproxy.dll`) does with the client's `RPC_IN_DATA` and `RPC_OUT_DATA` connections.
//!
//! [`RpcProxyChannels`] authenticates each connection (optionally, with an [`HttpAuthenticator`]), answers echo
//! requests, and pairs the IN and OUT channels of a virtual connection (CONN/A1 and CONN/B1, answered with
//! CONN/A3 and CONN/C2) into a [`ProxiedConnection`]: the PDUs of the client, the server it asked for, and who it
//! is. The proxy then serves the PDUs itself (a test server), or forwards them to the server, for instance with
//! [`HttpTransport::direct`](crate::http::HttpTransport::direct) and the relay of ironmsrpc-proxy, filtering
//! them on the way.
//!
//! Channels are recycled ([MS-RPCH] 3.2.3.5.5 to 3.2.4.5.12, the proxy and the server in one): the client's
//! successor IN channels are taken (IN_R1/A1, answered with IN_R1/A4 or IN_R2/A4 on the OUT channel, and read
//! after the predecessor's IN_R1/A5), and, with [`RpcProxyChannels::with_out_channel_lifetime`], the OUT channel
//! is recycled after a number of bytes, as a proxy whose response content length is used up (OUT_R1 or OUT_R2,
//! after [`ChannelRecycling`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, RtsCommand, RtsPdu};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::flow::{ReceiveWindow, SendWindow, acknowledge_sent, channel_cookie, receive_window};
use crate::http_auth::{ChannelBinding, HttpAcceptor, HttpAuthenticator, HttpHead, base64, tls_server_end_point};
use crate::http_server::{AbortOnDrop, BoxRead, BoxWrite, drain};
use crate::pending::{PENDING_TIMEOUT, Pending};
use crate::transport::{Transport, TransportReader, TransportWriter, read_pdu};
use crate::{Error, Result};

/// How long a request (its header and first RTS PDU) may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Requests on one connection before its channel request, at most (echo requests and authentication legs).
const MAX_REQUESTS: usize = 16;
/// The largest echo request body ([MS-RPCH] 2.1.2.1.5).
const MAX_ECHO_BODY: u64 = 0x10;
/// How long a refused connection is read before it is closed, at most.
const LINGER: Duration = Duration::from_secs(2);
/// What a refused connection is read of before it is closed, at most.
const MAX_LINGER_BYTES: usize = 64 * 1024;
/// The content length of the OUT channel's response, as Windows proxies announce it.
const OUT_CONTENT_LENGTH: u32 = 0x4000_0000;
/// The receive window of the IN channel the proxy announces.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The most bytes of the IN channel queued for a server that does not read them. A client that keeps to the
/// receive window has 64 KiB on the way at most; the rest is for those that go on without an acknowledgment.
const MAX_QUEUED: usize = 16 * RECEIVE_WINDOW as usize;
/// The connection time-out the proxy announces, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;

/// How long a recycling step may wait for the client.
const RECYCLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How the proxy recycles channels: as the same proxy (IN_R2, OUT_R2), or as if the successor channel had gone
/// to another proxy (IN_R1, OUT_R1). Clients handle both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChannelRecycling {
    #[default]
    SameProxy,
    OtherProxy,
}

/// A virtual connection a client opened through the proxy.
#[derive(Debug)]
pub struct ProxiedConnection {
    /// The client's PDUs: read from the IN channel, written to the OUT channel.
    pub transport: ProxyServerTransport,
    /// The server and port of the request URL (`/rpc/rpcproxy.dll?server:593`).
    pub server: String,
    pub port: u16,
    /// The authenticated user of both channels, with an authenticator.
    pub user: Option<String>,
}

struct Half {
    reader: BoxRead,
    writer: BoxWrite,
    out: bool,
    /// The channel's cookie and, for an OUT channel, the client's receive window (CONN/A1, CONN/B1).
    cookie: Uuid,
    window: Option<u32>,
    server: String,
    port: u16,
    user: Option<String>,
}

/// A successor channel of a virtual connection, handed to its transport.
struct Successor {
    reader: BoxRead,
    writer: BoxWrite,
    cookie: Uuid,
}

/// The OUT channel as the proxy writes it.
struct OutChannel {
    writer: BoxWrite,
    sent: u64,
    /// Reads the connection to its end ([`watch_out`]).
    watch: Option<AbortOnDrop>,
}

/// Reads the client's side of an OUT channel, on which it sends nothing more, to its end: that of the virtual
/// connection ([MS-RPCH] 3.2.4.5.14, 3.2.5.5.13), unless a successor replaced the channel and this task.
fn watch_out(
    reader: BoxRead,
    out: &Arc<AsyncMutex<OutChannel>>,
    window: Arc<SendWindow>,
    items: mpsc::UnboundedSender<Result<InItem>>,
) -> AbortOnDrop {
    let out = Arc::downgrade(out);
    AbortOnDrop(tokio::spawn(async move {
        drain(reader).await;
        let Some(out) = out.upgrade() else { return };
        // Not during the switch to a successor, which ends this task: the window is the successor's too.
        let _current = out.lock().await;
        window.close();
        let _ = items.send(Err(Error::Closed));
    }))
}

impl OutChannel {
    async fn write(&mut self, pdu: &[u8]) -> Result<()> {
        self.writer.write_all(pdu).await?;
        self.writer.flush().await?;
        self.sent += pdu.len() as u64;
        Ok(())
    }
}

/// An open virtual connection, for its successor channels.
struct Live {
    user: Option<String>,
    out: Arc<AsyncMutex<OutChannel>>,
    in_successors: mpsc::UnboundedSender<Successor>,
    out_successors: mpsc::UnboundedSender<Successor>,
}

type LiveMap = Arc<Mutex<HashMap<Uuid, Live>>>;

/// Pairs the channels of the virtual connections clients open through the proxy.
#[derive(Clone, Default)]
pub struct RpcProxyChannels {
    pending: Pending<Half>,
    live: LiveMap,
    authenticator: Option<Arc<dyn HttpAuthenticator>>,
    recycling: ChannelRecycling,
    out_lifetime: Option<u64>,
    /// How long a recycling step waits for the client; 30 s by default.
    recycle_timeout: Option<Duration>,
    stats: Arc<RecyclingStats>,
    /// The channel binding required of clients, with the `SEC_CHANNEL_BINDINGS` of the proxy's TLS endpoint.
    channel_binding: Option<(ChannelBinding, Arc<Vec<u8>>)>,
    /// How long a client may take to send each request of a connection; 30 s by default.
    request_timeout: Option<Duration>,
}

/// Channels recycled through a proxy.
#[derive(Debug, Default)]
struct RecyclingStats {
    in_channels: AtomicU64,
    out_channels: AtomicU64,
}

impl core::fmt::Debug for RpcProxyChannels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let pending = self.pending.len();
        f.debug_struct("RpcProxyChannels")
            .field("pending", &pending)
            .field("authenticates", &self.authenticator.is_some())
            .finish()
    }
}

/// A `401` that offers `challenges` (`WWW-Authenticate` values).
fn unauthorized(challenges: &[String]) -> Vec<u8> {
    let mut response = String::from("HTTP/1.1 401 Unauthorized\r\nConnection: Keep-Alive\r\nContent-Length: 0\r\n");
    for challenge in challenges {
        response.push_str("WWW-Authenticate: ");
        response.push_str(challenge);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    response.into_bytes()
}

/// The echo response ([MS-RPCH] 2.1.2.1.6), with the last token of the authentication if any.
fn echo_response(challenge: Option<&str>) -> Vec<u8> {
    let echo = RtsPdu::new(rts::flags::ECHO, Vec::new()).encode();
    let mut response = format!(
        "HTTP/1.1 200 Success\r\nConnection: Keep-Alive\r\nContent-Type: application/rpc\r\nContent-Length: {}\r\n",
        echo.len()
    );
    if let Some(challenge) = challenge {
        response.push_str("WWW-Authenticate: ");
        response.push_str(challenge);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    let mut response = response.into_bytes();
    response.extend_from_slice(&echo);
    response
}

/// Answers a refused request with `response`, then reads what the client still sends for a while before
/// closing: closing with its request body unread would reset the connection, and the client could lose the
/// response.
async fn refuse(
    mut reader: BoxRead,
    mut writer: BoxWrite,
    response: &[u8],
    error: Error,
) -> Result<Option<ProxiedConnection>> {
    let _ = writer.write_all(response).await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
    let _ = tokio::time::timeout(LINGER, async {
        let mut buffer = vec![0; 4096];
        let mut total = 0;
        while total < MAX_LINGER_BYTES {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
    Err(error)
}

/// The method and target of `RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1`.
fn parse_request_line(line: &str) -> Result<(bool, String, u16)> {
    let mut parts = line.split_whitespace();
    let out = match parts.next() {
        Some("RPC_OUT_DATA") => true,
        Some("RPC_IN_DATA") => false,
        _ => return Err(Error::protocol(format!("not an RPC over HTTP request: {line}"))),
    };
    let url = parts.next().unwrap_or_default();
    let (_, target) = url
        .split_once('?')
        .ok_or_else(|| Error::protocol(format!("no server in the RPC over HTTP URL: {url}")))?;
    let (server, port) = target
        .rsplit_once(':')
        .ok_or_else(|| Error::protocol(format!("no port in the RPC over HTTP URL: {url}")))?;
    let port = port
        .parse()
        .map_err(|_| Error::protocol(format!("a malformed port in the RPC over HTTP URL: {url}")))?;
    if server.is_empty() {
        return Err(Error::protocol(format!("no server in the RPC over HTTP URL: {url}")));
    }
    Ok((out, server.to_owned(), port))
}

impl RpcProxyChannels {
    /// A proxy that lets any client in.
    pub fn new() -> Self {
        Self::default()
    }

    /// A proxy that authenticates each connection with `authenticator`.
    pub fn with_authenticator(authenticator: Arc<dyn HttpAuthenticator>) -> Self {
        Self {
            authenticator: Some(authenticator),
            ..Self::default()
        }
    }

    /// Recycles each OUT channel once `bytes` were written on it (a real proxy does it when its response's content
    /// length, 1 GiB, is used up).
    #[must_use]
    pub fn with_out_channel_lifetime(mut self, bytes: u64) -> Self {
        self.out_lifetime = Some(bytes);
        self
    }

    /// The IN and OUT channels recycled so far, by all the virtual connections.
    pub fn recycled_channels(&self) -> (u64, u64) {
        (
            self.stats.in_channels.load(Ordering::Relaxed),
            self.stats.out_channels.load(Ordering::Relaxed),
        )
    }

    /// How long a recycling step waits for the client (its successor channel, its next RTS PDU) before the
    /// virtual connection is closed; 30 s by default.
    #[must_use]
    pub fn with_recycle_timeout(mut self, timeout: Duration) -> Self {
        self.recycle_timeout = Some(timeout);
        self
    }

    /// Checks the channel binding of clients authenticated on the proxy's TLS endpoint, whose certificate is
    /// `server_certificate` (DER): their `tls-server-end-point` binding ([MS-RPCH] over HTTPS, as IIS checks it
    /// with Extended Protection), after `policy`.
    #[must_use]
    pub fn with_channel_binding(mut self, policy: ChannelBinding, server_certificate: &[u8]) -> Self {
        self.channel_binding =
            (policy != ChannelBinding::None).then(|| (policy, Arc::new(tls_server_end_point(server_certificate))));
        self
    }

    /// How long a client may take to send each request (its head and an echo request's body, or the first RTS
    /// PDU of a channel) before the connection is closed; 30 s by default.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// How channels are recycled.
    #[must_use]
    pub fn with_recycling(mut self, recycling: ChannelRecycling) -> Self {
        self.recycling = recycling;
        self
    }

    /// Takes a connection accepted on the proxy's HTTP endpoint (after TLS, for `https`): authenticates it,
    /// answers its echo requests and reads its channel request. Returns the virtual connection once both of
    /// its channels came, `None` for the first one. Call it on a task per connection, as the two channels of a
    /// client arrive concurrently.
    pub async fn offer<S>(&self, stream: S) -> Result<Option<ProxiedConnection>>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let (mut reader, mut writer): (BoxRead, BoxWrite) = (Box::new(reader), Box::new(writer));
        let mut acceptor: Option<(String, Box<dyn HttpAcceptor>)> = None;
        let mut authenticated = self.authenticator.is_none();
        let mut user = None;
        let mut last_token: Option<String> = None;
        for _ in 0..MAX_REQUESTS {
            let request_timeout = self.request_timeout.unwrap_or(REQUEST_TIMEOUT);
            let head = tokio::time::timeout(request_timeout, HttpHead::read(&mut reader))
                .await
                .map_err(|_| Error::protocol("no request on the RPC proxy connection"))??;
            let (out, server, port) = match parse_request_line(&head.first_line) {
                Ok(request) => request,
                Err(error) => {
                    let response = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n";
                    return refuse(reader, writer, response, error).await;
                }
            };
            let length = head.content_length()?;
            let echo = length <= MAX_ECHO_BODY;

            if !authenticated && let Some(authenticator) = &self.authenticator {
                let Some((scheme, token)) = head.authorization()? else {
                    let response = unauthorized(&authenticator.schemes());
                    if !echo {
                        let error = Error::protocol("an RPC proxy channel request without authentication");
                        return refuse(reader, writer, &response, error).await;
                    }
                    tokio::time::timeout(request_timeout, head.skip_body(&mut reader))
                        .await
                        .map_err(|_| Error::protocol("no request body on the RPC proxy connection"))??;
                    writer.write_all(&response).await?;
                    writer.flush().await?;
                    continue;
                };
                let context = match &mut acceptor {
                    Some((current, context)) if current.eq_ignore_ascii_case(&scheme) => context,
                    _ => {
                        let Some(mut context) = authenticator.acceptor(&scheme) else {
                            let response = unauthorized(&authenticator.schemes());
                            let error = Error::protocol(format!("the client authenticates with {scheme}"));
                            return refuse(reader, writer, &response, error).await;
                        };
                        if let Some((policy, bindings)) = &self.channel_binding
                            && !context.bind_channel(bindings)
                            && *policy == ChannelBinding::Required
                        {
                            let error = Error::protocol(format!("{scheme} cannot check the channel binding"));
                            return refuse(reader, writer, &unauthorized(&[]), error).await;
                        }
                        &mut acceptor.insert((scheme.clone(), context)).1
                    }
                };
                let step = match context.accept(&token) {
                    Ok(step) => step,
                    Err(error) => return refuse(reader, writer, &unauthorized(&[]), error).await,
                };
                let challenge = (!step.token.is_empty()).then(|| format!("{scheme} {}", base64::encode(&step.token)));
                if !step.complete {
                    let response = unauthorized(&[challenge.unwrap_or_else(|| scheme.clone())]);
                    if !echo {
                        let error = Error::protocol("an RPC proxy channel request in the middle of the authentication");
                        return refuse(reader, writer, &response, error).await;
                    }
                    tokio::time::timeout(request_timeout, head.skip_body(&mut reader))
                        .await
                        .map_err(|_| Error::protocol("no request body on the RPC proxy connection"))??;
                    writer.write_all(&response).await?;
                    writer.flush().await?;
                    continue;
                }
                if let Some((ChannelBinding::Required, _)) = &self.channel_binding {
                    match step.channel_bound {
                        Some(true) => {}
                        Some(false) => {
                            let error = Error::protocol("the client did not bind its authentication to the channel");
                            return refuse(reader, writer, &unauthorized(&[]), error).await;
                        }
                        None => tracing::debug!(%scheme, "the channel binding of the client is unknown"),
                    }
                }
                tracing::debug!(user = ?step.user, %scheme, "RPC proxy connection authenticated");
                authenticated = true;
                user = step.user;
                last_token = challenge;
            }

            if echo {
                tokio::time::timeout(request_timeout, head.skip_body(&mut reader))
                    .await
                    .map_err(|_| Error::protocol("no request body on the RPC proxy connection"))??;
                writer.write_all(&echo_response(last_token.take().as_deref())).await?;
                writer.flush().await?;
                continue;
            }
            let first = tokio::time::timeout(request_timeout, read_pdu(&mut reader))
                .await
                .map_err(|_| Error::protocol("no RTS PDU in the RPC proxy channel request"))??;
            if !RtsPdu::is_rts(&first) {
                return Err(Error::protocol(
                    "the RPC proxy channel request does not start with an RTS PDU",
                ));
            }
            let rts = RtsPdu::decode(&first)?;
            let Some(connection) = rts.find(|c| match c {
                RtsCommand::Cookie(cookie) => Some(*cookie),
                _ => None,
            }) else {
                return Err(Error::protocol("an RTS PDU without a connection cookie"));
            };
            tracing::debug!(%connection, out, %server, port, "RPC proxy channel");
            if rts.flags & rts::flags::RECYCLE_CHANNEL != 0 {
                return self.successor(&rts, out, reader, writer, user).await;
            }
            let half = Half {
                cookie: channel_cookie(&rts).unwrap_or(connection),
                window: receive_window(&rts),
                reader,
                writer,
                out,
                server,
                port,
                user,
            };
            return self.pair(connection, half).await;
        }
        Err(Error::protocol("too many requests on the RPC proxy connection"))
    }

    /// A successor channel: IN_R1/A1 on an IN channel request, OUT_R1/A3 on an OUT channel request.
    async fn successor(
        &self,
        rts: &RtsPdu,
        out: bool,
        reader: BoxRead,
        writer: BoxWrite,
        user: Option<String>,
    ) -> Result<Option<ProxiedConnection>> {
        let cookies: Vec<Uuid> = rts
            .commands
            .iter()
            .filter_map(|c| match c {
                RtsCommand::Cookie(cookie) => Some(*cookie),
                _ => None,
            })
            .collect();
        let [connection, _predecessor, cookie] = cookies[..] else {
            return Err(Error::protocol("a recycling RTS PDU without its three cookies"));
        };
        let (out_channel, sender) = {
            let live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(live) = live.get(&connection) else {
                return Err(Error::protocol("a successor channel for an unknown virtual connection"));
            };
            if live.user != user {
                return Err(Error::protocol("a successor channel of another user"));
            }
            let sender = if out { &live.out_successors } else { &live.in_successors };
            (Arc::clone(&live.out), sender.clone())
        };
        tracing::debug!(%connection, %cookie, out, "successor channel");
        let counter = if out {
            &self.stats.out_channels
        } else {
            &self.stats.in_channels
        };
        counter.fetch_add(1, Ordering::Relaxed);
        sender
            .send(Successor { reader, writer, cookie })
            .map_err(|_| Error::protocol("the virtual connection of the successor channel ended"))?;
        if !out {
            // The client then ends the predecessor with IN_R1/A5 and goes on with the successor.
            let a4 = match self.recycling {
                ChannelRecycling::SameProxy => RtsPdu::in_r2_a4(),
                ChannelRecycling::OtherProxy => RtsPdu::in_r1_a4(rts::RTS_VERSION, RECEIVE_WINDOW, CONNECTION_TIMEOUT),
            };
            out_channel.lock().await.write(&a4.encode()).await?;
        }
        Ok(None)
    }

    async fn pair(&self, connection: Uuid, half: Half) -> Result<Option<ProxiedConnection>> {
        let Some((half, other)) = self.pending.pair(connection, half, PENDING_TIMEOUT)? else {
            return Ok(None);
        };
        let (out_half, in_half) = match (half.out, other.out) {
            (true, false) => (half, other),
            (false, true) => (other, half),
            _ => {
                return Err(Error::protocol(
                    "two channels of the same kind for one virtual connection",
                ));
            }
        };
        if out_half.user != in_half.user || out_half.server != in_half.server || out_half.port != in_half.port {
            return Err(Error::protocol(
                "the channels of a virtual connection differ in their user or server",
            ));
        }
        let Half {
            reader: out_reader,
            writer: mut out_writer,
            server,
            port,
            user,
            cookie: out_cookie,
            window: out_window,
            ..
        } = out_half;
        let mut response = format!(
            "HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: {OUT_CONTENT_LENGTH}\r\n\r\n"
        )
        .into_bytes();
        // CONN/A3, then CONN/C2 ([MS-RPCH] 2.2.4.4, 2.2.4.9).
        response.extend_from_slice(
            &RtsPdu::new(
                rts::flags::NONE,
                vec![RtsCommand::ConnectionTimeout(CONNECTION_TIMEOUT)],
            )
            .encode(),
        );
        response.extend_from_slice(
            &RtsPdu::new(
                rts::flags::NONE,
                vec![
                    RtsCommand::Version(rts::RTS_VERSION),
                    RtsCommand::ReceiveWindowSize(RECEIVE_WINDOW),
                    RtsCommand::ConnectionTimeout(CONNECTION_TIMEOUT),
                ],
            )
            .encode(),
        );
        out_writer.write_all(&response).await?;
        out_writer.flush().await?;
        tracing::debug!(%connection, %server, port, "RPC over HTTP virtual connection through the proxy");
        let out = Arc::new(AsyncMutex::new(OutChannel {
            writer: out_writer,
            sent: 0,
            watch: None,
        }));
        // The client acknowledges the OUT channel through the IN channel.
        let out_window = Arc::new(SendWindow::new(out_cookie, out_window.unwrap_or(RECEIVE_WINDOW)));
        let (items, incoming) = mpsc::unbounded_channel();
        let watch = watch_out(out_reader, &out, Arc::clone(&out_window), items.clone());
        out.lock().await.watch = Some(watch);
        let (in_successors, in_receiver) = mpsc::unbounded_channel();
        let (out_successors, out_receiver) = mpsc::unbounded_channel();
        self.live.lock().unwrap_or_else(PoisonError::into_inner).insert(
            connection,
            Live {
                user: user.clone(),
                out: Arc::clone(&out),
                in_successors,
                out_successors,
            },
        );
        let transport = ProxyServerTransport {
            reader: ProxyServerReader {
                in_window: ReceiveWindow::new(in_half.cookie, RECEIVE_WINDOW),
                out: Arc::clone(&out),
                incoming: {
                    // Read on a task of its own, so that the client's acknowledgments of the OUT channel are taken
                    // even while the server does not read: it may be waiting for them to send.
                    let queued = Arc::new(AtomicUsize::new(0));
                    let task = tokio::spawn(read_in(
                        in_half.reader,
                        in_half.writer,
                        in_receiver,
                        Arc::clone(&out_window),
                        items.clone(),
                        Arc::clone(&queued),
                        self.recycle_timeout.unwrap_or(RECYCLE_TIMEOUT),
                    ));
                    Incoming {
                        items: incoming,
                        queued,
                        _task: AbortOnDrop(task),
                    }
                },
                _registration: Registration {
                    live: Arc::clone(&self.live),
                    connection,
                },
            },
            writer: ProxyServerWriter {
                out,
                out_window,
                successors: out_receiver,
                items,
                lifetime: self.out_lifetime,
                recycling: self.recycling,
                recycle_timeout: self.recycle_timeout.unwrap_or(RECYCLE_TIMEOUT),
            },
        };
        Ok(Some(ProxiedConnection {
            transport,
            server,
            port,
            user,
        }))
    }
}

/// Removes a virtual connection from the live ones when its transport's reader ends.
struct Registration {
    live: LiveMap,
    connection: Uuid,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.connection);
    }
}

/// The proxy's end of a client's virtual connection: it reads the IN channel and writes the OUT channel, and
/// follows their recycling.
pub struct ProxyServerTransport {
    reader: ProxyServerReader,
    writer: ProxyServerWriter,
}

impl core::fmt::Debug for ProxyServerTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyServerTransport").finish_non_exhaustive()
    }
}

impl Transport for ProxyServerTransport {
    type Reader = ProxyServerReader;
    type Writer = ProxyServerWriter;

    fn split(self) -> (Self::Reader, Self::Writer) {
        (self.reader, self.writer)
    }
}

/// The client's IN channel.
pub struct ProxyServerReader {
    /// What the proxy acknowledges of the IN channel, on the OUT channel.
    in_window: ReceiveWindow,
    out: Arc<AsyncMutex<OutChannel>>,
    incoming: Incoming,
    _registration: Registration,
}

/// The RPC PDUs of the IN channel, from its reading task.
struct Incoming {
    items: mpsc::UnboundedReceiver<Result<InItem>>,
    /// The bytes of the PDUs in `items`, at most [`MAX_QUEUED`].
    queued: Arc<AtomicUsize>,
    _task: AbortOnDrop,
}

/// What the IN channel's reading task hands the reader.
enum InItem {
    Pdu(Vec<u8>),
    /// The IN channel was recycled: what follows comes on the channel of this cookie.
    Recycled(Uuid),
}

impl core::fmt::Debug for ProxyServerReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyServerReader").finish_non_exhaustive()
    }
}

/// Reads the IN channel: RPC PDUs go to the reader, the client's acknowledgments of the OUT channel open
/// `out_window`, IN_R1/A5 switches to the successor channel.
async fn read_in(
    mut channel: BoxRead,
    mut response: BoxWrite,
    mut successors: mpsc::UnboundedReceiver<Successor>,
    out_window: Arc<SendWindow>,
    items: mpsc::UnboundedSender<Result<InItem>>,
    queued: Arc<AtomicUsize>,
    recycle_timeout: Duration,
) {
    let result: Result<()> = async {
        loop {
            let pdu = read_pdu(&mut channel).await?;
            if !RtsPdu::is_rts(&pdu) {
                if queued.fetch_add(pdu.len(), Ordering::Relaxed) + pdu.len() > MAX_QUEUED {
                    return Err(Error::protocol(
                        "the client sends far beyond the IN channel's receive window",
                    ));
                }
                if items.send(Ok(InItem::Pdu(pdu))).is_err() {
                    return Ok(());
                }
                continue;
            }
            let rts = RtsPdu::decode(&pdu)?;
            if acknowledge_sent(&rts, &out_window) {
                continue;
            }
            // IN_R1/A5: the last PDU of the predecessor IN channel, naming its successor.
            if let (rts::flags::NONE, [RtsCommand::Cookie(cookie)]) = (rts.flags, &rts.commands[..]) {
                let successor = tokio::time::timeout(recycle_timeout, successors.recv())
                    .await
                    .map_err(|_| Error::protocol("no successor IN channel after IN_R1/A5"))?
                    .ok_or_else(|| Error::protocol("no successor IN channel after IN_R1/A5"))?;
                if successor.cookie != *cookie {
                    return Err(Error::protocol("IN_R1/A5 names another successor IN channel"));
                }
                channel = successor.reader;
                // The predecessor's response side closes with it.
                response = successor.writer;
                let _ = items.send(Ok(InItem::Recycled(*cookie)));
                tracing::debug!(%cookie, "IN channel recycled");
                continue;
            }
            if rts.flags & rts::flags::RECYCLE_CHANNEL != 0 {
                return Err(Error::protocol(format!("an unexpected recycling RTS PDU: {rts:?}")));
            }
            // OUT_R1/A7 or OUT_R2/A7, pings.
            tracing::trace!(?rts, "RTS PDU on the IN channel");
        }
    }
    .await;
    drop(response);
    // The client's acknowledgments of the OUT channel come on the IN channel.
    out_window.close();
    if let Err(error) = result {
        let _ = items.send(Err(error));
    }
}

impl TransportReader for ProxyServerReader {
    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            match self.incoming.items.recv().await {
                Some(Ok(InItem::Pdu(pdu))) => {
                    self.incoming.queued.fetch_sub(pdu.len(), Ordering::Relaxed);
                    if let Some(ack) = self.in_window.consumed(pdu.len()) {
                        self.out
                            .lock()
                            .await
                            .write(&RtsPdu::flow_control_ack(ack).encode())
                            .await?;
                    }
                    return Ok(pdu);
                }
                Some(Ok(InItem::Recycled(cookie))) => self.in_window = ReceiveWindow::new(cookie, RECEIVE_WINDOW),
                Some(Err(error)) => return Err(error),
                None => return Err(Error::Closed),
            }
        }
    }
}

/// The client's OUT channel.
pub struct ProxyServerWriter {
    out: Arc<AsyncMutex<OutChannel>>,
    out_window: Arc<SendWindow>,
    successors: mpsc::UnboundedReceiver<Successor>,
    /// To the reader, for the end of the OUT channel.
    items: mpsc::UnboundedSender<Result<InItem>>,
    lifetime: Option<u64>,
    recycling: ChannelRecycling,
    recycle_timeout: Duration,
}

impl core::fmt::Debug for ProxyServerWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyServerWriter").finish_non_exhaustive()
    }
}

impl ProxyServerWriter {
    /// Recycles the OUT channel: OUT_R1/A2 to the client, which opens the successor (OUT_R1/A3), then OUT_R1/A6
    /// and OUT_R1/A10 (A11 back on the successor), or OUT_R2/A6 (C1 back) and OUT_R2/B3.
    async fn recycle(&mut self) -> Result<()> {
        self.out.lock().await.write(&RtsPdu::out_r1_a2().encode()).await?;
        let mut successor = tokio::time::timeout(self.recycle_timeout, self.successors.recv())
            .await
            .map_err(|_| Error::protocol("the client did not open the successor OUT channel"))?
            .ok_or_else(|| Error::protocol("the client did not open the successor OUT channel"))?;
        let mut out = self.out.lock().await;
        // From here on, the client may close the predecessor: on OUT_R1/A10 or OUT_R2/B3, before the successor's
        // response ([MS-RPCH] 3.2.2.5.8, 3.2.2.5.10). Its task waits for the lock at most, and goes no further.
        drop(out.watch.take());
        match self.recycling {
            ChannelRecycling::OtherProxy => {
                out.write(&RtsPdu::out_r1_a6(rts::RTS_VERSION, CONNECTION_TIMEOUT).encode())
                    .await?;
                out.write(&RtsPdu::out_r1_a10().encode()).await?;
            }
            ChannelRecycling::SameProxy => out.write(&RtsPdu::out_r2_a6().encode()).await?,
        }
        // OUT_R1/A11 or OUT_R2/C1 completes the successor's request body.
        let last = tokio::time::timeout(self.recycle_timeout, read_pdu(&mut successor.reader))
            .await
            .map_err(|_| Error::protocol("the client did not complete the successor OUT channel"))??;
        if !RtsPdu::is_rts(&last) {
            return Err(Error::protocol("a data PDU on the successor OUT channel request"));
        }
        if self.recycling == ChannelRecycling::SameProxy {
            out.write(&RtsPdu::out_r2_b3().encode()).await?;
        }
        let response = format!(
            "HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: {OUT_CONTENT_LENGTH}\r\n\r\n"
        );
        successor.writer.write_all(response.as_bytes()).await?;
        successor.writer.flush().await?;
        let mut predecessor = core::mem::replace(&mut out.writer, successor.writer);
        out.sent = 0;
        self.out_window.reset(successor.cookie, None);
        let watch = watch_out(
            successor.reader,
            &self.out,
            Arc::clone(&self.out_window),
            self.items.clone(),
        );
        out.watch = Some(watch);
        drop(out);
        let _ = predecessor.shutdown().await;
        tracing::debug!(cookie = %successor.cookie, "OUT channel recycled");
        Ok(())
    }
}

impl TransportWriter for ProxyServerWriter {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        if let Some(lifetime) = self.lifetime {
            let sent = self.out.lock().await.sent;
            if sent + pdu.len() as u64 > lifetime
                && let Err(error) = self.recycle().await
            {
                // The OUT channel is spent: close it, or a client still waiting for the recycling would wait on it
                // forever (the reader half keeps it open).
                let _ = self.out.lock().await.writer.shutdown().await;
                self.out_window.close();
                let _ = self.items.send(Err(Error::Closed));
                return Err(error);
            }
        }
        self.out_window.reserve(pdu.len()).await?;
        self.out.lock().await.write(pdu).await
    }

    async fn close(self) -> Result<()> {
        Ok(self.out.lock().await.writer.shutdown().await?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// A client that goes on sending while the server does not read is cut off, instead of growing the queue
    /// without bound.
    #[tokio::test]
    async fn the_queue_of_the_in_channel_is_bounded() {
        let (mut client, proxy) = tokio::io::duplex(64 * 1024);
        let (reader, writer) = tokio::io::split(proxy);
        let (_successors, successors) = mpsc::unbounded_channel();
        let (items, mut incoming) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let window = Arc::new(SendWindow::new(Uuid::new(1, 2, 3, [4; 8]), RECEIVE_WINDOW));
        let task = tokio::spawn(read_in(
            Box::new(reader),
            Box::new(writer),
            successors,
            window,
            items,
            queued,
            Duration::from_secs(1),
        ));
        // A request PDU of 4096 bytes.
        let mut pdu = vec![5, 0, 0, 3, 0x10, 0, 0, 0, 0x00, 0x10, 0, 0, 1, 0, 0, 0];
        pdu.resize(4096, 0);
        for _ in 0..2 * MAX_QUEUED / pdu.len() {
            if client.write_all(&pdu).await.is_err() {
                break;
            }
        }
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the proxy still queues what the client sends")
            .unwrap();
        let mut bytes = 0;
        let error = loop {
            match incoming.recv().await {
                Some(Ok(InItem::Pdu(pdu))) => bytes += pdu.len(),
                Some(Ok(InItem::Recycled(_))) => {}
                Some(Err(error)) => break error,
                None => panic!("the queue ended without an error"),
            }
        };
        assert!(bytes <= MAX_QUEUED, "{bytes} bytes queued");
        assert!(error.to_string().contains("receive window"), "{error}");
    }

    /// The client closes its OUT channel only: the server waited on the IN channel for ever.
    #[tokio::test]
    async fn the_end_of_the_out_channel_ends_the_virtual_connection() {
        use crate::http::{HttpTransport, ProxyOptions};

        let (in_client, in_proxy) = tokio::io::duplex(1 << 16);
        let (out_client, out_proxy) = tokio::io::duplex(1 << 16);
        let channels = RpcProxyChannels::default();
        let options = ProxyOptions::new("proxy", "server", 593);
        let (client, first, second) = tokio::join!(
            HttpTransport::through_proxy(in_client, out_client, &options),
            channels.offer(in_proxy),
            channels.offer(out_proxy),
        );
        let (reader, _writer) = client.unwrap().split();
        let connection = first.unwrap().or_else(|| second.unwrap()).unwrap();
        let (mut server, _server_writer) = connection.transport.split();
        drop(reader);
        let ended = tokio::time::timeout(Duration::from_secs(10), server.receive()).await;
        assert!(
            ended
                .expect("the virtual connection ends with its OUT channel")
                .is_err()
        );
    }

    /// Reads the PDUs of an OUT channel up to an RTS PDU like `wanted`.
    async fn read_to(stream: &mut (impl AsyncRead + Unpin), wanted: &RtsPdu) {
        while read_pdu(stream).await.unwrap() != wanted.encode() {}
    }

    async fn skip_head(stream: &mut (impl AsyncRead + Unpin)) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
    }

    /// The client closes the predecessor OUT channel as soon as it may, while the proxy still writes the response of
    /// the successor: the virtual connection goes on.
    #[tokio::test]
    async fn a_predecessor_closed_early_does_not_end_the_virtual_connection() {
        for recycling in [ChannelRecycling::SameProxy, ChannelRecycling::OtherProxy] {
            let id = |n| Uuid::new(n, 0, 0, [7; 8]);
            let (connection, out_cookie, successor_cookie) = (id(1), id(2), id(3));
            let request = |method: &str, pdu: RtsPdu| {
                let mut request =
                    format!("{method} /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n")
                        .into_bytes();
                request.extend_from_slice(&pdu.encode());
                request
            };
            let channels = RpcProxyChannels::default()
                .with_out_channel_lifetime(1000)
                .with_recycling(recycling);
            let (mut in_client, in_proxy) = tokio::io::duplex(1 << 16);
            let (mut out_client, out_proxy) = tokio::io::duplex(1 << 16);
            let b1 = RtsPdu::conn_b1(connection, id(4), 1_000_000, 0, id(5));
            in_client.write_all(&request("RPC_IN_DATA", b1)).await.unwrap();
            let a1 = RtsPdu::conn_a1(connection, out_cookie, RECEIVE_WINDOW);
            out_client.write_all(&request("RPC_OUT_DATA", a1)).await.unwrap();
            let (first, second) = tokio::join!(channels.offer(in_proxy), channels.offer(out_proxy));
            let opened = first.unwrap().or_else(|| second.unwrap()).unwrap();
            let (mut reader, mut writer) = opened.transport.split();

            let mut data = vec![5, 0, 2, 3, 0x10, 0, 0, 0, 0x58, 2, 0, 0, 1, 0, 0, 0];
            data.resize(600, 0);
            let sent = data.clone();
            let sending = tokio::spawn(async move {
                for _ in 0..2 {
                    writer.send(&sent).await.unwrap();
                }
                writer
            });
            skip_head(&mut out_client).await;
            read_to(&mut out_client, &RtsPdu::out_r1_a2()).await;
            // The response of the successor does not fit: the proxy waits in the middle of it.
            let (client, proxy) = tokio::io::duplex(16);
            let (mut read, mut write) = tokio::io::split(client);
            let offer = tokio::spawn(async move { channels.offer(proxy).await.map(|c| c.is_none()) });
            let a3 = RtsPdu::out_r1_a3(connection, out_cookie, successor_cookie, RECEIVE_WINDOW);
            write.write_all(&request("RPC_OUT_DATA", a3)).await.unwrap();
            assert!(offer.await.unwrap().unwrap());
            match recycling {
                ChannelRecycling::SameProxy => {
                    read_to(&mut out_client, &RtsPdu::out_r2_a6()).await;
                    write.write_all(&RtsPdu::out_r2_c1().encode()).await.unwrap();
                    read_to(&mut out_client, &RtsPdu::out_r2_b3()).await;
                }
                ChannelRecycling::OtherProxy => {
                    read_to(&mut out_client, &RtsPdu::out_r1_a10()).await;
                    write.write_all(&RtsPdu::out_r1_a10().encode()).await.unwrap();
                }
            }
            drop(out_client);
            tokio::time::sleep(Duration::from_millis(100)).await;
            skip_head(&mut read).await;
            let received = tokio::time::timeout(Duration::from_secs(10), read_pdu(&mut read)).await;
            assert_eq!(received.expect("the PDU that waited for the successor").unwrap(), data);
            let mut writer = sending.await.unwrap();
            // Both ways.
            in_client.write_all(&data).await.unwrap();
            let received = tokio::time::timeout(Duration::from_secs(10), reader.receive()).await;
            assert_eq!(received.unwrap().unwrap(), data);
            writer.lifetime = None;
            let (written, read) = tokio::join!(writer.send(&data), read_pdu(&mut read));
            written.unwrap();
            assert_eq!(read.unwrap(), data);
        }
    }

    #[test]
    fn request_lines() {
        assert_eq!(
            parse_request_line("RPC_IN_DATA /rpc/rpcproxy.dll?server.example.com:593 HTTP/1.1").unwrap(),
            (false, String::from("server.example.com"), 593)
        );
        assert_eq!(
            parse_request_line("RPC_OUT_DATA /rpc/rpcproxy.dll?[::1]:6001 HTTP/1.1").unwrap(),
            (true, String::from("[::1]"), 6001)
        );
        assert!(parse_request_line("GET / HTTP/1.1").is_err());
        assert!(parse_request_line("RPC_IN_DATA /rpc/rpcproxy.dll HTTP/1.1").is_err());
        assert!(parse_request_line("RPC_IN_DATA /rpc/rpcproxy.dll?server HTTP/1.1").is_err());
    }
}
