//! `ncacn_http`, RPC over HTTP v2 ([MS-RPCH]), on any two `futures` streams: two TCP connections natively, or two
//! JMUX channels over one gateway WebSocket. Either straight to the server's endpoint (port 593 for the endpoint
//! mapper), or through an RPC proxy (IIS's `/rpc/rpcproxy.dll`, port 80 or, with TLS left to the caller, 443).
//!
//! [`HttpStream::direct`] plays the proxies' part, as ironmsrpc-tokio's `HttpTransport::direct` does: the legacy
//! server response on both connections, CONN/A2 on the OUT connection, CONN/B2 on the IN connection, then
//! CONN/C1. [`HttpStream::through_proxy`] authenticates each connection to the proxy ([`ProxyAuth`]: NTLM or
//! Negotiate on echo requests, or Basic in [`ProxyOptions::authorization`]), sends `RPC_OUT_DATA` with CONN/A1 and
//! `RPC_IN_DATA` with CONN/B1, then reads the HTTP 200, CONN/A3 and CONN/C2.
//!
//! The result is one `AsyncRead + AsyncWrite` byte stream for [`AsyncRpcClient`](crate::AsyncRpcClient): writes
//! go to the IN channel; reads come from the OUT channel, without its RTS PDUs. Flow control holds both ways
//! ([MS-RPCH] 3.2.1.5.1): the OUT channel is acknowledged every half window (on the OUT connection when direct,
//! through the IN channel to the outbound proxy otherwise, between PDUs), and writes stay within the receiver's
//! window for the IN channel (CONN/B3 or CONN/C2), which its acknowledgments (on the IN connection when direct,
//! on the OUT channel otherwise) open again; a write that finds the window full waits for one. Channel recycling
//! is not supported: a virtual connection lasts the channels' lifetime (1 GiB by default).

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironmsrpc_connector::{AsyncNetworkClient, ConnectorResult, SecurityProvider};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, FlowControlAck, RtsCommand, RtsPdu};
use ironmsrpc_pdu::{HEADER_SIZE, frame_len};

/// The legacy server response ([MS-RPCH] 2.1.1.2.1, 2.1.2.2.1).
const LEGACY_SERVER_RESPONSE: &[u8] = b"ncacn_http/1.0";
/// The receive window of the OUT channel.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The lifetime of the channels.
const CHANNEL_LIFETIME: u32 = 0x4000_0000;
/// The smallest content length of an IN channel request ([MS-RPCH] 2.1.2.1.1).
const MIN_CHANNEL_LIFETIME: u32 = 128 * 1024;
/// Connection time-out announced to the server, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;
/// Client keep-alive interval announced to the proxy, in milliseconds.
const KEEPALIVE: u32 = 300_000;
/// The body of Windows clients' echo requests (IIS answers an empty one with 500).
const ECHO_BODY: [u8; 4] = [0xF8, 0xE8, 0x18, 0x08];
/// Largest PDU accepted on the OUT channel.
const MAX_PDU: usize = 0xFFFF;
/// What the OUT channel may bring that the client does not read, while it writes.
const MAX_UNREAD: usize = 64 * 1024 * 1024;
/// The longest HTTP header read.
const MAX_HEAD: usize = 16 * 1024;
/// The bytes of a PDU header that hold its `frag_length`.
const FRAG_LENGTH_END: usize = 10;

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn refused(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason.into())
}

/// A random version 4 UUID, for the cookies.
fn new_cookie() -> io::Result<Uuid> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("no random source: {e}")))?;
    bytes[7] = (bytes[7] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Ok(Uuid::from_le_bytes(bytes))
}

async fn read_legacy_response<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<()> {
    let mut banner = [0; LEGACY_SERVER_RESPONSE.len()];
    stream.read_exact(&mut banner).await?;
    if banner != LEGACY_SERVER_RESPONSE {
        return Err(invalid("the server did not send the ncacn_http legacy server response"));
    }
    Ok(())
}

/// The length of the PDU that starts `bytes`, once it is known.
fn pdu_len(bytes: &[u8]) -> io::Result<Option<usize>> {
    frame_len(bytes).map_err(|e| invalid(e.to_string()))
}

async fn read_pdu<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Vec<u8>> {
    let mut pdu = vec![0; HEADER_SIZE];
    stream.read_exact(&mut pdu).await?;
    let len = pdu_len(&pdu)?.ok_or_else(|| invalid("PDU header truncated"))?;
    pdu.resize(len, 0);
    stream.read_exact(&mut pdu[HEADER_SIZE..]).await?;
    Ok(pdu)
}

/// Reads an RTS PDU, skipping pings and acknowledgments.
async fn read_rts<R: AsyncRead + Unpin>(stream: &mut R, what: &str) -> io::Result<RtsPdu> {
    loop {
        let pdu = read_pdu(stream).await?;
        if !RtsPdu::is_rts(&pdu) {
            return Err(invalid(format!("a data PDU instead of {what}")));
        }
        let rts = RtsPdu::decode(&pdu).map_err(|e| invalid(e.to_string()))?;
        if rts.flags & (rts::flags::PING | rts::flags::OTHER_CMD) != 0 {
            continue;
        }
        return Ok(rts);
    }
}

/// The receive window an RTS PDU announces.
fn receive_window(rts: &RtsPdu) -> Option<u32> {
    rts.find(|c| match c {
        RtsCommand::ReceiveWindowSize(size) => Some(*size),
        _ => None,
    })
}

/// An HTTP response head: its status and headers.
struct HttpHead {
    status_line: String,
    status: u16,
    headers: Vec<(String, String)>,
}

impl HttpHead {
    /// Reads a head, byte by byte so that nothing past it is consumed.
    async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Self> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > MAX_HEAD {
                return Err(invalid("HTTP header too long"));
            }
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default().to_owned();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| invalid(format!("a malformed HTTP status line: {status_line}")))?;
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect();
        Ok(Self {
            status_line,
            status,
            headers,
        })
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Reads and drops the body (bounded: echo and authentication messages are short).
    async fn skip_body<R: AsyncRead + Unpin>(&self, stream: &mut R) -> io::Result<()> {
        let len: usize = match self.values("Content-Length").next() {
            Some(value) => value
                .parse()
                .map_err(|_| invalid(format!("a malformed Content-Length: {value}")))?,
            None => 0,
        };
        if len > MAX_HEAD {
            return Err(invalid("an HTTP body too long for an authentication leg"));
        }
        let mut body = vec![0; len];
        stream.read_exact(&mut body).await
    }

    /// The token of `scheme` in a `WWW-Authenticate` header.
    fn challenge(&self, scheme: &str) -> io::Result<Option<Vec<u8>>> {
        for value in self.values("WWW-Authenticate") {
            let (name, token) = value.split_once(' ').unwrap_or((value, ""));
            if name.eq_ignore_ascii_case(scheme) {
                let token = token.trim();
                if token.is_empty() {
                    return Ok(None);
                }
                return base64::decode(token)
                    .map(Some)
                    .ok_or_else(|| invalid("a malformed WWW-Authenticate token"));
            }
        }
        Ok(None)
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
    /// The content length of the IN channel request, which bounds what the virtual connection can send (there is
    /// no recycling). 1 GiB by default, as Windows clients; at least 128 KiB.
    pub channel_lifetime: u32,
}

/// Without the password of `authorization`, nor the path, which can have a token in it.
impl core::fmt::Debug for ProxyOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyOptions")
            .field("proxy_host", &self.proxy_host)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("authorization", &self.authorization.as_ref().map(|_| "<redacted>"))
            .field("channel_lifetime", &self.channel_lifetime)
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
            channel_lifetime: CHANNEL_LIFETIME,
        }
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

    /// An echo request ([MS-RPCH] 2.1.2.1.5) carrying an authentication leg.
    fn echo(&self, method: &str, authorization: &str) -> Vec<u8> {
        let len = u32::try_from(ECHO_BODY.len()).unwrap_or(u32::MAX);
        let mut request = self.head(method, len, Some(authorization));
        request.extend_from_slice(&ECHO_BODY);
        request
    }
}

/// Makes the security context of one connection to the proxy.
pub type MakeProxyContext<'a> = dyn Fn() -> ConnectorResult<Box<dyn SecurityProvider>> + 'a;

/// NTLM or Negotiate authentication of each connection to the RPC proxy. NTLM and Negotiate authenticate the
/// connection, not a request: the token exchange runs on echo requests, each answered by `401` with the proxy's
/// next token until the proxy answers the echo response, and the channel's request follows on the same,
/// authenticated, connection.
pub struct ProxyAuth<'a> {
    /// The scheme of the `Authorization` header: `NTLM`, or `Negotiate` for SPNEGO and Kerberos.
    pub scheme: String,
    /// Makes the context of one connection (each channel has its own): an `SspiProvider` for the proxy's SPN
    /// (`HTTP/proxy.example.com`), made `for_http`.
    pub make: Box<MakeProxyContext<'a>>,
    /// Where Kerberos sends its network requests (a KDC proxy, with `fetch` in a browser).
    pub network: Option<&'a dyn AsyncNetworkClient>,
}

impl core::fmt::Debug for ProxyAuth<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl ProxyAuth<'_> {
    /// Authenticates the connection `stream` with echo requests of `method`.
    async fn authenticate<S>(&self, stream: &mut S, options: &ProxyOptions, method: &str) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let context_error = |e: ironmsrpc_connector::ConnectorError| refused(format!("proxy authentication: {e}"));
        let mut provider = (self.make)().map_err(context_error)?;
        let mut server_token: Option<Vec<u8>> = None;
        // Bounds the exchange: NTLM takes two legs, SPNEGO a few more.
        for _ in 0..8 {
            let step = match self.network {
                Some(network) => provider.step_async(server_token.as_deref(), network).await,
                None => provider.step(server_token.as_deref()),
            }
            .map_err(context_error)?;
            let authorization = format!("{} {}", self.scheme, base64::encode(&step.token));
            stream.write_all(&options.echo(method, &authorization)).await?;
            stream.flush().await?;
            let head = HttpHead::read(stream).await?;
            head.skip_body(stream).await?;
            let token = head.challenge(&self.scheme)?;
            match head.status {
                401 => {
                    let Some(token) = token else {
                        return Err(refused(format!(
                            "the RPC proxy refused the {} authentication",
                            self.scheme
                        )));
                    };
                    server_token = Some(token);
                }
                200 => {
                    // The last token of a mutual authentication (Kerberos), if the context wants it.
                    if let Some(token) = token
                        && !step.complete
                    {
                        match self.network {
                            Some(network) => provider.step_async(Some(&token), network).await,
                            None => provider.step(Some(&token)),
                        }
                        .map_err(context_error)?;
                    }
                    return Ok(());
                }
                _ => {
                    return Err(refused(format!(
                        "the RPC proxy answered the echo request with {}",
                        head.status_line
                    )));
                }
            }
        }
        Err(refused("the proxy authentication does not complete"))
    }
}

/// RPC over HTTP v2: one byte stream made of an OUT and an IN connection.
#[derive(Debug)]
pub struct HttpStream<O, I> {
    out_channel: O,
    in_channel: I,
    /// Through an RPC proxy: the acknowledgments of the OUT channel go through the IN channel, and those of the
    /// IN channel come on the OUT channel; the proxy answers the IN channel only on errors.
    via_proxy: bool,
    out_cookie: Uuid,
    /// Bytes read from the OUT channel, not yet cut into PDUs.
    raw: Vec<u8>,
    /// Data PDUs ready for the reader, and how much of them was read.
    ready: Vec<u8>,
    position: usize,
    /// A flow control acknowledgment of the OUT channel, waiting to be written.
    ack: Vec<u8>,
    /// An acknowledgment was written, on the channel that carries them, and not flushed yet.
    ack_unflushed: bool,
    received: u32,
    unacknowledged: u32,
    in_closed: bool,
    out_closed: bool,
    /// Bytes read from the IN connection (the server's acknowledgments when direct), not yet cut into PDUs.
    in_raw: Vec<u8>,
    in_cookie: Uuid,
    /// What was sent on the IN channel, and what the receiver's window has left of it.
    sent: u32,
    available: i64,
    /// Bytes to write on the IN channel before anything else: an acknowledgment, or a PDU header held back.
    in_queue: Vec<u8>,
    /// The start of a PDU written in pieces too short to give its length.
    head: Vec<u8>,
    /// What is left of the PDU being written: acknowledgments go between PDUs only.
    pdu_left: usize,
    /// What the IN channel request's content length has left (through a proxy).
    in_remaining: u64,
    /// Why the acknowledgments can no longer go, or come. What the server sent before is still read.
    side_failure: Option<io::Error>,
}

impl<O, I> HttpStream<O, I>
where
    O: AsyncRead + AsyncWrite + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    fn new(out_channel: O, in_channel: I, via_proxy: bool, cookies: (Uuid, Uuid), in_window: u32) -> Self {
        Self {
            out_channel,
            in_channel,
            via_proxy,
            out_cookie: cookies.0,
            raw: Vec::new(),
            ready: Vec::new(),
            position: 0,
            ack: Vec::new(),
            ack_unflushed: false,
            received: 0,
            unacknowledged: 0,
            in_closed: false,
            out_closed: false,
            in_raw: Vec::new(),
            in_cookie: cookies.1,
            sent: 0,
            available: i64::from(in_window),
            in_queue: Vec::new(),
            head: Vec::new(),
            pdu_left: 0,
            in_remaining: u64::MAX,
            side_failure: None,
        }
    }

    /// Sets up the virtual connection on two connections to the server's `ncacn_http` endpoint.
    pub async fn direct(mut out_channel: O, mut in_channel: I) -> io::Result<Self> {
        let connection = new_cookie()?;
        let in_cookie = new_cookie()?;
        let out_cookie = new_cookie()?;
        read_legacy_response(&mut out_channel).await?;
        read_legacy_response(&mut in_channel).await?;
        out_channel
            .write_all(&RtsPdu::conn_a2(connection, out_cookie, CHANNEL_LIFETIME, RECEIVE_WINDOW).encode())
            .await?;
        out_channel.flush().await?;
        // The client address is not known through a gateway; Windows does not check it.
        let client = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        let b2 = RtsPdu::conn_b2(
            connection,
            in_cookie,
            RECEIVE_WINDOW,
            CONNECTION_TIMEOUT,
            new_cookie()?,
            client,
        );
        in_channel.write_all(&b2.encode()).await?;
        in_channel.flush().await?;
        let c1 = read_rts(&mut out_channel, "CONN/C1").await?;
        if c1.commands.len() != 3 {
            return Err(invalid("unexpected RTS PDU instead of CONN/C1"));
        }
        // CONN/B3 on the IN connection: the server's receive window.
        let b3 = read_pdu(&mut in_channel).await?;
        let in_window = RtsPdu::decode(&b3)
            .ok()
            .and_then(|rts| receive_window(&rts))
            .unwrap_or(RECEIVE_WINDOW);
        Ok(Self::new(
            out_channel,
            in_channel,
            false,
            (out_cookie, in_cookie),
            in_window,
        ))
    }

    /// Sets up the virtual connection through an RPC proxy, on two connections to it, each authenticated with
    /// `auth` first if given.
    pub async fn through_proxy(
        mut out_channel: O,
        mut in_channel: I,
        options: &ProxyOptions,
        auth: Option<&ProxyAuth<'_>>,
    ) -> io::Result<Self> {
        let lifetime = options.channel_lifetime;
        if lifetime < MIN_CHANNEL_LIFETIME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the IN channel lifetime is below 128 KiB",
            ));
        }
        if let Some(auth) = auth {
            auth.authenticate(&mut out_channel, options, "RPC_OUT_DATA").await?;
            auth.authenticate(&mut in_channel, options, "RPC_IN_DATA").await?;
        }
        let connection = new_cookie()?;
        let in_cookie = new_cookie()?;
        let out_cookie = new_cookie()?;
        let a1 = RtsPdu::conn_a1(connection, out_cookie, RECEIVE_WINDOW).encode();
        let a1_len = u32::try_from(a1.len()).unwrap_or(u32::MAX);
        let mut out_request = options.head("RPC_OUT_DATA", a1_len, options.authorization.as_deref());
        out_request.extend_from_slice(&a1);
        out_channel.write_all(&out_request).await?;
        out_channel.flush().await?;
        let b1 = RtsPdu::conn_b1(connection, in_cookie, lifetime, KEEPALIVE, new_cookie()?).encode();
        let mut in_request = options.head("RPC_IN_DATA", lifetime, options.authorization.as_deref());
        in_request.extend_from_slice(&b1);
        in_channel.write_all(&in_request).await?;
        in_channel.flush().await?;

        let head = HttpHead::read(&mut out_channel).await?;
        if head.status != 200 {
            return Err(refused(format!("the RPC proxy answered {}", head.status_line)));
        }
        read_rts(&mut out_channel, "CONN/A3").await?;
        let c2 = read_rts(&mut out_channel, "CONN/C2").await?;
        if c2.commands.len() != 3 {
            return Err(invalid("unexpected RTS PDU instead of CONN/C2"));
        }
        // The inbound proxy's receive window, for the IN channel ([MS-RPCH] 3.2.2.5.6).
        let in_window = receive_window(&c2).unwrap_or(RECEIVE_WINDOW);
        let mut stream = Self::new(out_channel, in_channel, true, (out_cookie, in_cookie), in_window);
        stream.in_remaining = u64::from(lifetime) - b1.len() as u64;
        Ok(stream)
    }

    /// Takes the acknowledgments of the IN channel an RTS PDU carries.
    fn acknowledge_sent(&mut self, rts: &RtsPdu) {
        for command in &rts.commands {
            if let RtsCommand::FlowControlAck(ack) = command
                && ack.channel_cookie == self.in_cookie
            {
                let unacknowledged = self.sent.wrapping_sub(ack.bytes_received);
                self.available = i64::from(ack.available_window) - i64::from(unacknowledged);
            }
        }
    }

    /// Cuts the PDUs out of what was read: RTS PDUs are taken (acknowledgments) or dropped (recycling refused),
    /// data PDUs are queued and counted for flow control.
    fn process(&mut self) -> io::Result<()> {
        while let Some(len) = pdu_len(&self.raw)? {
            if len > MAX_PDU {
                return Err(invalid("bad frag_length on the OUT channel"));
            }
            if self.raw.len() < len {
                break;
            }
            let pdu: Vec<u8> = self.raw.drain(..len).collect();
            if RtsPdu::is_rts(&pdu) {
                let rts = RtsPdu::decode(&pdu).map_err(|e| invalid(e.to_string()))?;
                if rts.flags & rts::flags::RECYCLE_CHANNEL != 0 {
                    return Err(invalid("the server recycles the OUT channel, which is not supported"));
                }
                self.acknowledge_sent(&rts);
                continue;
            }
            let pdu_len = u32::try_from(len).unwrap_or(u32::MAX);
            self.received = self.received.wrapping_add(pdu_len);
            self.unacknowledged = self.unacknowledged.saturating_add(pdu_len);
            if self.unacknowledged >= RECEIVE_WINDOW / 2 {
                self.unacknowledged = 0;
                let ack = FlowControlAck {
                    bytes_received: self.received,
                    available_window: RECEIVE_WINDOW,
                    channel_cookie: self.out_cookie,
                };
                let rts = if self.via_proxy {
                    RtsPdu::flow_control_ack_to(rts::destination::OUT_PROXY, ack)
                } else {
                    RtsPdu::flow_control_ack(ack)
                };
                self.ack.extend_from_slice(&rts.encode());
            }
            if self.position == self.ready.len() {
                self.ready.clear();
                self.position = 0;
            }
            self.ready.extend_from_slice(&pdu);
        }
        Ok(())
    }

    /// Takes the server's acknowledgments of the IN channel, on the IN connection (direct).
    fn process_in(&mut self) -> io::Result<()> {
        while let Some(len) = pdu_len(&self.in_raw)? {
            if len > MAX_PDU {
                return Err(invalid("bad frag_length on the IN connection"));
            }
            if self.in_raw.len() < len {
                break;
            }
            let pdu: Vec<u8> = self.in_raw.drain(..len).collect();
            if let Ok(rts) = RtsPdu::decode(&pdu) {
                self.acknowledge_sent(&rts);
            }
        }
        Ok(())
    }

    /// Writes what it can of `in_queue`; whether it is empty.
    fn drain_in_queue(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        while !self.in_queue.is_empty() {
            match Pin::new(&mut self.in_channel).poll_write(cx, &self.in_queue) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    self.in_queue.drain(..n);
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Between two PDUs on the IN channel: nothing held back, nothing left of the last one.
    fn between_pdus(&self) -> bool {
        self.pdu_left == 0 && self.head.is_empty() && self.in_queue.is_empty()
    }

    /// Counts `len` bytes against the IN channel request's content length.
    fn spend(&mut self, len: usize) -> io::Result<()> {
        self.in_remaining = self
            .in_remaining
            .checked_sub(len as u64)
            .ok_or_else(|| io::Error::other("the IN channel's content length is used up (no recycling)"))?;
        Ok(())
    }

    /// Writes what it can of a pending acknowledgment, and reads what the server sends on the IN connection.
    fn poll_side_work(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.via_proxy {
            if !self.ack.is_empty() && self.between_pdus() {
                let ack = core::mem::take(&mut self.ack);
                self.spend(ack.len())?;
                self.in_queue = ack;
                self.ack_unflushed = true;
            }
            if self.drain_in_queue(cx)? && self.ack_unflushed {
                self.ack_unflushed = Pin::new(&mut self.in_channel).poll_flush(cx)?.is_pending();
            }
        } else {
            while !self.ack.is_empty() {
                match Pin::new(&mut self.out_channel).poll_write(cx, &self.ack) {
                    Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                    Poll::Ready(Ok(n)) => {
                        self.ack.drain(..n);
                        self.ack_unflushed = true;
                    }
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Pending => break,
                }
            }
            if self.ack.is_empty() && self.ack_unflushed {
                self.ack_unflushed = Pin::new(&mut self.out_channel).poll_flush(cx)?.is_pending();
            }
        }
        let mut chunk = [0; 512];
        while !self.in_closed {
            match Pin::new(&mut self.in_channel).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(0) | Err(_)) => self.in_closed = true,
                // Through a proxy, the IN channel's response comes only on errors; the OUT channel tells them.
                Poll::Ready(Ok(_)) if self.via_proxy => {}
                Poll::Ready(Ok(n)) => {
                    self.in_raw.extend_from_slice(&chunk[..n]);
                    self.process_in()?;
                }
                Poll::Pending => break,
            }
        }
        Ok(())
    }

    /// Reads the OUT channel into `raw` (through a proxy, the IN channel's acknowledgments come there, and a
    /// writer waiting for one must read them).
    fn read_out(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut chunk = [0; 8192];
        while !self.out_closed {
            if self.ready.len() - self.position > MAX_UNREAD {
                return Err(invalid("the server sends far more than the client reads"));
            }
            match Pin::new(&mut self.out_channel).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(0)) => self.out_closed = true,
                Poll::Ready(Ok(n)) => {
                    self.raw.extend_from_slice(&chunk[..n]);
                    self.process()?;
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        Ok(())
    }

    fn write_in(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.via_proxy {
            self.read_out(cx)?;
        }
        self.poll_side_work(cx)?;
        if !self.in_queue.is_empty() {
            // The IN channel is busy with an acknowledgment or a held-back header: the drain registered the waker.
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pdu_left == 0 {
            // A new PDU: its length, from the first bytes of its header.
            let missing = FRAG_LENGTH_END - self.head.len();
            if buf.len() < missing {
                self.head.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
            let mut start = core::mem::take(&mut self.head);
            let held = start.len();
            start.extend_from_slice(&buf[..missing]);
            let len = pdu_len(&start)?.ok_or_else(|| invalid("a write that does not start a PDU"))?;
            if held > 0 {
                // The pieces held back go first; this write's part of the header follows with the rest.
                start.truncate(held);
                self.spend(held)?;
                self.count_sent(held);
                self.in_queue = start;
            }
            self.pdu_left = len - held;
            if !self.drain_in_queue(cx)? {
                return Poll::Pending;
            }
        }
        // Within the receiver's window, unless nothing more can open it (the server is gone: the write will tell).
        let window = if self.in_closed && !self.via_proxy {
            buf.len()
        } else {
            usize::try_from(self.available.max(0)).unwrap_or(usize::MAX)
        };
        let room = buf.len().min(self.pdu_left).min(window);
        if room == 0 {
            if self.via_proxy && self.out_closed {
                // The proxy's acknowledgments come on the OUT channel, which ended.
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "the OUT channel ended")));
            }
            // The window is full: an acknowledgment, read on either connection, wakes the writer.
            return Poll::Pending;
        }
        match Pin::new(&mut self.in_channel).poll_write(cx, &buf[..room]) {
            Poll::Ready(Ok(n)) => {
                self.spend(n)?;
                self.count_sent(n);
                self.pdu_left -= n;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn count_sent(&mut self, len: usize) {
        let counted = u32::try_from(len).unwrap_or(u32::MAX);
        self.sent = self.sent.wrapping_add(counted);
        self.available -= i64::from(counted);
    }
}

impl<O, I> AsyncRead for HttpStream<O, I>
where
    O: AsyncRead + AsyncWrite + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            if this.side_failure.is_none() {
                this.side_failure = this.poll_side_work(cx).err();
            }
            if this.position < this.ready.len() {
                let n = buf.len().min(this.ready.len() - this.position);
                buf[..n].copy_from_slice(&this.ready[this.position..this.position + n]);
                this.position += n;
                return Poll::Ready(Ok(n));
            }
            if this.out_closed {
                return Poll::Ready(Ok(0));
            }
            let mut chunk = [0; 8192];
            match Pin::new(&mut this.out_channel).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(0)) => {
                    this.out_closed = true;
                    return Poll::Ready(Ok(0));
                }
                Poll::Ready(Ok(n)) => {
                    this.raw.extend_from_slice(&chunk[..n]);
                    this.process()?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // A server that is still there would wait for the acknowledgments.
                Poll::Pending => {
                    return match this.side_failure.take() {
                        Some(error) => {
                            this.out_closed = true;
                            Poll::Ready(Err(error))
                        }
                        None => Poll::Pending,
                    };
                }
            }
        }
    }
}

impl<O, I> AsyncWrite for HttpStream<O, I>
where
    O: AsyncRead + AsyncWrite + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().write_in(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.drain_in_queue(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut this.in_channel).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = Pin::new(&mut this.out_channel).poll_close(cx)?;
        Pin::new(&mut this.in_channel).poll_close(cx)
    }
}

/// Base64 (RFC 4648, with padding) for the HTTP authentication headers.
mod base64 {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn encode(data: &[u8]) -> String {
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3F) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
        let text = text.trim_end_matches('=').as_bytes();
        let mut out = Vec::with_capacity(text.len() * 3 / 4);
        let mut acc = 0u32;
        let mut bits = 0;
        for &c in text {
            let v = ALPHABET.iter().position(|&a| a == c)?;
            acc = (acc << 6) | u32::try_from(v).ok()?;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::sync::{Arc, Mutex};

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

    /// A connection whose reads give what the test put in, pending otherwise, and whose writes are kept.
    #[derive(Clone, Default)]
    struct Mock(Arc<Mutex<(Vec<u8>, Vec<u8>)>>);

    impl AsyncRead for Mock {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            if state.0.is_empty() {
                return Poll::Pending;
            }
            let n = buf.len().min(state.0.len());
            buf[..n].copy_from_slice(&state.0[..n]);
            state.0.drain(..n);
            Poll::Ready(Ok(n))
        }
    }

    impl AsyncWrite for Mock {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().1.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const OUT_COOKIE: Uuid = Uuid::new(5, 6, 7, [8; 8]);
    const IN_COOKIE: Uuid = Uuid::new(1, 2, 3, [4; 8]);

    /// A data PDU of `len` bytes (a request header, then filler).
    fn pdu(len: u16) -> Vec<u8> {
        let mut pdu = vec![5, 0, 0, 3, 0x10, 0, 0, 0];
        pdu.extend_from_slice(&len.to_le_bytes());
        pdu.resize(usize::from(len), 0xAB);
        pdu
    }

    fn write(stream: &mut HttpStream<Mock, Mock>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let waker = futures_util::task::noop_waker();
        Pin::new(stream).poll_write(&mut Context::from_waker(&waker), buf)
    }

    /// Through a proxy, a write that waits for the window fails once the OUT channel ended: it used to wait for ever.
    #[test]
    fn a_full_window_fails_when_the_out_channel_ends() {
        let ended = futures_util::io::Cursor::new(Vec::new());
        let mut stream = HttpStream::new(ended, Mock::default(), true, (OUT_COOKIE, IN_COOKIE), 1000);
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let data = pdu(1500);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &data),
            Poll::Ready(Ok(1000))
        ));
        match Pin::new(&mut stream).poll_write(&mut cx, &data[1000..]) {
            Poll::Ready(Err(error)) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("{other:?}"),
        }
    }

    /// A connection that brings 80 MiB at once.
    struct Flood(usize);

    impl AsyncRead for Flood {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.0 >= 80 * 1024 * 1024 {
                return Poll::Pending;
            }
            let data = [pdu(4096), pdu(4096)].concat();
            buf.copy_from_slice(&data);
            this.0 += data.len();
            Poll::Ready(Ok(data.len()))
        }
    }

    impl AsyncWrite for Flood {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A connection whose other end is closed: what it sent is still there to read, but nothing can be written to it.
    struct Closed(futures_util::io::Cursor<Vec<u8>>, bool);

    impl AsyncRead for Closed {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            match Pin::new(&mut this.0).poll_read(cx, buf) {
                Poll::Ready(Ok(0)) if this.1 => Poll::Pending,
                read => read,
            }
        }
    }

    impl AsyncWrite for Closed {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The server closes the connection after its last answers. The client could no longer acknowledge them, and lost
    /// those that it had not read yet. A server that stays without its acknowledgments is not waited for.
    #[test]
    fn the_last_answers_before_the_end() {
        for (via_proxy, stays) in [(false, false), (true, false), (false, true), (true, true)] {
            let sent = pdu(1000).repeat(50);
            let connection = |data| Closed(futures_util::io::Cursor::new(data), stays);
            let mut stream = HttpStream::new(
                connection(sent.clone()),
                connection(Vec::new()),
                via_proxy,
                (OUT_COOKIE, IN_COOKIE),
                1000,
            );
            let waker = futures_util::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            let mut received = Vec::new();
            let mut chunk = [0; 700];
            let end = loop {
                match Pin::new(&mut stream).poll_read(&mut cx, &mut chunk) {
                    Poll::Ready(Ok(n)) if n > 0 => received.extend_from_slice(&chunk[..n]),
                    end => break end,
                }
            };
            assert_eq!(
                received.len(),
                sent.len(),
                "through a proxy: {via_proxy}, stays: {stays}"
            );
            assert_eq!(received, sent);
            match end {
                Poll::Ready(Ok(0)) => assert!(!stays),
                Poll::Ready(Err(_)) => assert!(stays),
                other => panic!("{other:?}"),
            }
        }
    }

    /// While the client writes, what the server sends was kept without a limit, and acknowledged for more.
    #[test]
    fn what_comes_during_a_write_is_bounded() {
        let mut stream = HttpStream::new(Flood(0), Mock::default(), true, (OUT_COOKIE, IN_COOKIE), 1000);
        let waker = futures_util::task::noop_waker();
        let written = Pin::new(&mut stream).poll_write(&mut Context::from_waker(&waker), &pdu(100));
        assert!(matches!(written, Poll::Ready(Err(_))), "80 MiB kept");
    }

    /// A connection that sends on a flush only, as TLS does, and whose first flush has to wait.
    #[derive(Default)]
    struct Buffered {
        incoming: Vec<u8>,
        written: Vec<u8>,
        flushes: usize,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Buffered {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.incoming.is_empty() {
                return Poll::Pending;
            }
            let n = buf.len().min(this.incoming.len());
            buf[..n].copy_from_slice(&this.incoming[..n]);
            this.incoming.drain(..n);
            Poll::Ready(Ok(n))
        }
    }

    impl AsyncWrite for Buffered {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.get_mut().written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.flushes += 1;
            if this.flushes == 1 {
                return Poll::Pending;
            }
            this.sent.lock().unwrap().append(&mut this.written);
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// An acknowledgment whose flush had to wait stayed in the buffer of a connection that is only read from: the
    /// server's window filled up, and its response stopped.
    #[test]
    fn acknowledgments_are_flushed() {
        for via_proxy in [false, true] {
            let mut incoming = Vec::new();
            for _ in 0..9 {
                incoming.extend_from_slice(&pdu(4000));
            }
            let sent = Arc::default();
            let (mut out_channel, mut in_channel) = (Buffered::default(), Buffered::default());
            out_channel.incoming = incoming;
            let acknowledging = if via_proxy { &mut in_channel } else { &mut out_channel };
            acknowledging.sent = Arc::clone(&sent);
            let mut stream = HttpStream::new(out_channel, in_channel, via_proxy, (OUT_COOKIE, IN_COOKIE), 1000);
            let waker = futures_util::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            let mut sink = vec![0; 64 * 1024];
            // The last read finds nothing: it is polled again when the flush can go on.
            while Pin::new(&mut stream).poll_read(&mut cx, &mut sink).is_ready() {}
            assert!(Pin::new(&mut stream).poll_read(&mut cx, &mut sink).is_pending());
            assert!(!sent.lock().unwrap().is_empty(), "through a proxy: {via_proxy}");
        }
    }

    #[test]
    fn writes_stay_within_the_in_channel_window() {
        let in_channel = Mock::default();
        let mut stream = HttpStream::new(
            Mock::default(),
            in_channel.clone(),
            false,
            (OUT_COOKIE, IN_COOKIE),
            1000,
        );
        let data = pdu(1500);
        assert!(matches!(write(&mut stream, &data), Poll::Ready(Ok(1000))));
        // The window is full: nothing more until the server acknowledges.
        assert!(write(&mut stream, &data[1000..]).is_pending());
        let ack = FlowControlAck {
            bytes_received: 600,
            available_window: 1000,
            channel_cookie: IN_COOKIE,
        };
        in_channel.0.lock().unwrap().0 = RtsPdu::flow_control_ack(ack).encode();
        // 400 bytes still in flight: 600 of room.
        assert!(matches!(write(&mut stream, &data[1000..]), Poll::Ready(Ok(500))));
        assert_eq!(stream.available, 100);
        assert_eq!(in_channel.0.lock().unwrap().1, data);
    }

    /// Through a proxy, acknowledgments of the OUT channel go on the IN channel between PDUs, even when a PDU is
    /// written in pieces, and the IN channel's acknowledgments come on the OUT channel.
    #[test]
    fn acknowledgments_through_the_in_channel() {
        let (out_channel, in_channel) = (Mock::default(), Mock::default());
        let mut stream = HttpStream::new(
            out_channel.clone(),
            in_channel.clone(),
            true,
            (OUT_COOKIE, IN_COOKIE),
            2000,
        );
        stream.in_remaining = 10_000;
        let first = pdu(1000);
        // Half a PDU, the first bytes of its header in two pieces too short to give its length.
        assert!(matches!(write(&mut stream, &first[..4]), Poll::Ready(Ok(4))));
        assert!(matches!(write(&mut stream, &first[4..8]), Poll::Ready(Ok(4))));
        assert!(matches!(write(&mut stream, &first[8..500]), Poll::Ready(Ok(492))));
        // The server's data arrives, past half the OUT window: an acknowledgment is due.
        let mut incoming = Vec::new();
        for _ in 0..9 {
            incoming.extend_from_slice(&pdu(4000));
        }
        out_channel.0.lock().unwrap().0 = incoming;
        let mut sink = vec![0; 64 * 1024];
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        while let Poll::Ready(Ok(n)) = Pin::new(&mut stream).poll_read(&mut cx, &mut sink) {
            assert!(n > 0);
        }
        assert!(!stream.ack.is_empty(), "held until the PDU being written ends");
        assert!(matches!(write(&mut stream, &first[500..]), Poll::Ready(Ok(500))));
        let second = pdu(100);
        assert!(matches!(write(&mut stream, &second), Poll::Ready(Ok(100))));
        let written = in_channel.0.lock().unwrap().1.clone();
        assert_eq!(&written[..1000], &first[..]);
        let ack = RtsPdu::decode(&written[1000..written.len() - 100]).unwrap();
        assert_eq!(ack.commands[0], RtsCommand::Destination(rts::destination::OUT_PROXY));
        assert!(matches!(&ack.commands[1], RtsCommand::FlowControlAck(a) if a.channel_cookie == OUT_COOKIE));
        assert_eq!(&written[written.len() - 100..], &second[..]);
        assert_eq!(stream.in_remaining, 10_000 - written.len() as u64);

        // The IN channel's window: 2000, of which 1100 sent; an acknowledgment on the OUT channel opens it.
        assert_eq!(stream.available, 900);
        let ack = FlowControlAck {
            bytes_received: 1100,
            available_window: 2000,
            channel_cookie: IN_COOKIE,
        };
        out_channel.0.lock().unwrap().0 = RtsPdu::flow_control_ack(ack).encode();
        let _ = Pin::new(&mut stream).poll_read(&mut cx, &mut sink);
        assert_eq!(stream.available, 2000);
    }
}
