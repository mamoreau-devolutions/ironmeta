//! Test support: a Tokio-to-futures stream adapter, a minimal WebSocket (RFC 6455) for both ends, and an
//! in-process stand-in for Devolutions Gateway's `/jet/fwd/tcp/{id}` and `/jet/fwd/tls/{id}` routes.

#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use sha1::Digest as _;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub(crate) mod server;

/// A Tokio stream as a `futures` stream.
pub(crate) struct Compat<S>(pub(crate) S);

impl<S: AsyncRead + Unpin> futures_util::io::AsyncRead for Compat<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

impl<S: AsyncWrite + Unpin> futures_util::io::AsyncWrite for Compat<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

const OP_CONTINUATION: u8 = 0;
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

/// One WebSocket frame.
#[derive(Debug)]
pub(crate) struct Frame {
    pub(crate) fin: bool,
    pub(crate) opcode: u8,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Frame> {
    let mut head = [0; 2];
    reader.read_exact(&mut head).await?;
    let fin = head[0] & 0x80 != 0;
    let opcode = head[0] & 0x0F;
    let masked = head[1] & 0x80 != 0;
    let len = match head[1] & 0x7F {
        126 => u64::from(reader.read_u16().await?),
        127 => reader.read_u64().await?,
        len => u64::from(len),
    };
    let mut mask = [0; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0; usize::try_from(len).unwrap()];
    reader.read_exact(&mut payload).await?;
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    Ok(Frame { fin, opcode, payload })
}

/// Encodes a frame; clients mask theirs.
pub(crate) fn frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        len @ 0..=125 => out.push(mask_bit | u8::try_from(len).unwrap()),
        len @ 126..=0xFFFF => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        len => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    match mask {
        Some(mask) => {
            out.extend_from_slice(&mask);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

fn accept_key(key: &str) -> String {
    let digest = sha1::Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

async fn read_head<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> io::Result<Vec<String>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end().to_owned();
        if line.is_empty() {
            return Ok(lines);
        }
        lines.push(line);
    }
}

fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    lines.iter().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// A WebSocket client stream, as a browser's: binary messages carry the bytes, with no meaning in their
/// boundaries; pings are answered; a Close reads as the end of the stream.
pub(crate) struct WsClient {
    incoming: mpsc::Receiver<io::Result<Vec<u8>>>,
    buffer: Vec<u8>,
    position: usize,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    closed: bool,
}

impl WsClient {
    /// Opens `ws://{address}{path}`.
    pub(crate) async fn connect(address: std::net::SocketAddr, path: &str) -> io::Result<Self> {
        let stream = TcpStream::connect(address).await?;
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        writer
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                     Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let head = read_head(&mut reader).await?;
        if !head.first().is_some_and(|status| status.contains(" 101 ")) {
            return Err(io::Error::other(format!("WebSocket upgrade refused: {head:?}")));
        }
        if header(&head, "Sec-WebSocket-Accept") != Some(accept_key(key).as_str()) {
            return Err(io::Error::other("bad Sec-WebSocket-Accept"));
        }
        let (outgoing, mut to_send) = mpsc::unbounded_channel::<Vec<u8>>();
        let (deliver, incoming) = mpsc::channel(64);
        tokio::spawn(async move {
            while let Some(frame) = to_send.recv().await {
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });
        let pongs = outgoing.clone();
        tokio::spawn(async move {
            loop {
                let frame = match read_frame(&mut reader).await {
                    Ok(frame) => frame,
                    Err(e) => {
                        let _ = deliver.send(Err(e)).await;
                        return;
                    }
                };
                match frame.opcode {
                    OP_BINARY | OP_CONTINUATION => {
                        if deliver.send(Ok(frame.payload)).await.is_err() {
                            return;
                        }
                    }
                    OP_PING => {
                        let _ = pongs.send(self::frame(true, OP_PONG, &frame.payload, Some([1, 2, 3, 4])));
                    }
                    OP_CLOSE => {
                        let _ = pongs.send(self::frame(true, OP_CLOSE, &frame.payload, Some([1, 2, 3, 4])));
                        return;
                    }
                    _ => {}
                }
            }
        });
        Ok(Self {
            incoming,
            buffer: Vec::new(),
            position: 0,
            outgoing,
            closed: false,
        })
    }
}

impl futures_util::io::AsyncRead for WsClient {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        while self.position == self.buffer.len() {
            match ready!(self.incoming.poll_recv(cx)) {
                Some(Ok(message)) => {
                    self.buffer = message;
                    self.position = 0;
                }
                Some(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Poll::Ready(Ok(0)),
                Some(Err(e)) => return Poll::Ready(Err(e)),
                None => return Poll::Ready(Ok(0)),
            }
        }
        let n = buf.len().min(self.buffer.len() - self.position);
        buf[..n].copy_from_slice(&self.buffer[self.position..self.position + n]);
        self.position += n;
        Poll::Ready(Ok(n))
    }
}

impl futures_util::io::AsyncWrite for WsClient {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // Each write is one binary message, as a browser WebSocket sends it.
        self.outgoing
            .send(frame(true, OP_BINARY, buf, Some([0x37, 0xFA, 0x21, 0x3D])))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let _ = self
                .outgoing
                .send(frame(true, OP_CLOSE, &1000u16.to_be_bytes(), Some([9, 9, 9, 9])));
        }
        Poll::Ready(Ok(()))
    }
}

/// What the stand-in saw.
#[derive(Debug, Default)]
pub(crate) struct GatewayStats {
    /// Upgrades on `/jet/fwd/tcp/{id}` with a token.
    pub(crate) sessions: AtomicUsize,
    /// Binary messages towards the target.
    pub(crate) messages_in: AtomicUsize,
}

/// The routes the stand-in serves.
#[derive(Clone)]
pub(crate) enum Route {
    /// `/jet/fwd/tcp/{id}`: the bytes as they are.
    Tcp,
    /// `/jet/fwd/tls/{id}`: the stand-in runs TLS to the target (for the name `localhost`, trusting the given
    /// roots), and the client's bytes go inside it.
    Tls(Arc<rustls::ClientConfig>),
}

/// A TLS client configuration that trusts `ca` (DER).
pub(crate) fn tls_client_config(ca: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(ca.to_vec())).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

/// A stand-in for Devolutions Gateway's `/jet/fwd/tcp/{id}?token=...`: upgrades to a WebSocket, dials `target`
/// (where the token's `dst_hst` would point), and copies bytes both ways. Towards the client it cuts the bytes into
/// messages of at most `chunk` bytes, which carry no meaning, and sends a ping first. A Close from the client is
/// echoed and closes the TCP connection; the target closing sends a Close.
pub(crate) async fn start_gateway(
    target: std::net::SocketAddr,
    chunk: usize,
) -> (std::net::SocketAddr, Arc<GatewayStats>) {
    start_gateway_on(target, chunk, Route::Tcp).await
}

/// As [`start_gateway`], on the given route.
pub(crate) async fn start_gateway_on(
    target: std::net::SocketAddr,
    chunk: usize,
    route: Route,
) -> (std::net::SocketAddr, Arc<GatewayStats>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stats = Arc::new(GatewayStats::default());
    let shared = Arc::clone(&stats);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let stats = Arc::clone(&shared);
            let route = route.clone();
            tokio::spawn(async move {
                let peer = stream.peer_addr().ok();
                if let Err(error) = serve(stream, target, chunk, &route, &stats).await {
                    // For a run outside the test process (the stand-in): which session failed, and how.
                    #[expect(clippy::print_stderr, reason = "the stand-in's log")]
                    {
                        eprintln!("gateway session from {peer:?}: {error}");
                    }
                }
            });
        }
    });
    (address, stats)
}

async fn serve(
    stream: TcpStream,
    target: std::net::SocketAddr,
    chunk: usize,
    route: &Route,
    stats: &GatewayStats,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let head = read_head(&mut reader)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("reading the upgrade request: {e}")))?;
    let request = head.first().cloned().unwrap_or_default();
    let path = request.split_whitespace().nth(1).unwrap_or_default();
    let prefix = match route {
        Route::Tcp => "/jet/fwd/tcp/",
        Route::Tls(_) => "/jet/fwd/tls/",
    };
    let authorized = path.starts_with(prefix) && path.contains("?token=");
    let key = header(&head, "Sec-WebSocket-Key").map(accept_key);
    let (true, Some(accept)) = (authorized, key) else {
        writer
            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };
    stats.sessions.fetch_add(1, Ordering::SeqCst);
    let tcp = TcpStream::connect(target)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("connecting to the target {target}: {e}")))?;
    let upstream: Box<dyn Upstream> = match route {
        Route::Tcp => Box::new(tcp),
        Route::Tls(config) => {
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            Box::new(
                tokio_rustls::TlsConnector::from(Arc::clone(config))
                    .connect(name, tcp)
                    .await?,
            )
        }
    };
    writer
        .write_all(
            format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    writer.write_all(&frame(true, OP_PING, b"gw", None)).await?;
    let (mut up_reader, mut up_writer) = tokio::io::split(upstream);
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let down_writer = Arc::clone(&writer);
    let downstream = async move {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let n = up_reader.read(&mut buffer).await?;
            let mut writer = down_writer.lock().await;
            if n == 0 {
                writer
                    .write_all(&frame(true, OP_CLOSE, &1000u16.to_be_bytes(), None))
                    .await?;
                return io::Result::Ok(());
            }
            for piece in buffer[..n].chunks(chunk) {
                writer.write_all(&frame(true, OP_BINARY, piece, None)).await?;
            }
        }
    };
    let upstream = async {
        loop {
            let frame = read_frame(&mut reader).await?;
            match frame.opcode {
                OP_BINARY | OP_CONTINUATION => {
                    stats.messages_in.fetch_add(1, Ordering::SeqCst);
                    up_writer.write_all(&frame.payload).await?;
                }
                OP_CLOSE => {
                    // As the gateway does: the Close echoed back, then the target's connection closed.
                    writer
                        .lock()
                        .await
                        .write_all(&self::frame(true, OP_CLOSE, &frame.payload, None))
                        .await?;
                    up_writer.shutdown().await?;
                    return io::Result::Ok(());
                }
                _ => {}
            }
        }
    };
    tokio::select! {
        result = downstream => result,
        result = upstream => result,
    }
}
