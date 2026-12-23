//! A WebSocket byte stream ([RFC 6455]) over any `futures` stream, as Devolutions Gateway's `/jet/fwd/tcp`
//! and `/jet/fwd/tls` routes carry it: binary messages hold the raw bytes, with no meaning in message
//! boundaries; pings are answered; a Close reads as the end of the stream.
//!
//! [`connect`] opens the client side natively (a browser has its own WebSocket, see `ironwmi-web`); [`accept`]
//! the server side, for a gateway stand-in or a proxy that takes WebSocket clients.
//!
//! [RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::hash::{BuildHasher as _, Hasher as _};
use std::io;

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::http::{MAX_HEAD, base64_encode};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The largest frame payload accepted.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
/// The largest payload of a frame this side sends.
const SEND_FRAME: usize = 64 * 1024;

/// A frame opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    fn bits(self) -> u8 {
        match self {
            Self::Continuation => 0,
            Self::Text => 1,
            Self::Binary => 2,
            Self::Close => 8,
            Self::Ping => 9,
            Self::Pong => 10,
        }
    }

    fn from_bits(bits: u8) -> Option<Self> {
        Some(match bits {
            0 => Self::Continuation,
            1 => Self::Text,
            2 => Self::Binary,
            8 => Self::Close,
            9 => Self::Ping,
            10 => Self::Pong,
            _ => return None,
        })
    }
}

/// One decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub opcode: Opcode,
    pub payload: Vec<u8>,
}

/// Encodes a final frame, masked with `mask` (a client must mask, a server must not).
pub fn encode_frame(opcode: Opcode, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode.bits());
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n @ 0..=125 => frame.push(mask_bit | u8::try_from(n).unwrap_or(125)),
        n @ 126..=0xFFFF => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes());
        }
        n => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            frame.extend_from_slice(&key);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => frame.extend_from_slice(payload),
    }
    frame
}

/// Decodes the first frame of `buffer`: the frame and its length, or `None` when more octets are needed.
/// `masked` says whether frames must be masked (frames from a client).
pub fn decode_frame(buffer: &[u8], masked: bool) -> io::Result<Option<(Frame, usize)>> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidData, format!("WebSocket: {m}"));
    let [first, second, ..] = *buffer else {
        return Ok(None);
    };
    if first & 0x70 != 0 {
        return Err(invalid("reserved bits set"));
    }
    let opcode = Opcode::from_bits(first & 0x0F).ok_or_else(|| invalid("unknown opcode"))?;
    if (second & 0x80 != 0) != masked {
        return Err(invalid(if masked {
            "unmasked client frame"
        } else {
            "masked server frame"
        }));
    }
    let (length, mut offset) = match second & 0x7F {
        126 => match buffer.get(2..4) {
            Some(b) => (u64::from(u16::from_be_bytes([b[0], b[1]])), 4),
            None => return Ok(None),
        },
        127 => match buffer.get(2..10) {
            Some(b) => (u64::from_be_bytes(b.try_into().unwrap_or_default()), 10),
            None => return Ok(None),
        },
        n => (u64::from(n), 2),
    };
    let length = usize::try_from(length)
        .ok()
        .filter(|&n| n <= MAX_FRAME)
        .ok_or_else(|| invalid("frame too large"))?;
    if matches!(opcode, Opcode::Close | Opcode::Ping | Opcode::Pong) && (length > 125 || first & 0x80 == 0) {
        return Err(invalid("bad control frame"));
    }
    let key = if masked {
        let Some(key) = buffer.get(offset..offset + 4) else {
            return Ok(None);
        };
        offset += 4;
        Some([key[0], key[1], key[2], key[3]])
    } else {
        None
    };
    let Some(payload) = buffer.get(offset..offset + length) else {
        return Ok(None);
    };
    let payload = match key {
        Some(key) => payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]).collect(),
        None => payload.to_vec(),
    };
    Ok(Some((Frame { opcode, payload }, offset + length)))
}

/// Which side of the connection a stream is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// A byte stream carried in binary WebSocket messages.
#[derive(Debug)]
pub struct WebSocketStream<S> {
    inner: S,
    role: Role,
    /// Raw octets read and not yet decoded.
    input: Vec<u8>,
    /// Payload octets decoded and not yet read.
    data: Vec<u8>,
    data_offset: usize,
    /// Frames to send, encoded.
    output: Vec<u8>,
    /// The peer sent Close or the stream ended.
    eof: bool,
    close_sent: bool,
}

impl<S> WebSocketStream<S> {
    /// A stream over `inner`, after the opening handshake.
    pub fn new(inner: S, role: Role) -> Self {
        Self {
            inner,
            role,
            input: Vec::new(),
            data: Vec::new(),
            data_offset: 0,
            output: Vec::new(),
            eof: false,
            close_sent: false,
        }
    }

    fn frame(&self, opcode: Opcode, payload: &[u8]) -> Vec<u8> {
        let mask = match self.role {
            Role::Client => Some(random_bytes::<4>()),
            Role::Server => None,
        };
        encode_frame(opcode, payload, mask)
    }
}

impl<S: AsyncWrite + Unpin> WebSocketStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.output.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.output))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output.drain(..n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            if this.data_offset < this.data.len() {
                let n = buf.len().min(this.data.len() - this.data_offset);
                buf[..n].copy_from_slice(&this.data[this.data_offset..this.data_offset + n]);
                this.data_offset += n;
                return Poll::Ready(Ok(n));
            }
            if this.eof {
                return Poll::Ready(Ok(0));
            }
            // Pongs and the Close reply go out while reading.
            if this.poll_drain(cx)?.is_pending() && this.output.len() > SEND_FRAME {
                return Poll::Pending;
            }
            match decode_frame(&this.input, this.role == Role::Server)? {
                Some((frame, used)) => {
                    this.input.drain(..used);
                    match frame.opcode {
                        Opcode::Binary | Opcode::Text | Opcode::Continuation => {
                            this.data = frame.payload;
                            this.data_offset = 0;
                        }
                        Opcode::Ping => {
                            let pong = this.frame(Opcode::Pong, &frame.payload);
                            this.output.extend_from_slice(&pong);
                        }
                        Opcode::Pong => {}
                        Opcode::Close => {
                            this.eof = true;
                            if !this.close_sent {
                                let close = this.frame(Opcode::Close, frame.payload.get(..2).unwrap_or(&[]));
                                this.output.extend_from_slice(&close);
                                this.close_sent = true;
                                let _ = this.poll_drain(cx)?;
                            }
                        }
                    }
                }
                None => {
                    let mut chunk = [0; 16 * 1024];
                    let n = ready!(Pin::new(&mut this.inner).poll_read(cx, &mut chunk))?;
                    if n == 0 {
                        this.eof = true;
                    } else {
                        this.input.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WebSocketStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.close_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.poll_drain(cx))?;
        let n = buf.len().min(SEND_FRAME);
        let frame = this.frame(Opcode::Binary, &buf[..n]);
        this.output = frame;
        // Accepted once framed; the rest goes out on the next write or flush.
        let _ = this.poll_drain(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            ready!(this.poll_drain(cx))?;
            let close = this.frame(Opcode::Close, &1000u16.to_be_bytes());
            this.output = close;
            this.close_sent = true;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_close(cx)
    }
}

/// Opens the client side on `stream`: `GET path` (such as `/jet/fwd/tcp/{id}?token=...`) with `Host: host`.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    path: &str,
) -> io::Result<WebSocketStream<S>> {
    let key = base64_encode(&random_bytes::<16>());
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: ironwmi\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let (head, rest) = read_head(&mut stream).await?;
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
    if status != "101" {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("WebSocket: the server answered {status} instead of switching protocols"),
        ));
    }
    let accept = header(&head, "sec-websocket-accept");
    if accept != Some(accept_key(&key).as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket: wrong Sec-WebSocket-Accept",
        ));
    }
    let mut ws = WebSocketStream::new(stream, Role::Client);
    ws.input = rest;
    Ok(ws)
}

/// Accepts the server side on `stream`; returns the stream and the request target (path and query).
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(stream: S) -> io::Result<(WebSocketStream<S>, String)> {
    accept_if(stream, |_| None)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "refused"))
}

/// Accepts the server side on `stream` unless `refuse` gives an HTTP status for the request target (such as
/// `401 Unauthorized` for a bad token), which is then sent instead of switching protocols.
pub async fn accept_if<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    refuse: impl FnOnce(&str) -> Option<&'static str>,
) -> io::Result<Option<(WebSocketStream<S>, String)>> {
    let (head, rest) = read_head(&mut stream).await?;
    let path = head
        .split("\r\n")
        .next()
        .and_then(|l| l.strip_prefix("GET "))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or("")
        .to_owned();
    let key = header(&head, "sec-websocket-key");
    let upgrade = header(&head, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(key) = key.filter(|_| upgrade && !path.is_empty()) else {
        respond_status(&mut stream, "400 Bad Request").await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket: not an upgrade request",
        ));
    };
    if let Some(status) = refuse(&path) {
        respond_status(&mut stream, status).await?;
        return Ok(None);
    }
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(key)
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let mut ws = WebSocketStream::new(stream, Role::Server);
    ws.input = rest;
    Ok(Some((ws, path)))
}

async fn respond_status<S: AsyncWrite + Unpin>(stream: &mut S, status: &str) -> io::Result<()> {
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.close().await
}

/// `Sec-WebSocket-Accept` for `key`.
fn accept_key(key: &str) -> String {
    use sha1::Digest as _;

    let digest = sha1::Sha1::digest(format!("{key}{GUID}").as_bytes());
    base64_encode(&digest)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<(String, Vec<u8>)> {
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut scanned = 0;
    loop {
        if let Some(i) = buffer[scanned..].windows(4).position(|w| w == b"\r\n\r\n") {
            let i = i + scanned;
            let rest = buffer.split_off(i + 4);
            buffer.truncate(i);
            return Ok((String::from_utf8_lossy(&buffer).into_owned(), rest));
        }
        if buffer.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket: handshake too large",
            ));
        }
        scanned = buffer.len().saturating_sub(3);
        let mut chunk = [0; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
}

/// Octets for masks and keys: not secret (RFC 6455 masking only defeats cache poisoning by intermediaries).
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    let id = crate::client::new_message_id();
    let state = std::collections::hash_map::RandomState::new();
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut hasher = state.build_hasher();
        hasher.write(id.as_bytes());
        hasher.write_usize(i);
        let value = hasher.finish().to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames() {
        for (payload, masked) in [
            (vec![], true),
            (vec![1; 125], false),
            (vec![2; 300], true),
            (vec![3; 70_000], false),
        ] {
            let mask = masked.then_some([1, 2, 3, 4]);
            let frame = encode_frame(Opcode::Binary, &payload, mask);
            let (decoded, used) = decode_frame(&frame, masked).unwrap().unwrap();
            assert_eq!((decoded.payload, used), (payload, frame.len()));
            assert!(decode_frame(&frame[..frame.len() - 1], masked).unwrap().is_none());
            assert!(decode_frame(&frame, !masked).is_err());
        }
        // RFC 6455 4.2.2.
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let huge = [0x82, 127, 0, 0, 0, 1, 0, 0, 0, 0];
        assert!(decode_frame(&huge, false).is_err());
        assert!(decode_frame(&[0x09, 0], false).is_err(), "fragmented ping");
    }

    /// Reads from `input`, writes to `output`.
    struct Duplex {
        input: futures_util::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl AsyncRead for Duplex {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.input).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Duplex {
        fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.output.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn stream() {
        use futures_util::FutureExt as _;

        // A server sends a ping, two data frames and a close; the client reads the data and answers.
        let mut wire = encode_frame(Opcode::Ping, b"p", None);
        wire.extend(encode_frame(Opcode::Binary, b"hello ", None));
        wire.extend(encode_frame(Opcode::Binary, b"world", None));
        wire.extend(encode_frame(Opcode::Close, &1000u16.to_be_bytes(), None));
        let duplex = Duplex {
            input: futures_util::io::Cursor::new(wire),
            output: Vec::new(),
        };
        let mut ws = WebSocketStream::new(duplex, Role::Client);
        let mut text = Vec::new();
        ws.read_to_end(&mut text).now_or_never().unwrap().unwrap();
        assert_eq!(text, b"hello world");
        let output = ws.inner.output.clone();
        let (pong, used) = decode_frame(&output, true).unwrap().unwrap();
        assert_eq!((pong.opcode, pong.payload.as_slice()), (Opcode::Pong, &b"p"[..]));
        let (close, _) = decode_frame(&output[used..], true).unwrap().unwrap();
        assert_eq!(close.opcode, Opcode::Close);
        assert!(ws.write_all(b"after close").now_or_never().unwrap().is_err());
    }
}
