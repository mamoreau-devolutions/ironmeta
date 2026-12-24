//! Transports: they carry whole PDUs, in two halves so that responses are read while requests are written.

use core::future::Future;
use core::pin::Pin;
#[cfg(feature = "smb")]
use std::sync::Arc;

use ironmsrpc_pdu::{HEADER_SIZE, frame_len};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::{Error, Result};

/// A connection-oriented RPC transport, split into a reading and a writing half.
pub trait Transport: Send + 'static {
    type Reader: TransportReader;
    type Writer: TransportWriter;

    fn split(self) -> (Self::Reader, Self::Writer);

    /// The session key of the transport, when it has one: that of SMB, for a named pipe. Some interfaces encrypt
    /// passwords with it.
    fn session_key(&self) -> Option<SessionKey> {
        None
    }

    /// Whether the transport itself encrypts what it carries, as an encrypted SMB session or share does.
    fn is_encrypted(&self) -> bool {
        false
    }
}

/// The session key of a transport. Its `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKey([u8; 16]);

impl SessionKey {
    pub fn new(key: [u8; 16]) -> Self {
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl core::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKey")
    }
}

/// The reading half of a transport.
pub trait TransportReader: Send + 'static {
    /// Receives one PDU.
    fn receive(&mut self) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// The writing half of a transport.
pub trait TransportWriter: Send + 'static {
    /// Sends one PDU.
    fn send(&mut self, pdu: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Closes the transport, once the reading half is dropped.
    fn close(self) -> impl Future<Output = Result<()>> + Send;
}

/// Checks a PDU's `frag_length`.
fn checked_len(header: &[u8]) -> Result<usize> {
    frame_len(header)
        .map_err(|e| Error::protocol(e.to_string()))?
        .ok_or_else(|| Error::protocol("PDU header truncated"))
}

/// Reads one PDU from a byte stream.
pub(crate) async fn read_pdu<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>> {
    let mut pdu = vec![0; HEADER_SIZE];
    match stream.read_exact(&mut pdu).await {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(Error::Closed),
        result => result?,
    };
    let len = checked_len(&pdu)?;
    pdu.resize(len, 0);
    stream.read_exact(&mut pdu[HEADER_SIZE..]).await?;
    Ok(pdu)
}

/// `ncacn_ip_tcp`, or any byte stream: PDUs are delimited by their `frag_length`.
#[derive(Debug)]
pub struct StreamTransport<S> {
    stream: S,
}

/// The TCP transport.
pub type TcpTransport = StreamTransport<TcpStream>;

impl<S> StreamTransport<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl TcpTransport {
    /// Connects to `host:port`.
    pub async fn connect(host: &str, port: u16) -> Result<Self> {
        let stream = TcpStream::connect((host, port)).await?;
        stream.set_nodelay(true)?;
        Ok(Self::new(stream))
    }
}

/// Any byte stream that can carry a connection.
pub trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}

/// The future of [`Connector::connect`].
pub type Connecting<'a> = Pin<Box<dyn Future<Output = std::io::Result<Box<dyn ByteStream>>> + Send + 'a>>;

/// Opens the connections of a client that needs several, on ports that it learns from the server, such as
/// [`DcomClient`](crate::dcom::DcomClient): through a tunnel or a gateway, or in memory.
pub trait Connector: Send + Sync {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> Connecting<'a>;
}

/// Plain TCP connections.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> Connecting<'a> {
        Box::pin(async move {
            let stream = TcpStream::connect((host, port)).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn ByteStream>)
        })
    }
}

/// The reading half of a [`StreamTransport`].
#[derive(Debug)]
pub struct StreamReader<S>(ReadHalf<S>);

/// The writing half of a [`StreamTransport`].
#[derive(Debug)]
pub struct StreamWriter<S>(WriteHalf<S>);

impl<S: AsyncRead + AsyncWrite + Send + 'static> Transport for StreamTransport<S> {
    type Reader = StreamReader<S>;
    type Writer = StreamWriter<S>;

    fn split(self) -> (Self::Reader, Self::Writer) {
        let (reader, writer) = tokio::io::split(self.stream);
        (StreamReader(reader), StreamWriter(writer))
    }
}

impl<S: AsyncRead + Send + 'static> TransportReader for StreamReader<S> {
    async fn receive(&mut self) -> Result<Vec<u8>> {
        read_pdu(&mut self.0).await
    }
}

impl<S: AsyncWrite + Send + 'static> TransportWriter for StreamWriter<S> {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        // Flushed: over a buffered stream (TLS, a WebSocket) the PDU would otherwise wait for the next one.
        self.0.write_all(pdu).await?;
        self.0.flush().await?;
        Ok(())
    }

    async fn close(mut self) -> Result<()> {
        Ok(self.0.shutdown().await?)
    }
}

/// `ncacn_np`: an SMB named pipe, such as `lsarpc` or `srvsvc` on the `IPC$` share.
#[cfg(feature = "smb")]
#[derive(Debug)]
pub struct PipeTransport {
    pipe: ironsmb_tokio::File,
    session_key: Option<SessionKey>,
    encrypted: bool,
}

#[cfg(feature = "smb")]
impl PipeTransport {
    /// Size of one read: larger than any fragment.
    const READ_SIZE: u32 = 0x1_0000;

    /// A pipe that is open. Without the [`session key`](Self::with_session_key) of its SMB session, the calls that
    /// encrypt passwords with it fail; [`open`](Self::open) sets it.
    pub fn new(pipe: ironsmb_tokio::File) -> Self {
        Self {
            pipe,
            session_key: None,
            encrypted: false,
        }
    }

    /// Sets the application key of the pipe's SMB session (`ironsmb_tokio::Session::application_key`).
    #[must_use]
    pub fn with_session_key(mut self, key: Option<SessionKey>) -> Self {
        self.session_key = key;
        self
    }

    /// Tells whether SMB encrypts the pipe (`ironsmb_tokio::Tree::is_encrypted`); [`open`](Self::open) does.
    #[must_use]
    pub fn with_encrypted(mut self, encrypted: bool) -> Self {
        self.encrypted = encrypted;
        self
    }

    /// How long [`open`](Self::open) waits for a free pipe instance, as `WaitNamedPipe` does.
    pub const INSTANCE_WAIT: core::time::Duration = core::time::Duration::from_secs(10);

    /// Opens `pipe` (such as `lsarpc`, without `\PIPE\`) on a tree connected to `IPC$`. While the server has
    /// no free instance of the pipe (`STATUS_PIPE_NOT_AVAILABLE`: another client is opening it, or the service
    /// behind it is starting on demand), retries for up to [`INSTANCE_WAIT`](Self::INSTANCE_WAIT).
    pub async fn open(ipc: &ironsmb_tokio::Tree, pipe: &str) -> Result<Self> {
        const STATUS_PIPE_NOT_AVAILABLE: u32 = 0xC000_00AC;
        let options = ironsmb_tokio::OpenOptions::new().read(true).write(true);
        let deadline = tokio::time::Instant::now() + Self::INSTANCE_WAIT;
        let mut delay = core::time::Duration::from_millis(50);
        loop {
            match ipc.open(pipe, &options).await {
                Ok(file) => {
                    // None in an anonymous or guest session.
                    let key = ipc.session().application_key().and_then(|key| key.try_into().ok());
                    return Ok(Self::new(file)
                        .with_session_key(key.map(SessionKey::new))
                        .with_encrypted(ipc.is_encrypted()));
                }
                Err(e)
                    if e.status().map(|s| s.0) == Some(STATUS_PIPE_NOT_AVAILABLE)
                        && tokio::time::Instant::now() + delay < deadline =>
                {
                    tracing::debug!(pipe, ?delay, "no free pipe instance yet");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(core::time::Duration::from_secs(1));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The reading half of a [`PipeTransport`].
#[cfg(feature = "smb")]
#[derive(Debug)]
pub struct PipeReader {
    pipe: Arc<ironsmb_tokio::File>,
    /// The writing half closed the pipe, which has no halves.
    closed: Arc<tokio::sync::Notify>,
    buffer: Vec<u8>,
}

/// The writing half of a [`PipeTransport`].
#[cfg(feature = "smb")]
#[derive(Debug)]
pub struct PipeWriter {
    pipe: Arc<ironsmb_tokio::File>,
    closed: Arc<tokio::sync::Notify>,
}

#[cfg(feature = "smb")]
impl Transport for PipeTransport {
    type Reader = PipeReader;
    type Writer = PipeWriter;

    fn session_key(&self) -> Option<SessionKey> {
        self.session_key.clone()
    }

    fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    fn split(self) -> (Self::Reader, Self::Writer) {
        let pipe = Arc::new(self.pipe);
        let closed = Arc::new(tokio::sync::Notify::new());
        (
            PipeReader {
                pipe: Arc::clone(&pipe),
                closed: Arc::clone(&closed),
                buffer: Vec::new(),
            },
            PipeWriter { pipe, closed },
        )
    }
}

#[cfg(feature = "smb")]
impl TransportReader for PipeReader {
    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.buffer.len() >= HEADER_SIZE {
                let len = checked_len(&self.buffer)?;
                if self.buffer.len() >= len {
                    return Ok(self.buffer.drain(..len).collect());
                }
            }
            let more = tokio::select! {
                more = self.pipe.read_at(0, PipeTransport::READ_SIZE) => more?,
                () = self.closed.notified() => {
                    self.closed.notify_one();
                    return Err(Error::Closed);
                }
            };
            if more.is_empty() {
                return Err(Error::Closed);
            }
            self.buffer.extend_from_slice(&more);
        }
    }
}

#[cfg(feature = "smb")]
impl TransportWriter for PipeWriter {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        self.pipe.write_all_at(0, pdu).await?;
        Ok(())
    }

    async fn close(self) -> Result<()> {
        match Arc::try_unwrap(self.pipe) {
            Ok(pipe) => Ok(pipe.close().await?),
            // It closes once its reader, which learns so, is gone.
            Err(_) => {
                self.closed.notify_one();
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn pdu(len: u16, fill: u8) -> Vec<u8> {
        let mut pdu = vec![fill; usize::from(len)];
        pdu[..4].copy_from_slice(&[5, 0, 0, 3]);
        pdu[4..8].copy_from_slice(&[0x10, 0, 0, 0]);
        pdu[8..10].copy_from_slice(&len.to_le_bytes());
        pdu
    }

    #[tokio::test]
    async fn stream_framing() {
        let (client, mut server) = tokio::io::duplex(64);
        let (mut transport, _writer) = StreamTransport::new(client).split();
        let (a, b) = (pdu(24, 0xAA), pdu(40, 0xBB));
        let mut bytes = a.clone();
        bytes.extend_from_slice(&b);
        // Two PDUs, written in pieces that do not match them.
        let writer = tokio::spawn(async move {
            for chunk in bytes.chunks(7) {
                server.write_all(chunk).await.unwrap();
            }
            server
        });
        assert_eq!(transport.receive().await.unwrap(), a);
        assert_eq!(transport.receive().await.unwrap(), b);
        drop(writer.await.unwrap());
        assert!(matches!(transport.receive().await, Err(Error::Closed)));
    }

    #[tokio::test]
    async fn short_frag_length() {
        let (client, mut server) = tokio::io::duplex(64);
        let (mut transport, _writer) = StreamTransport::new(client).split();
        let mut bad = pdu(16, 0);
        bad[8..10].copy_from_slice(&8u16.to_le_bytes());
        server.write_all(&bad).await.unwrap();
        assert!(matches!(transport.receive().await, Err(Error::Protocol(_))));
    }

    /// Another protocol fails at once: what stands where the length would be is not waited for.
    #[tokio::test(start_paused = true)]
    async fn not_a_pdu() {
        let (client, mut server) = tokio::io::duplex(64);
        let (mut transport, _writer) = StreamTransport::new(client).split();
        server.write_all(b"RPC_CONNECT server:593 HTTP/1.1\r\n").await.unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), transport.receive()).await;
        assert!(matches!(received, Ok(Err(Error::Protocol(_)))));
    }

    /// Each PDU reaches the peer when sent, even over a buffering stream (TLS, a gateway's WebSocket): nothing
    /// else is written after it, so an unflushed PDU would never arrive.
    #[tokio::test]
    async fn sent_pdus_are_flushed() {
        let (client, server) = tokio::io::duplex(1 << 16);
        let (_reader, mut writer) = StreamTransport::new(tokio::io::BufWriter::new(client)).split();
        let (mut peer, _peer_writer) = StreamTransport::new(server).split();
        for len in [24, 40] {
            let sent = pdu(len, 0x5A);
            writer.send(&sent).await.unwrap();
            let received = tokio::time::timeout(std::time::Duration::from_secs(5), peer.receive())
                .await
                .expect("the PDU was left in the buffer");
            assert_eq!(received.unwrap(), sent);
        }
    }
}
