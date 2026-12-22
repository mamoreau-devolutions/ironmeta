//! The client-facing side of a terminating proxy: its stream (plain or TLS) and TDS message framing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::packet::{HEADER_SIZE, PacketHeader, PacketStatus, PacketType, write_message};
use ironsql_tls::server::ServerTlsStream;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use crate::{Error, Result};

/// A stream with one byte read ahead (to tell a TDS 8.0 ClientHello from PRELOGIN), given back first.
#[derive(Debug)]
pub(crate) struct Prefixed<S> {
    first: Option<u8>,
    inner: S,
}

impl<S: AsyncRead + Unpin> Prefixed<S> {
    /// Reads the first byte; `None` when the stream ends at once.
    pub(crate) async fn new(mut inner: S) -> io::Result<Option<(u8, Self)>> {
        let mut first = [0u8; 1];
        if inner.read(&mut first).await? == 0 {
            return Ok(None);
        }
        Ok(Some((
            first[0],
            Self {
                first: Some(first[0]),
                inner,
            },
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(first) = this.first.take() {
            buf.put_slice(&[first]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The client's connection: plain, or TLS terminated by the proxy.
pub(crate) enum Conn<S> {
    Plain(S),
    Tls(Box<ServerTlsStream<S>>),
    /// While TLS starts or stops.
    Closed,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "connection closed")
}

impl<S> Conn<S> {
    /// Drops TLS and continues on the plain transport; nothing to do when it was already dropped.
    pub(crate) fn disable_tls(&mut self) -> io::Result<()> {
        *self = match core::mem::replace(self, Self::Closed) {
            Self::Tls(tls) => Self::Plain(ironsql_tls::server::into_plain(*tls)?),
            other => other,
        };
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Conn<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Conn<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Closed => Poll::Ready(Ok(())),
        }
    }
}

/// A whole message from the client.
#[derive(Debug)]
pub(crate) struct Incoming {
    pub(crate) ty: PacketType,
    /// Status of the first packet, with `IGNORE` when the last packet has it (the client abandoned the message).
    pub(crate) status: PacketStatus,
    pub(crate) payload: Vec<u8>,
}

/// Most bytes read at once.
const READ_SIZE: usize = 8192;

/// Most bytes kept for a client that sends while its login is in progress.
const MAX_READ_AHEAD: usize = 64 * 1024;

/// Reads whole messages, cancel safe: bytes read stay in the reader until a message is complete.
#[derive(Debug)]
pub(crate) struct MessageReader {
    buf: Vec<u8>,
    payload: Vec<u8>,
    first: Option<(PacketType, PacketStatus)>,
    max_len: usize,
}

impl MessageReader {
    pub(crate) fn new(max_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            payload: Vec::new(),
            first: None,
            max_len,
        }
    }

    /// Changes the size of the largest message accepted.
    pub(crate) fn set_max_len(&mut self, max_len: usize) {
        self.max_len = max_len;
    }

    /// Reads the next message; `None` when the stream ends between messages.
    pub(crate) async fn read<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> Result<Option<Incoming>> {
        loop {
            if let Some(message) = self.frame()? {
                return Ok(Some(message));
            }
            if !self.fill(reader, READ_SIZE).await? {
                return self.end();
            }
        }
    }

    /// Reads a LOGIN7 sent with login-only encryption: its first packet is encrypted, the others are not ([MS-TDS]
    /// 3.2.5.3), so TLS is dropped in between.
    pub(crate) async fn read_login_only<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        conn: &mut Conn<S>,
    ) -> Result<Option<Incoming>> {
        loop {
            let message = self.frame()?;
            if message.is_some() || self.first.is_some() {
                conn.disable_tls()?;
            }
            if message.is_some() {
                return Ok(message);
            }
            // Not past the first packet: a TLS stream fills the buffer it is given from the next records, and there are
            // none.
            let missing = match conn {
                Conn::Tls(_) => self.missing(),
                _ => READ_SIZE,
            };
            if !self.fill(conn, missing).await? {
                return self.end();
            }
        }
    }

    /// Returns once the client closed the connection; what it sends in the meantime is kept for the next read. Cancel
    /// safe.
    pub(crate) async fn client_left<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> io::Result<()> {
        while self.buf.len() < MAX_READ_AHEAD {
            if !self.fill(reader, READ_SIZE).await? {
                return Ok(());
            }
        }
        // Not worth more memory: the client has nothing to say at this point.
        core::future::pending().await
    }

    /// The bytes missing from the header, or else from the packet, that [`Self::frame`] waits for.
    fn missing(&self) -> usize {
        let length = match self.buf.get(2..4) {
            Some(length) if self.buf.len() >= HEADER_SIZE => usize::from(u16::from_be_bytes([length[0], length[1]])),
            _ => HEADER_SIZE,
        };
        length.saturating_sub(self.buf.len())
    }

    /// Reads up to `max` more bytes; `false` at the end of the stream.
    async fn fill<R: AsyncRead + Unpin>(&mut self, reader: &mut R, max: usize) -> io::Result<bool> {
        let mut chunk = [0u8; READ_SIZE];
        let n = reader.read(&mut chunk[..max.min(READ_SIZE)]).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    /// The end of the stream: `None` between messages.
    fn end(&self) -> Result<Option<Incoming>> {
        if self.buf.is_empty() && self.first.is_none() {
            return Ok(None);
        }
        Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed inside a message").into())
    }

    fn frame(&mut self) -> Result<Option<Incoming>> {
        loop {
            if self.buf.len() < HEADER_SIZE {
                return Ok(None);
            }
            let header = PacketHeader::decode(&mut ReadCursor::new(&self.buf[..HEADER_SIZE]))
                .map_err(ironsql_connector::ConnectorError::Decode)?;
            let len = usize::from(header.length);
            if len < HEADER_SIZE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "TDS packet shorter than its header").into());
            }
            if self.buf.len() < len {
                return Ok(None);
            }
            if self.payload.len() + len > self.max_len {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large").into());
            }
            if header.status.contains(PacketStatus::IGNORE) && !header.is_end_of_message() {
                // [MS-TDS] 2.2.3.1.2: END_OF_MESSAGE must be set too.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IGNORE on a packet that does not end its message",
                )
                .into());
            }
            self.payload.extend_from_slice(&self.buf[HEADER_SIZE..len]);
            self.buf.drain(..len);
            let (ty, status) = *self.first.get_or_insert((header.ty, header.status));
            if header.is_end_of_message() {
                self.first = None;
                return Ok(Some(Incoming {
                    ty,
                    // IGNORE comes with END_OF_MESSAGE, on the last packet ([MS-TDS] 2.2.1.6).
                    status: (status - PacketStatus::END_OF_MESSAGE) | (header.status & PacketStatus::IGNORE),
                    payload: core::mem::take(&mut self.payload),
                }));
            }
        }
    }
}

/// Writes messages to the client, each packet on its own.
#[derive(Debug)]
pub(crate) struct PacketWriter {
    pub(crate) packet_size: usize,
    packet_id: u8,
}

impl PacketWriter {
    pub(crate) fn new(packet_size: usize) -> Self {
        Self {
            packet_size,
            packet_id: 1,
        }
    }

    /// Sends a whole message.
    pub(crate) async fn send<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        ty: PacketType,
        payload: &[u8],
    ) -> Result<()> {
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / 512 + 1));
        write_message(
            &mut buf,
            ty,
            payload,
            self.packet_size,
            PacketStatus::empty(),
            &mut self.packet_id,
        );
        write_packets(writer, buf.as_slice()).await
    }

    /// Sends part of a message that streams through: `payload` in packets, the last one marked end of message
    /// when `last`.
    pub(crate) async fn send_part<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        ty: PacketType,
        payload: &[u8],
        last: bool,
    ) -> Result<()> {
        let chunk_size = self.packet_size - HEADER_SIZE;
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / chunk_size + 1));
        let mut chunks = payload.chunks(chunk_size).peekable();
        if chunks.peek().is_none() && last {
            PacketHeader::new(ty, PacketStatus::END_OF_MESSAGE, 8, self.packet_id).encode(&mut buf);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        while let Some(chunk) = chunks.next() {
            let status = if last && chunks.peek().is_none() {
                PacketStatus::END_OF_MESSAGE
            } else {
                PacketStatus::empty()
            };
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            PacketHeader::new(ty, status, length, self.packet_id).encode(&mut buf);
            buf.write_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        write_packets(writer, buf.as_slice()).await
    }
}

/// Writes packets one at a time, each flushed before the next: a TLS record holds exactly one packet (SQL Server
/// ends a session whose records split or join packets, and under backpressure TLS may take only part of a write).
async fn write_packets<W: AsyncWrite + Unpin>(writer: &mut W, mut packets: &[u8]) -> Result<()> {
    while packets.len() >= HEADER_SIZE {
        let len = usize::from(u16::from_be_bytes([packets[2], packets[3]])).clamp(HEADER_SIZE, packets.len());
        let (packet, rest) = packets.split_at(len);
        writer.write_all(packet).await?;
        writer.flush().await?;
        packets = rest;
    }
    Ok(())
}

impl From<ironsql_pdu::DecodeError> for Error {
    fn from(e: ironsql_pdu::DecodeError) -> Self {
        Self::Relay(ironsql_connector::ConnectorError::Decode(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IGNORE without END_OF_MESSAGE is refused: it does not make an abandoned message.
    #[tokio::test]
    async fn stray_ignore_is_refused() {
        let mut bytes = WriteBuf::new();
        PacketHeader::new(PacketType::SqlBatch, PacketStatus::IGNORE, 10, 1).encode(&mut bytes);
        bytes.write_slice(&[1, 2]);
        PacketHeader::new(PacketType::SqlBatch, PacketStatus::END_OF_MESSAGE, 10, 2).encode(&mut bytes);
        bytes.write_slice(&[3, 4]);
        let message = MessageReader::new(1024).read(&mut bytes.as_slice()).await;
        assert!(message.is_err(), "{message:?}");
    }

    #[tokio::test]
    async fn abandoned_message_keeps_ignore() {
        // A batch in two packets, the client abandoning it on the second one.
        let mut bytes = WriteBuf::new();
        PacketHeader::new(PacketType::SqlBatch, PacketStatus::empty(), 12, 1).encode(&mut bytes);
        bytes.write_slice(&[1, 2, 3, 4]);
        let last = PacketStatus::END_OF_MESSAGE | PacketStatus::IGNORE;
        PacketHeader::new(PacketType::SqlBatch, last, 10, 2).encode(&mut bytes);
        bytes.write_slice(&[5, 6]);

        let mut reader = MessageReader::new(1024);
        let mut input = bytes.as_slice();
        let message = reader.read(&mut input).await.unwrap().unwrap();
        assert_eq!(message.ty, PacketType::SqlBatch);
        assert_eq!(message.status, PacketStatus::IGNORE);
        assert_eq!(message.payload, [1, 2, 3, 4, 5, 6]);
    }
}
