//! The byte stream under the TDS packets, and message framing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::packet::{HEADER_SIZE, PacketHeader, PacketStatus, PacketType, write_message};

use crate::mars::SmpStream;
use crate::tls::TlsStream;
use crate::{Error, Result};

/// A byte stream a connection runs on: a socket, a WebSocket to a gateway, a tunnel. It need not be `Send`
/// (browser streams are not).
pub trait Stream: AsyncRead + AsyncWrite + Unpin {}

impl<T: AsyncRead + AsyncWrite + Unpin> Stream for T {}

/// A boxed [`Stream`].
pub type BoxStream = Box<dyn Stream>;

pub(crate) enum Transport {
    Plain(BoxStream),
    Tls(Box<dyn TlsStream>),
    /// A MARS session.
    Mars(SmpStream),
    /// While TLS starts or stops.
    Closed,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "transport closed")
}

impl Transport {
    pub(crate) fn is_tls(&self) -> bool {
        match self {
            Self::Tls(_) => true,
            Self::Mars(s) => s.is_encrypted(),
            _ => false,
        }
    }
}

impl AsyncRead for Transport {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Mars(s) => Pin::new(s).poll_read(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
            Self::Mars(s) => Pin::new(s).poll_write(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
            Self::Mars(s) => Pin::new(s).poll_flush(cx),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_close(cx),
            Self::Tls(s) => Pin::new(s).poll_close(cx),
            Self::Mars(s) => Pin::new(s).poll_close(cx),
            Self::Closed => Poll::Ready(Ok(())),
        }
    }
}

/// Sends and receives TDS messages over a [`Transport`].
pub(crate) struct PacketIo {
    pub(crate) transport: Transport,
    pub(crate) packet_size: usize,
    packet_id: u8,
    header: [u8; HEADER_SIZE],
    header_filled: usize,
    body_remaining: Option<usize>,
    /// An I/O or framing error happened: the connection cannot be used any more.
    broken: bool,
    /// Packets are being written: still set if the write was abandoned half-way, which breaks the framing.
    writing: bool,
}

impl PacketIo {
    pub(crate) fn new(stream: BoxStream) -> Self {
        Self::with_transport(Transport::Plain(stream), ironsql_pdu::packet::DEFAULT_PACKET_SIZE)
    }

    pub(crate) fn with_transport(transport: Transport, packet_size: usize) -> Self {
        Self {
            transport,
            packet_size,
            packet_id: 1,
            header: [0; HEADER_SIZE],
            header_filled: 0,
            body_remaining: None,
            broken: false,
            writing: false,
        }
    }

    /// `true` once the connection can no longer be used: an I/O or framing error happened, or packets were
    /// abandoned while being written.
    pub(crate) fn is_broken(&self) -> bool {
        self.broken || self.writing
    }

    pub(crate) fn set_broken(&mut self) {
        self.broken = true;
    }

    /// Checks, without waiting, that an idle connection was not closed by the server: `false` (and broken) when
    /// the stream ended, failed or has unexpected data. MARS sessions are not checked (polling one moves the
    /// bytes of all of them).
    pub(crate) fn poll_idle(&mut self) -> bool {
        if self.is_broken() {
            return false;
        }
        if matches!(self.transport, Transport::Mars(_)) {
            return true;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut byte = [0u8; 1];
        let alive = Pin::new(&mut self.transport).poll_read(&mut cx, &mut byte).is_pending();
        if !alive {
            self.broken = true;
        }
        alive
    }

    /// Sends part of a message whose packets are full (`status` empty), or its last part, which may be empty
    /// (`status` holds `END_OF_MESSAGE`, with `IGNORE` to abandon the message).
    pub(crate) async fn send_part(&mut self, ty: PacketType, payload: &[u8], status: PacketStatus) -> Result<()> {
        let chunk_size = self.packet_size - HEADER_SIZE;
        let last = status.contains(PacketStatus::END_OF_MESSAGE);
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / chunk_size + 1));
        let mut chunks = payload.chunks(chunk_size).peekable();
        if chunks.peek().is_none() && last {
            PacketHeader::new(ty, status, 8, self.packet_id).encode(&mut buf);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        while let Some(chunk) = chunks.next() {
            let status = if last && chunks.peek().is_none() {
                status
            } else {
                PacketStatus::empty()
            };
            // INVARIANT: chunk.len() + HEADER_SIZE <= packet_size <= 32767.
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            PacketHeader::new(ty, status, length, self.packet_id).encode(&mut buf);
            buf.write_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        self.write_packets(buf.as_slice()).await
    }

    /// Writes framed packets, each flushed before the next.
    ///
    /// SQL Server reads one TDS packet per TLS record: a record that holds part of a packet, or two packets, ends
    /// the session (error 4014, input error 50). TLS cuts a record per write, but under backpressure it may take
    /// only part of a write, and the rest of the packet would go in the next record. Flushing after each packet
    /// empties its buffer, so that the next packet is taken whole. It fits in a record because the packet size of an
    /// encrypted connection is limited to that (`ironsql_pdu::packet::max_packet_size`), and is 4,096 bytes until the
    /// login completes.
    async fn write_packets(&mut self, packets: &[u8]) -> Result<()> {
        self.writing = true;
        let written = self.write_each(packets).await;
        if written.is_err() {
            self.broken = true;
        }
        self.writing = false;
        written
    }

    async fn write_each(&mut self, mut packets: &[u8]) -> Result<()> {
        while packets.len() >= HEADER_SIZE {
            let len = usize::from(u16::from_be_bytes([packets[2], packets[3]])).clamp(HEADER_SIZE, packets.len());
            let (packet, rest) = packets.split_at(len);
            self.transport.write_all(packet).await?;
            self.transport.flush().await?;
            packets = rest;
        }
        Ok(())
    }

    /// Sends a whole message, one packet per write ([`Self::write_packets`]).
    pub(crate) async fn send(&mut self, ty: PacketType, payload: &[u8], first_status: PacketStatus) -> Result<()> {
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / 512 + 1));
        write_message(
            &mut buf,
            ty,
            payload,
            self.packet_size,
            first_status,
            &mut self.packet_id,
        );
        self.write_packets(buf.as_slice()).await
    }

    /// Sends LOGIN7 with login-only encryption: TLS is dropped after its first packet, and the others go in clear text
    /// ([MS-TDS] 3.2.5.3).
    pub(crate) async fn send_then_disable_tls(&mut self, ty: PacketType, payload: &[u8]) -> Result<()> {
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / 512 + 1));
        write_message(
            &mut buf,
            ty,
            payload,
            self.packet_size,
            PacketStatus::empty(),
            &mut self.packet_id,
        );
        let (first, rest) = buf.as_slice().split_at(self.packet_size.min(buf.len()));
        self.write_packets(first).await?;
        let Transport::Tls(tls) = core::mem::replace(&mut self.transport, Transport::Closed) else {
            return Err(Error::Protocol(String::from("TLS is not established")));
        };
        self.transport = Transport::Plain(tls.into_plain()?);
        self.write_packets(rest).await
    }

    /// Reads one packet, appends its payload to `dst` and returns its header.
    ///
    /// Cancel safe: a partially read packet is resumed by the next call, as long as `dst` is kept.
    pub(crate) async fn read_packet(&mut self, dst: &mut Vec<u8>) -> Result<PacketHeader> {
        let read = self.read_one(dst).await;
        if read.is_err() {
            self.broken = true;
        }
        read
    }

    async fn read_one(&mut self, dst: &mut Vec<u8>) -> Result<PacketHeader> {
        while self.header_filled < HEADER_SIZE {
            let n = self.transport.read(&mut self.header[self.header_filled..]).await?;
            if n == 0 {
                return Err(Error::Closed);
            }
            self.header_filled += n;
        }
        let header = PacketHeader::decode(&mut ReadCursor::new(&self.header))?;
        let mut remaining = *self.body_remaining.get_or_insert_with(|| header.payload_len());
        let mut chunk = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = self.transport.read(&mut chunk[..want]).await?;
            if n == 0 {
                return Err(Error::Closed);
            }
            dst.extend_from_slice(&chunk[..n]);
            remaining -= n;
            self.body_remaining = Some(remaining);
        }
        self.header_filled = 0;
        self.body_remaining = None;
        Ok(header)
    }

    /// Reads one whole message of at most `max_len` bytes and returns its payload.
    pub(crate) async fn read_message(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let mut payload = Vec::new();
        loop {
            if self.read_packet(&mut payload).await?.is_end_of_message() {
                return Ok(payload);
            }
            if payload.len() > max_len {
                self.broken = true;
                return Err(Error::Protocol(format!(
                    "a message from the server exceeds {max_len} bytes"
                )));
            }
        }
    }
}
