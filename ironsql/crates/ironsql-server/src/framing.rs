//! TDS packets on a byte stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::packet::{HEADER_SIZE, PacketHeader, PacketStatus, PacketType, write_message};
use ironsql_tls::server::ServerTlsStream;
use tokio::io::{AsyncBufRead as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use crate::Result;

/// Largest request accepted, to bound memory use.
pub(crate) const MAX_MESSAGE_SIZE: usize = 256 * 1024 * 1024;

/// Largest message accepted before the client is logged in: a LOGIN7 is at most 128K-1 bytes ([MS-TDS] 2.2.6.4),
/// and nothing else of the login (PRELOGIN, SSPI and federated authentication tokens) is larger.
pub(crate) const MAX_LOGIN_MESSAGE_SIZE: usize = ironsql_pdu::login7::Login7::MAX_LENGTH;

/// A whole message from the client.
#[derive(Debug)]
pub(crate) struct Incoming {
    pub(crate) ty: PacketType,
    /// Status of the first packet (carries `RESETCONNECTION`).
    pub(crate) status: PacketStatus,
    pub(crate) payload: Vec<u8>,
    /// The client abandoned the message (IGNORE with END_OF_MESSAGE, [MS-TDS] 2.2.1.6).
    pub(crate) ignored: bool,
}

/// Reads one message of at most `max_size` bytes; `None` when the client closed the connection between messages.
pub(crate) async fn read_message<R: AsyncRead + Unpin>(reader: &mut R, max_size: usize) -> Result<Option<Incoming>> {
    let mut message = Partial::default();
    loop {
        match message.read_packet(reader, max_size).await? {
            Packet::Closed => return Ok(None),
            Packet::Last(incoming) => return Ok(Some(incoming)),
            Packet::More => {}
        }
    }
}

/// Reads a LOGIN7 sent with login-only encryption: its first packet is encrypted, the others are not.
pub(crate) async fn read_login_only_message<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    max_size: usize,
) -> Result<Option<Incoming>> {
    let mut message = Partial::default();
    loop {
        let packet = message.read_packet(conn, max_size).await?;
        conn.disable_tls()?;
        match packet {
            Packet::Closed => return Ok(None),
            Packet::Last(incoming) => return Ok(Some(incoming)),
            Packet::More => {}
        }
    }
}

/// A message being read.
#[derive(Default)]
struct Partial {
    payload: Vec<u8>,
    first: Option<(PacketType, PacketStatus)>,
}

enum Packet {
    /// The client closed the connection between messages.
    Closed,
    /// The message goes on.
    More,
    /// The message is complete.
    Last(Incoming),
}

impl Partial {
    async fn read_packet<R: AsyncRead + Unpin>(&mut self, reader: &mut R, max_size: usize) -> Result<Packet> {
        let mut header = [0u8; HEADER_SIZE];
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && self.first.is_none() => return Ok(Packet::Closed),
            Err(e) => return Err(e.into()),
        }
        let header = PacketHeader::decode(&mut ReadCursor::new(&header))?;
        let start = self.payload.len();
        if start + header.payload_len() > max_size {
            return Err(crate::Error::Protocol(String::from("message too large")));
        }
        self.payload.resize(start + header.payload_len(), 0);
        reader.read_exact(&mut self.payload[start..]).await?;
        let (ty, status) = *self.first.get_or_insert((header.ty, header.status));
        if !header.is_end_of_message() {
            return Ok(Packet::More);
        }
        Ok(Packet::Last(Incoming {
            ty,
            status,
            payload: core::mem::take(&mut self.payload),
            ignored: header.status.contains(PacketStatus::IGNORE),
        }))
    }
}

/// Frames outgoing messages.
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

    /// Payload bytes per packet.
    pub(crate) fn payload_size(&self) -> usize {
        self.packet_size - HEADER_SIZE
    }

    /// Sends a whole message, or the end of one started with [`PacketWriter::send_partial`].
    pub(crate) async fn send<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        ty: PacketType,
        payload: &[u8],
    ) -> Result<()> {
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / self.payload_size() + 1));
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

    /// Sends packets of a message that goes on. All but the last of `payload` are full packets.
    pub(crate) async fn send_partial<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        ty: PacketType,
        payload: &[u8],
    ) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let mut buf = WriteBuf::with_capacity(payload.len() + HEADER_SIZE * (payload.len() / self.payload_size() + 1));
        for chunk in payload.chunks(self.payload_size()) {
            // INVARIANT: chunk.len() + HEADER_SIZE <= packet_size <= 32767.
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            PacketHeader::new(ty, PacketStatus::empty(), length, self.packet_id).encode(&mut buf);
            buf.write_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        write_packets(writer, buf.as_slice()).await
    }
}

/// Writes framed packets one at a time, each flushed before the next: one packet per TLS record, as the clients do.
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

/// The connection's byte stream.
#[derive(Debug)]
pub(crate) enum Conn<S> {
    Plain(S),
    /// TLS, with what is left to read of the current record (see [`Conn::tls`]).
    Tls(Box<ServerTlsStream<S>>, usize),
    /// Placeholder while TLS is being set up or torn down.
    Closed,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "connection closed")
}

impl<S> Conn<S> {
    pub(crate) fn tls(stream: ServerTlsStream<S>) -> Self {
        Self::Tls(Box::new(stream), 0)
    }

    /// Drops TLS and continues on the plain transport; nothing to do when it was already dropped.
    pub(crate) fn disable_tls(&mut self) -> Result<()> {
        *self = match core::mem::replace(self, Self::Closed) {
            Self::Tls(tls, _) => Self::Plain(ironsql_tls::server::into_plain(*tls)?),
            other => other,
        };
        Ok(())
    }
}

/// SMP header identifier ([MS-TDS] 2.2.1.6 refers to [MC-SMP]): MARS connections send SMP packets.
const SMP_ID: u8 = 0x53;
const SMP_HEADER_SIZE: usize = 16;

/// SQL Server reads exactly one TDS packet (or, with MARS, one SMP packet) per TLS record from the client. A
/// record that holds part of a packet, or more than one, ends the connection (error 4014, state 13) or leaves it
/// waiting. The test server refuses such a record, so that a client or a gateway that joins or splits packets
/// fails here as it would against SQL Server. rustls keeps each record's plaintext as its own chunk.
fn check_record(record: &[u8]) -> io::Result<()> {
    let declared = if record.first() == Some(&SMP_ID) && record.len() >= SMP_HEADER_SIZE {
        usize::try_from(u32::from_le_bytes([record[4], record[5], record[6], record[7]])).ok()
    } else if record.len() >= HEADER_SIZE {
        Some(usize::from(u16::from_be_bytes([record[2], record[3]])))
    } else {
        None
    };
    if declared == Some(record.len()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "a TLS record of {} bytes does not hold exactly one packet (it declares {declared:?} bytes): \
                 SQL Server reads one TDS packet per TLS record",
                record.len()
            ),
        ))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Conn<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s, record_left) => {
                let mut stream = Pin::new(s.as_mut());
                let record = core::task::ready!(stream.as_mut().poll_fill_buf(cx))?;
                if record.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                if *record_left == 0 {
                    check_record(record)?;
                    *record_left = record.len();
                }
                let amount = buf.remaining().min(record.len()).min(*record_left);
                buf.put_slice(&record[..amount]);
                stream.consume(amount);
                *record_left -= amount;
                Poll::Ready(Ok(()))
            }
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Conn<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s, _) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s, _) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Closed => Poll::Ready(Err(closed())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s, _) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Closed => Poll::Ready(Ok(())),
        }
    }
}
