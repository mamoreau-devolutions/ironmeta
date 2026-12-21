//! `ncacn_http`, RPC over HTTP v2 ([MS-RPCH]), straight to the server's endpoint (port 593 for the endpoint
//! mapper), on any two `futures` streams: two TCP connections natively, or two JMUX channels over one gateway
//! WebSocket.
//!
//! [`HttpStream::direct`] plays the proxies' part, as ironmsrpc-tokio's `HttpTransport::direct` does: the legacy
//! server response on both connections, CONN/A2 on the OUT connection, CONN/B2 on the IN connection, then
//! CONN/C1. The result is one `AsyncRead + AsyncWrite` byte stream for [`AsyncRpcClient`](crate::AsyncRpcClient):
//! writes go to the IN channel; reads come from the OUT channel, without its RTS PDUs, which it acknowledges
//! every half window. What the server sends back on the IN connection (CONN/B3) is read and dropped. Channel
//! recycling is not supported: a virtual connection lasts the channels' lifetime (1 GiB).

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, FlowControlAck, RtsPdu};
use ironmsrpc_pdu::{HEADER_SIZE, frame_len};

/// The legacy server response ([MS-RPCH] 2.1.1.2.1, 2.1.2.2.1).
const LEGACY_SERVER_RESPONSE: &[u8] = b"ncacn_http/1.0";
/// The receive window of the OUT channel.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The lifetime of the channels.
const CHANNEL_LIFETIME: u32 = 0x4000_0000;
/// Connection time-out announced to the server, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;
/// Largest PDU accepted on the OUT channel.
const MAX_PDU: usize = 0xFFFF;

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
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

async fn read_pdu<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Vec<u8>> {
    let mut pdu = vec![0; HEADER_SIZE];
    stream.read_exact(&mut pdu).await?;
    let len = frame_len(&pdu)
        .filter(|&len| len >= HEADER_SIZE)
        .ok_or_else(|| invalid("bad frag_length"))?;
    pdu.resize(len, 0);
    stream.read_exact(&mut pdu[HEADER_SIZE..]).await?;
    Ok(pdu)
}

/// RPC over HTTP v2, direct: one byte stream made of an OUT and an IN connection.
#[derive(Debug)]
pub struct HttpStream<O, I> {
    out_channel: O,
    in_channel: I,
    out_cookie: Uuid,
    /// Bytes read from the OUT channel, not yet cut into PDUs.
    raw: Vec<u8>,
    /// Data PDUs ready for the reader, and how much of them was read.
    ready: Vec<u8>,
    position: usize,
    /// A flow control acknowledgment waiting to be written on the OUT connection.
    ack: Vec<u8>,
    received: u32,
    unacknowledged: u32,
    in_closed: bool,
}

impl<O, I> HttpStream<O, I>
where
    O: AsyncRead + AsyncWrite + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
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
        loop {
            let pdu = read_pdu(&mut out_channel).await?;
            if !RtsPdu::is_rts(&pdu) {
                return Err(invalid("a data PDU instead of CONN/C1"));
            }
            let rts = RtsPdu::decode(&pdu).map_err(|e| invalid(e.to_string()))?;
            if rts.flags & (rts::flags::PING | rts::flags::OTHER_CMD) != 0 {
                continue;
            }
            if rts.commands.len() != 3 {
                return Err(invalid("unexpected RTS PDU instead of CONN/C1"));
            }
            break;
        }
        Ok(Self {
            out_channel,
            in_channel,
            out_cookie,
            raw: Vec::new(),
            ready: Vec::new(),
            position: 0,
            ack: Vec::new(),
            received: 0,
            unacknowledged: 0,
            in_closed: false,
        })
    }

    /// Cuts the PDUs out of what was read: RTS PDUs are dropped (recycling refused), data PDUs are queued and
    /// counted for flow control.
    fn process(&mut self) -> io::Result<()> {
        while let Some(len) = frame_len(&self.raw) {
            if !(HEADER_SIZE..=MAX_PDU).contains(&len) {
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
                self.ack.extend_from_slice(&RtsPdu::flow_control_ack(ack).encode());
            }
            if self.position == self.ready.len() {
                self.ready.clear();
                self.position = 0;
            }
            self.ready.extend_from_slice(&pdu);
        }
        Ok(())
    }

    /// Writes what it can of a pending acknowledgment, and drops what the server sends on the IN connection.
    fn poll_side_work(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        while !self.ack.is_empty() {
            match Pin::new(&mut self.out_channel).poll_write(cx, &self.ack) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    self.ack.drain(..n);
                    if self.ack.is_empty() {
                        let _ = Pin::new(&mut self.out_channel).poll_flush(cx)?;
                    }
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        let mut sink = [0; 256];
        while !self.in_closed {
            match Pin::new(&mut self.in_channel).poll_read(cx, &mut sink) {
                Poll::Ready(Ok(0)) => self.in_closed = true,
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(_)) => self.in_closed = true,
                Poll::Pending => break,
            }
        }
        Ok(())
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
            this.poll_side_work(cx)?;
            if this.position < this.ready.len() {
                let n = buf.len().min(this.ready.len() - this.position);
                buf[..n].copy_from_slice(&this.ready[this.position..this.position + n]);
                this.position += n;
                return Poll::Ready(Ok(n));
            }
            let mut chunk = [0; 8192];
            match Pin::new(&mut this.out_channel).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Ok(n)) => {
                    this.raw.extend_from_slice(&chunk[..n]);
                    this.process()?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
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
        Pin::new(&mut self.get_mut().in_channel).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().in_channel).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = Pin::new(&mut this.out_channel).poll_close(cx)?;
        Pin::new(&mut this.in_channel).poll_close(cx)
    }
}
