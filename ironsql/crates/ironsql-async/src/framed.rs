//! A transport adapter that carries the TLS handshake inside TDS PRELOGIN packets (futures I/O).
//!
//! With TDS 7.x, the TLS handshake records are the payload of PRELOGIN (0x12) packets ([MS-TDS] 2.2.6.5,
//! 3.2.5.2); the server answers in PRELOGIN or tabular result packets. Once the handshake completes, TLS records
//! travel directly on the transport.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use futures_util::io::{AsyncRead, AsyncWrite};
use ironsql_pdu::packet::{HEADER_SIZE, PacketStatus, PacketType};

/// Packet size of handshake packets (the negotiated packet size is not known yet).
const HANDSHAKE_PACKET_SIZE: usize = 4096;

/// Wraps a transport so that, while wrapping is on, writes are framed in PRELOGIN packets (one message per flush,
/// so one TLS flight per message) and reads are stripped of their TDS packet headers.
#[derive(Debug)]
pub struct PreloginFramed<S> {
    /// `None` once taken back with [`PreloginFramed::take_inner`].
    inner: Option<S>,
    wrapping: bool,
    header: [u8; HEADER_SIZE],
    header_filled: usize,
    /// Payload bytes left in the packet being read.
    remaining: usize,
    /// Handshake bytes written by TLS, framed as one PRELOGIN message on flush (or before reading).
    unframed: Vec<u8>,
    /// Framed bytes not yet written to the transport.
    pending: Vec<u8>,
    pending_pos: usize,
    packet_id: u8,
}

impl<S> PreloginFramed<S> {
    /// `wrapping` is `true` for TDS 7.x, `false` for TDS 8.0 (TLS on the raw transport).
    pub fn new(inner: S, wrapping: bool) -> Self {
        Self {
            inner: Some(inner),
            wrapping,
            header: [0; HEADER_SIZE],
            header_filled: 0,
            remaining: 0,
            unframed: Vec::new(),
            pending: Vec::new(),
            pending_pos: 0,
            packet_id: 1,
        }
    }

    /// Stops framing: from now on bytes go to the transport as they are.
    pub fn stop_wrapping(&mut self) {
        self.frame_unframed();
        self.wrapping = false;
    }

    pub fn is_wrapping(&self) -> bool {
        self.wrapping
    }

    /// Takes the transport out, leaving the adapter (and the TLS stream on top of it) unusable: login-only
    /// encryption continues without TLS after LOGIN7.
    pub fn take_inner(&mut self) -> Option<S> {
        self.inner.take()
    }

    fn frame_unframed(&mut self) {
        if self.unframed.is_empty() {
            return;
        }
        let payload = core::mem::take(&mut self.unframed);
        if self.pending_pos == self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
        let mut chunks = payload.chunks(HANDSHAKE_PACKET_SIZE - HEADER_SIZE).peekable();
        while let Some(chunk) = chunks.next() {
            let status = if chunks.peek().is_none() {
                PacketStatus::END_OF_MESSAGE
            } else {
                PacketStatus::empty()
            };
            // INVARIANT: chunk.len() + HEADER_SIZE <= HANDSHAKE_PACKET_SIZE, which fits in a u16.
            let length = u16::try_from(chunk.len() + HEADER_SIZE).unwrap_or(u16::MAX);
            self.pending.push(PacketType::PreLogin as u8);
            self.pending.push(status.bits());
            self.pending.extend_from_slice(&length.to_be_bytes());
            self.pending.extend_from_slice(&[0, 0, self.packet_id, 0]);
            self.pending.extend_from_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
    }
}

fn taken() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "the transport was taken out of the TLS stream",
    )
}

impl<S: Unpin> PreloginFramed<S> {
    fn inner_pin(&mut self) -> io::Result<Pin<&mut S>> {
        self.inner.as_mut().map(Pin::new).ok_or_else(taken)
    }
}

impl<S: AsyncWrite + Unpin> PreloginFramed<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            let inner = self.inner.as_mut().map(Pin::new).ok_or_else(taken)?;
            let n = ready!(inner.poll_write(cx, &self.pending[self.pending_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_pos += n;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PreloginFramed<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // TLS may read before flushing: our handshake bytes go out first.
        this.frame_unframed();
        if this.pending_pos < this.pending.len() {
            ready!(this.poll_drain(cx))?;
        }
        if !this.wrapping && this.remaining == 0 {
            return this.inner_pin()?.poll_read(cx, buf);
        }
        loop {
            if this.remaining > 0 {
                let max = this.remaining.min(buf.len());
                let n = ready!(this.inner_pin()?.poll_read(cx, &mut buf[..max]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.remaining -= n;
                return Poll::Ready(Ok(n));
            }
            while this.header_filled < HEADER_SIZE {
                let filled = this.header_filled;
                let inner = this.inner.as_mut().map(Pin::new).ok_or_else(taken)?;
                let n = ready!(inner.poll_read(cx, &mut this.header[filled..]))?;
                if n == 0 {
                    return Poll::Ready(if this.header_filled == 0 {
                        Ok(0)
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.header_filled += n;
            }
            this.header_filled = 0;
            if this.header[0] != PacketType::PreLogin as u8 && this.header[0] != PacketType::TabularResult as u8 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unexpected packet type 0x{:02X} during the TLS handshake",
                        this.header[0]
                    ),
                )));
            }
            let length = usize::from(u16::from_be_bytes([this.header[2], this.header[3]]));
            this.remaining = length
                .checked_sub(HEADER_SIZE)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TDS packet shorter than its header"))?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreloginFramed<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_pos < this.pending.len() {
            ready!(this.poll_drain(cx))?;
        }
        if !this.wrapping {
            return this.inner_pin()?.poll_write(cx, buf);
        }
        // A whole TLS flight travels in one PRELOGIN message: buffered until flush.
        this.unframed.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.frame_unframed();
        ready!(this.poll_drain(cx))?;
        this.inner_pin()?.poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        this.inner_pin()?.poll_close(cx)
    }
}
