//! Multiple Active Result Sets: [MC-SMP] sessions multiplexed over the connection's transport, without tasks.
//!
//! Once the login completes, the transport moves under a [`Mux`]. Nothing runs in the background: whichever
//! session is polled moves the bytes. It writes what the sessions queued, reads the packets that arrived and
//! queues each for its session, then wakes the sessions that can make progress. A session that finishes wakes
//! the others, so that one of them takes over watching the transport. Each session is an [`SmpStream`], a byte
//! stream carrying the TDS packets of one [`Client`](crate::Client).
//!
//! [MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use futures_util::io::{AsyncRead, AsyncWrite};
use ironsql_connector::mars::{SmpEvent, SmpSession, SmpState};
use ironsql_core::{ReadCursor, WriteBuf};
use ironsql_pdu::smp::{HEADER_SIZE, SmpHeader};

use crate::transport::Transport;

/// Largest DATA packet accepted: a TDS packet (at most 32 767 bytes) and its SMP header, with room to spare.
const MAX_DATA_LEN: usize = 64 * 1024;
/// A writer waits once this much is queued and not written yet.
const MAX_QUEUED: usize = 128 * 1024;

struct Endpoint {
    session: SmpSession,
    /// Received DATA payloads not yet read.
    queue: VecDeque<Vec<u8>>,
    /// Bytes of the front payload already read.
    offset: usize,
    waker: Option<Waker>,
}

struct State {
    transport: Transport,
    encrypted: bool,
    endpoints: HashMap<u16, Endpoint>,
    next_id: u16,
    /// The packet being received: its header, then its data.
    incoming: Vec<u8>,
    /// Packets queued for the transport, and how much of the front one was written.
    outgoing: VecDeque<Vec<u8>>,
    written: usize,
    /// The transport has bytes written but not flushed.
    unflushed: bool,
    /// Set once the connection failed: every session fails with it.
    error: Option<(io::ErrorKind, String)>,
    /// Every session closed and the transport was closed.
    shut: bool,
}

impl State {
    fn error(&self) -> Option<io::Error> {
        self.error
            .as_ref()
            .map(|(kind, message)| io::Error::new(*kind, message.clone()))
    }

    fn fail(&mut self, error: &io::Error) {
        if self.error.is_none() {
            self.error = Some((error.kind(), error.to_string()));
        }
        self.wake_all();
    }

    fn wake_all(&mut self) {
        for endpoint in self.endpoints.values_mut() {
            if let Some(waker) = endpoint.waker.take() {
                waker.wake();
            }
        }
    }

    fn queue(&mut self, header: &SmpHeader, data: &[u8]) {
        let mut buf = WriteBuf::with_capacity(HEADER_SIZE + data.len());
        header.encode_with_data(&mut buf, data);
        self.outgoing.push_back(buf.into_inner());
    }

    /// Bytes queued and not written yet.
    fn queued(&self) -> usize {
        self.outgoing.iter().map(Vec::len).sum::<usize>() - self.written
    }

    /// Writes what is queued, one packet at a time, each flushed before the next: SQL Server reads one packet
    /// per TLS record, and a flushed TLS stream takes the next packet whole. `Ready` once all of it went out.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.unflushed {
                match Pin::new(&mut self.transport).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.unflushed = false,
                    other => return other,
                }
            }
            let Some(packet) = self.outgoing.front() else {
                return Poll::Ready(Ok(()));
            };
            match Pin::new(&mut self.transport).poll_write(cx, &packet[self.written..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.written += n;
                    self.unflushed = true;
                    if self.written == packet.len() {
                        self.outgoing.pop_front();
                        self.written = 0;
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Reads the packets that arrived and queues them for their sessions, until the transport has no more.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidData, message);
        loop {
            let want = if self.incoming.len() < HEADER_SIZE {
                HEADER_SIZE
            } else {
                let header = SmpHeader::decode(&mut ReadCursor::new(&self.incoming[..HEADER_SIZE]))
                    .map_err(|e| invalid(e.to_string()))?;
                if header.data_len() > MAX_DATA_LEN {
                    return Err(invalid(format!("SMP packet of {} bytes", header.length)));
                }
                let total = HEADER_SIZE + header.data_len();
                if self.incoming.len() == total {
                    self.dispatch()?;
                    continue;
                }
                total
            };
            let start = self.incoming.len();
            self.incoming.resize(want, 0);
            match Pin::new(&mut self.transport).poll_read(cx, &mut self.incoming[start..]) {
                Poll::Ready(Ok(0)) => {
                    self.incoming.truncate(start);
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Poll::Ready(Ok(n)) => self.incoming.truncate(start + n),
                Poll::Ready(Err(error)) => {
                    self.incoming.truncate(start);
                    return Err(error);
                }
                Poll::Pending => {
                    self.incoming.truncate(start);
                    return Ok(());
                }
            }
        }
    }

    /// Hands the packet received to its session.
    fn dispatch(&mut self) -> io::Result<()> {
        let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidData, message);
        let packet = core::mem::take(&mut self.incoming);
        let header =
            SmpHeader::decode(&mut ReadCursor::new(&packet[..HEADER_SIZE])).map_err(|e| invalid(e.to_string()))?;
        let endpoint = self
            .endpoints
            .get_mut(&header.session)
            .ok_or_else(|| invalid(format!("SMP packet for unknown session {}", header.session)))?;
        let event = endpoint.session.receive(&header).map_err(|e| invalid(e.to_string()))?;
        if event == SmpEvent::Data {
            endpoint.queue.push_back(packet[HEADER_SIZE..].to_vec());
        }
        // New data, a wider window or the end of the session.
        if let Some(waker) = endpoint.waker.take() {
            waker.wake();
        }
        if endpoint.session.state() == SmpState::Closed {
            self.endpoints.remove(&header.session);
        }
        Ok(())
    }

    /// Moves the bytes both ways; an error fails every session.
    fn pump(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if let Some(error) = self.error() {
            return Some(error);
        }
        let sent = match self.poll_send(cx) {
            Poll::Ready(Err(error)) => Some(error),
            _ => None,
        };
        let error = sent.or_else(|| self.poll_receive(cx).err());
        if let Some(error) = &error {
            self.fail(error);
        }
        error
    }
}

/// A multiplexed connection. Cheap to clone; the connection lives as long as a handle or a session does.
#[derive(Clone)]
pub(crate) struct Mux {
    state: Rc<RefCell<State>>,
}

impl core::fmt::Debug for Mux {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mux").finish_non_exhaustive()
    }
}

impl Mux {
    /// Multiplexes sessions over `transport`.
    pub(crate) fn start(transport: Transport) -> Self {
        let state = State {
            encrypted: transport.is_tls(),
            transport,
            endpoints: HashMap::new(),
            next_id: 0,
            incoming: Vec::with_capacity(HEADER_SIZE),
            outgoing: VecDeque::new(),
            written: 0,
            unflushed: false,
            error: None,
            shut: false,
        };
        Self {
            state: Rc::new(RefCell::new(state)),
        }
    }

    /// Opens a session: its SYN goes out with the session's first packet.
    pub(crate) fn open(&self) -> io::Result<SmpStream> {
        let mut state = self.state.borrow_mut();
        if let Some(error) = state.error() {
            return Err(error);
        }
        let mut id = state.next_id;
        while state.endpoints.contains_key(&id) {
            id = id.wrapping_add(1);
            if id == state.next_id {
                return Err(io::Error::other("no free MARS session identifier"));
            }
        }
        state.next_id = id.wrapping_add(1);
        let (session, syn) = SmpSession::open(id);
        state.queue(&syn, &[]);
        state.endpoints.insert(
            id,
            Endpoint {
                session,
                queue: VecDeque::new(),
                offset: 0,
                waker: None,
            },
        );
        Ok(SmpStream { mux: self.clone(), id })
    }
}

/// One MARS session, as a byte stream of TDS packets.
pub(crate) struct SmpStream {
    mux: Mux,
    id: u16,
}

impl SmpStream {
    pub(crate) fn is_encrypted(&self) -> bool {
        self.mux.state.borrow().encrypted
    }

    /// Queues the session's FIN; it goes out with the next bytes any session moves.
    fn close(&self) {
        let mut state = self.mux.state.borrow_mut();
        let failed = state.error.is_some();
        let Some(endpoint) = state.endpoints.get_mut(&self.id) else {
            return;
        };
        let fin = endpoint.session.close();
        let closed = endpoint.session.state() == SmpState::Closed;
        if let Some(fin) = fin {
            state.queue(&fin, &[]);
        }
        if closed || failed {
            state.endpoints.remove(&self.id);
        }
    }

    /// Lets the other sessions take over watching the transport, whose wake-up this poll may have taken.
    fn hand_over(state: &mut State, id: u16) {
        for (other, endpoint) in &mut state.endpoints {
            if *other != id
                && let Some(waker) = endpoint.waker.take()
            {
                waker.wake();
            }
        }
    }
}

impl Drop for SmpStream {
    fn drop(&mut self) {
        self.close();
        let mut state = self.mux.state.borrow_mut();
        let id = self.id;
        Self::hand_over(&mut state, id);
    }
}

impl AsyncRead for SmpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = this.mux.state.borrow_mut();
        let state = &mut *guard;
        let error = state.pump(cx);
        let Some(endpoint) = state.endpoints.get_mut(&this.id) else {
            // Closed: end of stream.
            return Poll::Ready(error.map_or(Ok(0), Err));
        };
        if let Some(front) = endpoint.queue.front() {
            let available = &front[endpoint.offset..];
            let n = available.len().min(buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            endpoint.offset += n;
            if endpoint.offset == front.len() {
                endpoint.queue.pop_front();
                endpoint.offset = 0;
                if let Some(ack) = endpoint.session.consumed() {
                    state.queue(&ack, &[]);
                    // A failure shows up on the next operation.
                    let _ = state.poll_send(cx);
                }
            }
            Self::hand_over(state, this.id);
            return Poll::Ready(Ok(n));
        }
        if let Some(error) = error {
            return Poll::Ready(Err(error));
        }
        if matches!(endpoint.session.state(), SmpState::FinReceived | SmpState::Closed) {
            Self::hand_over(state, this.id);
            return Poll::Ready(Ok(0));
        }
        endpoint.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SmpStream {
    /// Sends `buf` as one DATA packet, once the peer's window allows it.
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = this.mux.state.borrow_mut();
        let state = &mut *guard;
        if let Some(error) = state.pump(cx) {
            return Poll::Ready(Err(error));
        }
        let queued = state.queued();
        let Some(endpoint) = state.endpoints.get_mut(&this.id) else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "MARS session closed")));
        };
        if endpoint.session.state() != SmpState::Established {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "MARS session closed")));
        }
        if !endpoint.session.can_send() || queued > MAX_QUEUED {
            endpoint.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let header = endpoint
            .session
            .data(buf.len())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        state.queue(&header, buf);
        if let Poll::Ready(Err(error)) = state.poll_send(cx) {
            state.fail(&error);
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = this.mux.state.borrow_mut();
        let state = &mut *guard;
        if let Some(error) = state.pump(cx) {
            return Poll::Ready(Err(error));
        }
        match state.poll_send(cx) {
            Poll::Ready(Ok(())) => {
                Self::hand_over(state, this.id);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                state.fail(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                if let Some(endpoint) = state.endpoints.get_mut(&this.id) {
                    endpoint.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }

    /// Closes the session; closing the last one closes the connection.
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.close();
        let mut guard = this.mux.state.borrow_mut();
        let state = &mut *guard;
        Self::hand_over(state, this.id);
        if state.error.is_some() || state.shut {
            return Poll::Ready(Ok(()));
        }
        match state.poll_send(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        // The server answers a FIN with its own: the last session waits for nothing, and closes the transport.
        let others_open = state
            .endpoints
            .iter()
            .any(|(id, endpoint)| *id != this.id && endpoint.session.state() == SmpState::Established);
        if others_open {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut state.transport).poll_close(cx) {
            Poll::Ready(result) => {
                state.shut = true;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
