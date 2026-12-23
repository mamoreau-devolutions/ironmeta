//! Multiple Active Result Sets: [MC-SMP] sessions multiplexed over the connection's transport, without tasks.
//!
//! Once the login completes, the transport moves under a [`Mux`]. Nothing runs in the background: whichever
//! session is polled moves the bytes. It writes what the sessions queued, reads the packets that arrived and
//! queues each for its session, then wakes the sessions that can make progress. The transport wakes every waiting
//! session ([`Wakers`]), not only the one that polled it last, whose future may be gone. Each session is an
//! [`SmpStream`], a byte stream carrying the TDS packets of one [`Client`](crate::Client).
//!
//! [MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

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
}

/// The wakers of the sessions that wait, by session id. It is the waker the transport is polled with. The task that
/// polled last may have dropped its future since, or wait for something else: whatever wakes the transport wakes
/// every waiting session, and those still polled go on moving the bytes.
#[derive(Default)]
struct Wakers(Mutex<HashMap<u16, Waker>>);

impl Wakers {
    fn register(&self, id: u16, waker: &Waker) {
        self.lock().insert(id, waker.clone());
    }

    fn remove(&self, id: u16) -> Option<Waker> {
        self.lock().remove(&id)
    }

    fn wake_one(&self, id: u16) {
        if let Some(waker) = self.remove(id) {
            waker.wake();
        }
    }

    fn wake_all(&self) {
        // Out of the lock: a waker may run anything.
        let wakers = core::mem::take(&mut *self.lock());
        for waker in wakers.into_values() {
            waker.wake();
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u16, Waker>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Wake for Wakers {
    fn wake(self: Arc<Self>) {
        self.wake_all();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_all();
    }
}

struct State {
    transport: Transport,
    encrypted: bool,
    endpoints: HashMap<u16, Endpoint>,
    wakers: Arc<Wakers>,
    /// How many sessions somebody has: those that are closed, and wait for the server's FIN, are not among them.
    in_use: usize,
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
        self.wakers.wake_all();
    }

    fn queue(&mut self, header: &SmpHeader, data: &[u8]) {
        let mut buf = WriteBuf::with_capacity(HEADER_SIZE + data.len());
        header.encode_with_data(&mut buf, data);
        self.outgoing.push_back(buf.into_inner());
    }

    /// `true` while packets are queued or not flushed.
    fn is_sending(&self) -> bool {
        self.unflushed || !self.outgoing.is_empty()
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
        if endpoint.session.state() == SmpState::Closed {
            self.endpoints.remove(&header.session);
        }
        self.wakers.wake_one(header.session);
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
            wakers: Arc::default(),
            in_use: 0,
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
            },
        );
        state.in_use += 1;
        Ok(SmpStream { mux: self.clone(), id })
    }

    /// `true` while more than one session of the connection is in use.
    pub(crate) fn is_shared(&self) -> bool {
        self.state.borrow().in_use > 1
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

    /// Runs one operation of the session, with the transport watched on behalf of every waiting session.
    fn poll<T>(
        &self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut State, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let mut state = self.mux.state.borrow_mut();
        let wakers = Arc::clone(&state.wakers);
        // Registered first: the transport may wake from another thread before the operation returns.
        wakers.register(self.id, cx.waker());
        let shared = Waker::from(Arc::clone(&wakers));
        let sending = state.is_sending();
        let result = operation(&mut state, &mut Context::from_waker(&shared));
        if sending && !state.is_sending() {
            // Sessions may wait for the packets this poll sent, and the transport owes no wake-up for them any more.
            wakers.wake_all();
        }
        if result.is_ready() {
            wakers.remove(self.id);
        } else {
            // Its own packets, dispatched by this very poll, may have taken it out.
            wakers.register(self.id, cx.waker());
        }
        result
    }
}

impl Drop for SmpStream {
    fn drop(&mut self) {
        self.close();
        self.mux.state.borrow_mut().in_use -= 1;
        // Another session sends the FIN.
        let wakers = Arc::clone(&self.mux.state.borrow().wakers);
        wakers.remove(self.id);
        wakers.wake_all();
    }
}

impl AsyncRead for SmpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let id = self.id;
        self.poll(cx, |state, cx| {
            let error = state.pump(cx);
            let Some(endpoint) = state.endpoints.get_mut(&id) else {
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
                return Poll::Ready(Ok(n));
            }
            if let Some(error) = error {
                return Poll::Ready(Err(error));
            }
            if matches!(endpoint.session.state(), SmpState::FinReceived | SmpState::Closed) {
                return Poll::Ready(Ok(0));
            }
            Poll::Pending
        })
    }
}

impl AsyncWrite for SmpStream {
    /// Sends `buf` as one DATA packet, once the peer's window allows it.
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let id = self.id;
        self.poll(cx, |state, cx| {
            if let Some(error) = state.pump(cx) {
                return Poll::Ready(Err(error));
            }
            let queued = state.queued();
            let Some(endpoint) = state.endpoints.get_mut(&id) else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "MARS session closed")));
            };
            if endpoint.session.state() != SmpState::Established {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "MARS session closed")));
            }
            if !endpoint.session.can_send() || queued > MAX_QUEUED {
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
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |state, cx| {
            if let Some(error) = state.pump(cx) {
                return Poll::Ready(Err(error));
            }
            let sent = state.poll_send(cx);
            if let Poll::Ready(Err(error)) = &sent {
                state.fail(error);
            }
            sent
        })
    }

    /// Closes the session; closing the last one closes the connection.
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        let id = self.id;
        self.poll(cx, |state, cx| {
            if state.error.is_some() || state.shut {
                return Poll::Ready(Ok(()));
            }
            match state.poll_send(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            // The server answers a FIN with its own: the last session waits for nothing, and closes the transport.
            let others_open = state
                .endpoints
                .iter()
                .any(|(other, endpoint)| *other != id && endpoint.session.state() == SmpState::Established);
            if others_open {
                return Poll::Ready(Ok(()));
            }
            let closed = Pin::new(&mut state.transport).poll_close(cx);
            state.shut = closed.is_ready();
            closed
        })
    }
}
