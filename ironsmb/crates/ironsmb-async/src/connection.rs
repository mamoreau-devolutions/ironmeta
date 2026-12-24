//! A multiplexed SMB2 connection over any `futures` byte stream, with no runtime: the caller runs the
//! [`Driver`] future (with `tokio::spawn`, `wasm_bindgen_futures::spawn_local`, or by joining it), and requests
//! from any number of tasks share the stream. Responses are matched by message id ([MS-SMB2] 3.2.4.1, 3.2.5.1).

use core::future::Future;
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt as _;
use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironsmb_connector::codec::{SessionCrypto, message_header, open_frame_with, seal_request_with, verify_response};
use ironsmb_pdu::compression::CompressionContext;
use ironsmb_pdu::{
    CloseFlags, CloseRequest, Command, Header, HeaderFlags, MAX_TRANSPORT_FRAME, Message, NtStatus, RequestBody,
    ResponseBody, UNSOLICITED_MESSAGE_ID, transport_frame_len,
};

use crate::{Error, Result};

/// Size of one credit's worth of payload ([MS-SMB2] 3.1.5.2).
const CREDIT_UNIT: usize = 65536;
/// Credits asked for on top of what each request consumes.
const EXTRA_CREDITS: u32 = 8;
/// Credit balance the client asks for.
const TARGET_CREDITS: u32 = 256;

/// A decoded response.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) header: Header,
    pub(crate) body: ResponseBody,
    /// The message bytes, from the SMB2 header.
    pub(crate) raw: Vec<u8>,
    pub(crate) encrypted: bool,
}

impl Response {
    /// Fails with the status of an error response.
    pub(crate) fn check(self, command: Command) -> Result<Self> {
        // Some failures carry the regular body (IOCTL, [MS-SMB2] 3.3.4.4).
        if matches!(self.body, ResponseBody::Error(_)) || self.header.status.is_error() {
            return Err(Error::Status {
                command,
                status: self.header.status,
            });
        }
        Ok(self)
    }
}

/// How to send one request.
pub(crate) struct Request<'a> {
    pub(crate) body: &'a RequestBody,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) encrypt: bool,
    /// Largest of the request payload and the expected response payload, for the credit charge.
    pub(crate) payload_size: usize,
    /// Extra header flags (`SMB2_FLAGS_DFS_OPERATIONS`).
    pub(crate) flags: HeaderFlags,
    /// Keys to use instead of the session's registered ones (a session being set up or bound).
    pub(crate) crypto: Option<&'a SessionCrypto>,
    /// Compress the request when the connection negotiated compression (a WRITE on a compressing tree).
    pub(crate) compress: bool,
}

impl<'a> Request<'a> {
    pub(crate) fn new(body: &'a RequestBody) -> Self {
        Self {
            body,
            session_id: 0,
            tree_id: 0,
            encrypt: false,
            payload_size: 0,
            flags: HeaderFlags::empty(),
            crypto: None,
            compress: false,
        }
    }
}

struct Pending {
    /// `None` when nobody waits for the response (any more).
    tx: Option<oneshot::Sender<Result<Response>>>,
    command: Command,
    /// `AsyncId` from an interim response, which a CANCEL must use.
    async_id: Option<u64>,
    /// The session of the request, whatever session its response names ([MS-SMB2] 3.2.5.1.3).
    session_id: u64,
    /// Its keys when the request left, for a response that comes after the session is gone.
    session: Option<Arc<SessionCrypto>>,
    tree_id: u32,
    encrypt: bool,
    unlock: Option<RequestBody>,
}

/// The request that gives back the ranges of a LOCK request.
fn unlock(body: &RequestBody) -> Option<RequestBody> {
    match body {
        RequestBody::Lock(request) => request.undo().map(RequestBody::Lock),
        _ => None,
    }
}

enum Outgoing {
    Frame(Vec<u8>),
    Close,
}

/// A request whose response nobody waits for: it ends something that nobody else would.
struct Detached {
    body: RequestBody,
    session_id: u64,
    tree_id: u32,
    encrypt: bool,
}

struct State {
    next_message_id: u64,
    credits: u32,
    /// The most credits held at once, since they were last too few for a request.
    most_credits: u32,
    large_mtu: bool,
    /// What NEGOTIATE agreed on for compression.
    compression: Option<Arc<CompressionContext>>,
    pending: HashMap<u64, Pending>,
    sessions: HashMap<u64, Arc<SessionCrypto>>,
    /// The sessions being logged off.
    ending: HashSet<u64>,
    closed: Option<String>,
    /// Requests waiting for credits.
    credit_waiters: Vec<oneshot::Sender<()>>,
    /// Requests nobody waits for, which go before those with the next credits.
    detached: VecDeque<Detached>,
    outgoing: mpsc::UnboundedSender<Outgoing>,
}

impl State {
    /// Whether a request may still go in a session. After its logoff, or its failed reauthentication, a server ends
    /// the connection, which has other sessions to serve, with an encrypted message for a session it does not know.
    fn accepts(&self, session_id: u64, command: Command) -> bool {
        session_id == 0
            || matches!(command, Command::SessionSetup | Command::Logoff)
            || (self.sessions.contains_key(&session_id) && !self.ending.contains(&session_id))
    }

    /// Sends the detached requests that the credits held allow.
    fn send_detached(&mut self) {
        while self.credits > 0
            && self.closed.is_none()
            && let Some(detached) = self.detached.pop_front()
        {
            // Nothing is left of a session that ended.
            if !self.accepts(detached.session_id, detached.body.command()) {
                continue;
            }
            let request = Request {
                session_id: detached.session_id,
                tree_id: detached.tree_id,
                encrypt: detached.encrypt,
                ..Request::new(&detached.body)
            };
            if let Err(error) = Connection::encode_locked(self, request, 1, |_| {}, false) {
                tracing::debug!(%error, "detached request failed");
            }
        }
    }
}

struct Shared {
    state: Mutex<State>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes the handle, disconnects the tree or gives back the locks (with `unlock`) that an abandoned request left
    /// on the server: its caller went before the response came, and nobody else knows what it made.
    fn undo(&self, response: &Response, session_id: u64, tree_id: u32, encrypt: bool, unlock: Option<RequestBody>) {
        if !response.header.status.is_success() {
            return;
        }
        let (body, tree_id) = match &response.body {
            ResponseBody::Create(create) => {
                let close = CloseRequest {
                    flags: CloseFlags::empty(),
                    file_id: create.file_id,
                };
                (RequestBody::Close(close), tree_id)
            }
            ResponseBody::TreeConnect(_) => (RequestBody::TreeDisconnect, response.header.tree_id),
            ResponseBody::Lock => match unlock {
                Some(unlock) => (unlock, tree_id),
                None => return,
            },
            _ => return,
        };
        self.detach(Detached {
            body,
            session_id,
            tree_id,
            encrypt,
        });
    }

    /// Sends a request that nobody waits for, with the next credits when there are none.
    fn detach(&self, request: Detached) {
        let mut state = self.lock();
        state.detached.push_back(request);
        state.send_detached();
    }

    fn close(&self, reason: String) {
        tracing::debug!(%reason, "connection closed");
        let (pending, waiters) = {
            let mut state = self.lock();
            if state.closed.is_none() {
                state.closed = Some(reason.clone());
            }
            state.outgoing.close_channel();
            (
                core::mem::take(&mut state.pending),
                core::mem::take(&mut state.credit_waiters),
            )
        };
        for (_, p) in pending {
            if let Some(tx) = p.tx {
                let _ = tx.send(Err(Error::Closed(reason.clone())));
            }
        }
        drop(waiters);
    }

    /// Handles one frame from the server. An error closes the connection.
    fn dispatch(&self, frame: Vec<u8>) -> core::result::Result<(), String> {
        let compression = self.lock().compression.clone();
        let mut encrypted_by = None;
        let opened = open_frame_with(
            frame,
            |session_id| {
                encrypted_by = Some(session_id);
                let state = self.lock();
                // A response may come after its session ended; the connection has others to serve.
                let of_pending = || {
                    let mut pending = state.pending.values().filter(|p| p.session_id == session_id);
                    pending.find_map(|p| p.session.as_ref())
                };
                state
                    .sessions
                    .get(&session_id)
                    .or_else(of_pending)
                    .and_then(|s| s.decryption.clone())
            },
            compression.as_deref(),
        )
        .map_err(|e| e.to_string())?;
        let messages = opened.messages().map_err(|e| e.to_string())?;
        for message in messages {
            self.dispatch_message(message, encrypted_by);
        }
        Ok(())
    }

    /// `encrypted_by` is the session whose key decrypted the message, if it was encrypted.
    fn dispatch_message(&self, message: &[u8], encrypted_by: Option<u64>) {
        let header = match message_header(message) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "undecodable response header");
                return;
            }
        };
        if header.message_id == UNSOLICITED_MESSAGE_ID {
            // This client asks for no oplocks or leases; servers may still send notifications.
            tracing::debug!(command = header.command, "ignoring unsolicited server message");
            return;
        }
        let interim = header.status == NtStatus::PENDING && header.is_async();
        let (pending, waiters) = {
            let mut state = self.lock();
            state.credits = state.credits.saturating_add(u32::from(header.credits));
            state.most_credits = state.most_credits.max(state.credits);
            state.send_detached();
            let pending = if interim {
                if let Some(pending) = state.pending.get_mut(&header.message_id) {
                    pending.async_id = Some(header.async_id);
                }
                None
            } else {
                state.pending.remove(&header.message_id)
            };
            (pending, core::mem::take(&mut state.credit_waiters))
        };
        for waiter in waiters {
            let _ = waiter.send(());
        }
        if interim {
            tracing::trace!(message_id = header.message_id, "interim response");
            return;
        }
        let Some(Pending {
            tx,
            command,
            session_id,
            session,
            tree_id,
            encrypt,
            unlock,
            ..
        }) = pending
        else {
            tracing::trace!(message_id = header.message_id, "response without a pending request");
            return;
        };
        let session = self.lock().sessions.get(&session_id).cloned().or(session);
        let encrypted = encrypted_by == Some(session_id);
        let result = verify_response(message, &header, session.as_deref(), encrypted)
            .map_err(Error::from)
            .and_then(|()| {
                if header.command != command as u16 {
                    return Err(Error::protocol(format!(
                        "the response to a {command:?} is for command 0x{:04X}",
                        header.command
                    )));
                }
                Message::decode_response(message)
                    .map(|m| Response {
                        header: m.header,
                        body: m.body,
                        raw: message.to_vec(),
                        encrypted,
                    })
                    .map_err(Error::from)
            });
        let unsent = match tx {
            Some(tx) => tx.send(result).err(),
            None => Some(result),
        };
        if let Some(Ok(abandoned)) = unsent {
            self.undo(&abandoned, session_id, tree_id, encrypt, unlock);
        }
    }
}

/// Ends the connection with its driver, however the driver ends: one dropped halfway must not leave requests
/// waiting for ever.
struct CloseOnDrop(Weak<Shared>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(shared) = self.0.upgrade() {
            shared.close(String::from("the connection's driver stopped"));
        }
    }
}

/// A handle to a connection; clones share it. The connection ends when its [`Driver`] ends, or when every
/// handle is dropped.
#[derive(Clone)]
pub struct Connection {
    shared: Arc<Shared>,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

/// The future that moves the bytes of a [`Connection`]: run it to completion next to the requests (spawn it on
/// any executor). It ends with the connection: an error when the stream fails, `Ok` when the server or
/// [`Connection::close`] ends it, or when every handle was dropped.
#[must_use = "the connection does nothing unless its driver runs"]
pub struct Driver {
    future: Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
}

impl core::fmt::Debug for Driver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Driver").finish_non_exhaustive()
    }
}

impl Future for Driver {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.future.as_mut().poll(cx)
    }
}

/// A driver for streams that are not `Send` (a browser WebSocket).
#[must_use = "the connection does nothing unless its driver runs"]
pub struct LocalDriver {
    future: Pin<Box<dyn Future<Output = io::Result<()>>>>,
}

impl core::fmt::Debug for LocalDriver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalDriver").finish_non_exhaustive()
    }
}

impl Future for LocalDriver {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.future.as_mut().poll(cx)
    }
}

/// Reads one Direct TCP frame ([MS-SMB2] 2.1) and returns its payload; `Ok(None)` at a clean end of stream.
pub async fn read_frame<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        let n = reader.read(&mut header[filled..]).await?;
        if n == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        filled += n;
    }
    let len = transport_frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Writes one Direct TCP frame.
pub async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_TRANSPORT_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SMB frame larger than 16 MiB",
        ));
    }
    // One write per frame: over a WebSocket, one message.
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

impl Connection {
    /// A connection over `stream` (Direct TCP framing: TCP to port 445, or a gateway's byte pipe), and the
    /// future to run for it.
    pub fn new<S>(stream: S) -> (Self, Driver)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (connection, future) = Self::make(stream);
        (
            connection,
            Driver {
                future: Box::pin(future),
            },
        )
    }

    /// [`Connection::new`] for a stream that is not `Send`, such as a browser WebSocket.
    pub fn new_local<S>(stream: S) -> (Self, LocalDriver)
    where
        S: AsyncRead + AsyncWrite + 'static,
    {
        let (connection, future) = Self::make(stream);
        (
            connection,
            LocalDriver {
                future: Box::pin(future),
            },
        )
    }

    fn make<S>(stream: S) -> (Self, impl Future<Output = io::Result<()>>)
    where
        S: AsyncRead + AsyncWrite + 'static,
    {
        let (tx, mut rx) = mpsc::unbounded();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                next_message_id: 0,
                credits: 1,
                most_credits: 1,
                large_mtu: false,
                compression: None,
                pending: HashMap::new(),
                sessions: HashMap::new(),
                ending: HashSet::new(),
                closed: None,
                credit_waiters: Vec::new(),
                detached: VecDeque::new(),
                outgoing: tx,
            }),
        });
        let weak: Weak<Shared> = Arc::downgrade(&shared);
        let ended = CloseOnDrop(Weak::clone(&weak));
        let driver = async move {
            let _ended = ended;
            let (mut reader, mut writer) = stream.split();
            let read = async {
                loop {
                    let frame = match read_frame(&mut reader).await {
                        Ok(Some(frame)) => frame,
                        Ok(None) => return Ok(String::from("the server closed the connection")),
                        Err(e) => return Err(e),
                    };
                    let Some(shared) = weak.upgrade() else {
                        return Ok(String::from("connection dropped"));
                    };
                    if let Err(reason) = shared.dispatch(frame) {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                    }
                }
            };
            let write = async {
                while let Some(outgoing) = rx.next().await {
                    match outgoing {
                        Outgoing::Frame(frame) => write_frame(&mut writer, &frame).await?,
                        Outgoing::Close => break,
                    }
                }
                let _ = writer.close().await;
                Ok::<_, io::Error>(String::from("connection closed by the client"))
            };
            let result = futures_util::future::select(pin!(read), pin!(write))
                .await
                .factor_first()
                .0;
            let reason = match &result {
                Ok(reason) => reason.clone(),
                Err(e) => format!("transport failed: {e}"),
            };
            if let Some(shared) = weak.upgrade() {
                shared.close(reason);
            }
            result.map(drop)
        };
        (Self { shared }, driver)
    }

    pub(crate) fn set_compression(&self, compression: Option<CompressionContext>) {
        self.shared.lock().compression = compression.map(Arc::new);
    }

    pub(crate) fn set_large_mtu(&self, enabled: bool) {
        self.shared.lock().large_mtu = enabled;
    }

    /// `true` once the connection is closed.
    pub fn is_closed(&self) -> bool {
        self.shared.lock().closed.is_some()
    }

    /// Ends the connection: the driver writes what is queued, closes the stream and completes.
    pub fn close(&self) {
        let _ = self.shared.lock().outgoing.unbounded_send(Outgoing::Close);
    }

    /// Ends the connection at once: its requests, those waiting and those to come, fail with `reason`.
    pub(crate) fn end(&self, reason: String) {
        self.close();
        self.shared.close(reason);
    }

    pub(crate) fn register_session(&self, session_id: u64, crypto: Arc<SessionCrypto>) {
        self.shared.lock().sessions.insert(session_id, crypto);
    }

    /// Tells that a LOGOFF is about to be sent: nothing more goes in the session.
    pub(crate) fn begin_logoff(&self, session_id: u64) {
        self.shared.lock().ending.insert(session_id);
    }

    /// Forgets a session that ended. The server may never answer what waits in it (a watch, a lock): that ends too.
    pub(crate) fn unregister_session(&self, session_id: u64) {
        let waiting: Vec<_> = {
            let mut state = self.shared.lock();
            state.sessions.remove(&session_id);
            state.ending.remove(&session_id);
            // They stay pending, with their keys, for the responses that may still come.
            state
                .pending
                .values_mut()
                .filter(|pending| pending.session_id == session_id)
                .filter_map(|pending| Some((pending.tx.take()?, pending.command)))
                .collect()
        };
        for (tx, command) in waiting {
            let status = NtStatus::USER_SESSION_DELETED;
            let _ = tx.send(Err(Error::Status { command, status }));
        }
    }

    /// The largest payload that the credits held allow in one request.
    pub(crate) fn affordable(&self) -> u32 {
        let credits = self.shared.lock().most_credits;
        credits.max(1).saturating_mul(CREDIT_UNIT as u32)
    }

    fn closed_error(&self) -> Error {
        Error::Closed(
            self.shared
                .lock()
                .closed
                .clone()
                .unwrap_or_else(|| String::from("connection dropped")),
        )
    }

    /// Sends a request and waits for its final response (interim `STATUS_PENDING` responses are skipped).
    pub(crate) async fn send(&self, request: Request<'_>) -> Result<Response> {
        self.send_inspect(request, |_| {}).await
    }

    /// Like [`Connection::send`]; `sent` sees the message exactly as written (before encryption), for the
    /// preauthentication integrity hash.
    pub(crate) async fn send_inspect(&self, request: Request<'_>, sent: impl FnOnce(&[u8])) -> Result<Response> {
        let encrypt = request.encrypt;
        let session_id = request.session_id;
        let tree_id = request.tree_id;
        let unlock = unlock(request.body);
        // What the caller closes is closed, also when the caller leaves before the request does.
        let mut closing = CloseAnyway {
            connection: self,
            request: is_closing(request.body.command()).then(|| Detached {
                body: request.body.clone(),
                session_id,
                tree_id,
                encrypt,
            }),
        };
        let written = self.write_request(request, sent, true).await;
        closing.request = None;
        let (message_id, rx) = written?;
        let mut guard = CancelOnDrop {
            connection: self,
            message_id,
            session_id,
            tree_id,
            encrypt,
            unlock,
            rx: rx.expect("a waited-for request has a receiver"),
            armed: true,
        };
        let result = (&mut guard.rx).await;
        guard.armed = false;
        let response = result.map_err(|_| self.closed_error())??;
        if encrypt && !response.encrypted {
            return Err(Error::protocol("the response to an encrypted request is not encrypted"));
        }
        Ok(response)
    }

    /// Sends a request whose response nobody waits for (the CLOSE of a dropped handle).
    pub(crate) fn send_detached(&self, request: Request<'_>) {
        self.shared.detach(Detached {
            body: request.body.clone(),
            session_id: request.session_id,
            tree_id: request.tree_id,
            encrypt: request.encrypt,
        });
    }

    async fn write_request(
        &self,
        request: Request<'_>,
        sent: impl FnOnce(&[u8]),
        wait: bool,
    ) -> Result<(u64, Option<oneshot::Receiver<Result<Response>>>)> {
        loop {
            let waiter = {
                let mut state = self.shared.lock();
                if let Some(reason) = &state.closed {
                    return Err(Error::Closed(reason.clone()));
                }
                let charge = if state.large_mtu {
                    u16::try_from(request.payload_size.saturating_sub(1) / CREDIT_UNIT + 1).unwrap_or(u16::MAX)
                } else {
                    1
                };
                if state.credits >= u32::from(charge) {
                    return Self::encode_locked(&mut state, request, charge, sent, wait);
                }
                // No response is coming to grant more credits: the interim one of a request that waits did, and its
                // final one grants none ([MS-SMB2] 3.3.4.2).
                if state.pending.is_empty()
                    || (state.credits > 0 && state.pending.values().all(|pending| pending.async_id.is_some()))
                {
                    state.most_credits = state.credits;
                    return Err(Error::Credits {
                        granted: state.credits,
                        needed: charge,
                    });
                }
                let (tx, rx) = oneshot::channel();
                state.credit_waiters.push(tx);
                rx
            };
            // Woken by the next response (or the end of the connection).
            let _ = waiter.await;
        }
    }

    /// Assigns the message id, seals and queues the request, all under the state lock so that requests leave
    /// in message id order.
    fn encode_locked(
        state: &mut State,
        request: Request<'_>,
        charge: u16,
        sent: impl FnOnce(&[u8]),
        wait: bool,
    ) -> Result<(u64, Option<oneshot::Receiver<Result<Response>>>)> {
        let command = request.body.command();
        if !state.accepts(request.session_id, command) {
            let status = NtStatus::USER_SESSION_DELETED;
            return Err(Error::Status { command, status });
        }
        let message_id = state.next_message_id;
        let wanted = u32::from(charge) + TARGET_CREDITS.saturating_sub(state.credits).max(EXTRA_CREDITS);
        let mut header = Header::new(request.body.command());
        header.message_id = message_id;
        header.credit_charge = if state.large_mtu { charge } else { 0 };
        header.credits = u16::try_from(wanted).unwrap_or(u16::MAX);
        header.session_id = request.session_id;
        header.tree_id = request.tree_id;
        header.flags |= request.flags;
        let registered = state.sessions.get(&request.session_id).cloned();
        let crypto = request.crypto.or(registered.as_deref());
        let compression = if request.compress {
            state.compression.as_deref()
        } else {
            None
        };
        let sealed = seal_request_with(header, request.body, crypto, request.encrypt, compression)?;
        sent(&sealed.message);
        tracing::trace!(
            command = ?request.body.command(),
            message_id,
            len = sealed.message.len(),
            encrypted = request.encrypt,
            "send"
        );
        let frame = sealed.into_frame();
        if frame.len() > MAX_TRANSPORT_FRAME {
            return Err(Error::InvalidInput(String::from("SMB frame larger than 16 MiB")));
        }
        state
            .outgoing
            .unbounded_send(Outgoing::Frame(frame))
            .map_err(|_| Error::Closed(String::from("the connection's driver is not running")))?;
        state.credits -= u32::from(charge);
        state.next_message_id += u64::from(charge);
        let (tx, rx) = if wait {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        state.pending.insert(
            message_id,
            Pending {
                tx,
                command: request.body.command(),
                async_id: None,
                session_id: request.session_id,
                session: registered,
                tree_id: request.tree_id,
                encrypt: request.encrypt,
                unlock: unlock(request.body),
            },
        );
        Ok((message_id, rx))
    }

    /// Queues SMB2 CANCEL for an outstanding request ([MS-SMB2] 3.2.4.24): with the `AsyncId` of its interim
    /// response when there was one, else with its `MessageId`. CANCEL consumes no credit and gets no response.
    fn cancel(&self, message_id: u64, session_id: u64, encrypt: bool) {
        let mut state = self.shared.lock();
        if state.closed.is_some() {
            return;
        }
        let Some(pending) = state.pending.get_mut(&message_id) else {
            // Already answered.
            return;
        };
        // Its response, if it comes, is no longer awaited.
        pending.tx = None;
        let (async_id, command) = (pending.async_id, pending.command);
        if is_closing(command) || !state.accepts(session_id, command) {
            // It is to be done all the same, or it ended with its session.
            return;
        }
        let mut header = Header::new(Command::Cancel);
        header.session_id = session_id;
        header.message_id = message_id;
        if let Some(async_id) = async_id {
            header.flags |= HeaderFlags::ASYNC_COMMAND;
            header.async_id = async_id;
        }
        let session = state.sessions.get(&session_id).cloned();
        let encrypt = encrypt && session.as_ref().is_some_and(|s| s.encryption.is_some());
        match seal_request_with(header, &RequestBody::Cancel, session.as_deref(), encrypt, None) {
            Ok(sealed) => {
                tracing::debug!(message_id, ?async_id, "cancel");
                let _ = state.outgoing.unbounded_send(Outgoing::Frame(sealed.into_frame()));
            }
            Err(error) => tracing::debug!(%error, "cancel failed"),
        }
    }
}

/// Whether a request gives up something that the server keeps otherwise.
fn is_closing(command: Command) -> bool {
    matches!(command, Command::Close | Command::TreeDisconnect | Command::Logoff)
}

/// Sends a request that closes something when its caller leaves before it is written.
struct CloseAnyway<'a> {
    connection: &'a Connection,
    request: Option<Detached>,
}

impl Drop for CloseAnyway<'_> {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            self.connection.shared.detach(request);
        }
    }
}

/// Cancels a request whose response is no longer awaited, or undoes it when the response just came.
struct CancelOnDrop<'a> {
    connection: &'a Connection,
    message_id: u64,
    session_id: u64,
    tree_id: u32,
    encrypt: bool,
    unlock: Option<RequestBody>,
    rx: oneshot::Receiver<Result<Response>>,
    armed: bool,
}

impl Drop for CancelOnDrop<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.rx.close();
        if let Ok(Some(answer)) = self.rx.try_recv() {
            if let Ok(response) = answer {
                self.connection.shared.undo(
                    &response,
                    self.session_id,
                    self.tree_id,
                    self.encrypt,
                    self.unlock.take(),
                );
            }
        } else {
            self.connection.cancel(self.message_id, self.session_id, self.encrypt);
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt as _;
    use futures_util::io::Cursor;
    use ironsmb_pdu::{
        CreateRequest, CreateResponse, FileId, IoctlResponse, LockElement, LockFlags, LockRequest, Message,
    };

    use super::*;

    /// The server may have opened the file before the CANCEL of a dropped CREATE reached it: nobody knows the
    /// handle, which would keep the file open as long as the session lives.
    #[test]
    fn the_handle_of_an_abandoned_create_is_closed() {
        let (connection, _driver) = Connection::new(Cursor::new(Vec::new()));
        let body = RequestBody::Create(CreateRequest::default());
        let request = Request {
            tree_id: 5,
            ..Request::new(&body)
        };
        assert!(connection.send(request).now_or_never().is_none());
        let mut header = Header::new(Command::Create);
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.credits = 10;
        let opened = ResponseBody::Create(CreateResponse {
            file_id: FileId {
                persistent: 3,
                volatile: 4,
            },
            ..CreateResponse::default()
        });
        let frame = Message::response(header, opened).encode().expect("encode");
        connection.shared.dispatch(frame).expect("dispatch");
        let state = connection.shared.lock();
        let undoing: Vec<_> = state.pending.iter().map(|(id, p)| (*id, p.tree_id)).collect();
        assert_eq!(undoing, [(1, 5)], "a CLOSE on the tree of the CREATE");
    }

    /// A server that answers with another command has not done what it was asked.
    #[test]
    fn a_response_to_another_command_is_refused() {
        let (connection, _driver) = Connection::new(Cursor::new(Vec::new()));
        let body = RequestBody::Flush(ironsmb_pdu::FlushRequest {
            file_id: FileId::default(),
        });
        let mut sending = Box::pin(connection.send(Request::new(&body)));
        assert!((&mut sending).now_or_never().is_none());
        let mut header = Header::new(Command::Echo);
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        let echo = Message::response(header, ResponseBody::Echo).encode().expect("encode");
        connection.shared.dispatch(echo).expect("dispatch");
        let result = sending.now_or_never().expect("answered");
        assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
    }

    /// The CLOSE of a file dropped, or of a caller that leaves, while there are no credits goes with the next ones.
    #[test]
    fn a_closing_without_credits_is_sent_later() {
        for dropped in [true, false] {
            let (connection, _driver) = Connection::new(Cursor::new(Vec::new()));
            let mut waiting = Box::pin(connection.send(Request::new(&RequestBody::Echo)));
            assert!((&mut waiting).now_or_never().is_none());
            assert_eq!(connection.shared.lock().credits, 0);
            let body = RequestBody::Close(CloseRequest {
                flags: CloseFlags::empty(),
                file_id: FileId::default(),
            });
            let request = Request {
                tree_id: 5,
                ..Request::new(&body)
            };
            if dropped {
                connection.send_detached(request);
            } else {
                assert!(connection.send(request).now_or_never().is_none());
            }
            let mut header = Header::new(Command::Echo);
            header.flags |= HeaderFlags::SERVER_TO_REDIR;
            header.credits = 10;
            let echo = Message::response(header, ResponseBody::Echo).encode().expect("encode");
            connection.shared.dispatch(echo).expect("dispatch");
            let state = connection.shared.lock();
            let sent: Vec<_> = state.pending.values().map(|p| (p.command, p.tree_id)).collect();
            assert_eq!(sent, [(Command::Close, 5)], "dropped: {dropped}");
        }
    }

    /// The same for a lock granted before its CANCEL came.
    #[test]
    fn an_abandoned_lock_is_given_back() {
        let mut header = Header::new(Command::Lock);
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.credits = 10;
        let granted = Message::response(header, ResponseBody::Lock).encode().expect("encode");
        for (flags, undone) in [(LockFlags::EXCLUSIVE_LOCK, 1), (LockFlags::UNLOCK, 0)] {
            let (connection, _driver) = Connection::new(Cursor::new(Vec::new()));
            let body = RequestBody::Lock(LockRequest {
                locks: vec![LockElement {
                    offset: 10,
                    length: 20,
                    flags,
                }],
                ..LockRequest::default()
            });
            let request = Request {
                tree_id: 5,
                ..Request::new(&body)
            };
            assert!(connection.send(request).now_or_never().is_none());
            connection.shared.dispatch(granted.clone()).expect("dispatch");
            assert_eq!(connection.shared.lock().pending.len(), undone);
        }
    }

    /// Some failures of an IOCTL carry an IOCTL body ([MS-SMB2] 3.3.4.4), such as a refused server-side copy.
    #[test]
    fn an_error_status_is_an_error_whatever_the_body() {
        let mut header = Header::new(Command::Ioctl);
        header.status = NtStatus::INVALID_PARAMETER;
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        let body = ResponseBody::Ioctl(IoctlResponse::default());
        let raw = Message::response(header, body).encode().expect("encode");
        let message = Message::decode_response(&raw).expect("decode");
        let response = Response {
            header: message.header,
            body: message.body,
            raw,
            encrypted: false,
        };
        assert!(matches!(response.body, ResponseBody::Ioctl(_)));
        assert!(matches!(
            response.check(Command::Ioctl),
            Err(Error::Status {
                status: NtStatus::INVALID_PARAMETER,
                ..
            })
        ));
    }
}
