//! A multiplexed SMB2 connection: requests from many tasks share one transport, responses are matched by
//! message id ([MS-SMB2] 3.2.4.1, 3.2.5.1).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use ironsmb_connector::codec::{open_frame_with, seal_request_with, verify_response};
use ironsmb_core::ReadCursor;
use ironsmb_pdu::compression::CompressionContext;
use ironsmb_pdu::fscc::OplockLevel;
use ironsmb_pdu::oplock::{LeaseBreakAck, OplockBreak, OplockBreakRequest, OplockBreakResponse};
use ironsmb_pdu::{
    CloseFlags, CloseRequest, Command, FileId, Header, HeaderFlags, MAX_TRANSPORT_FRAME, Message, NtStatus,
    RequestBody, ResponseBody, UNSOLICITED_MESSAGE_ID,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::sync::{Notify, OwnedMutexGuard, RwLockReadGuard, broadcast, oneshot};
use tokio::task::JoinHandle;

use crate::oplock::{Break, Caching, OpenRecord};
use crate::transport::{read_frame, write_frame};
use crate::{Error, Result};

/// Size of one credit's worth of payload ([MS-SMB2] 3.1.5.2).
const CREDIT_UNIT: usize = 65536;
/// Credits asked for on top of what each request consumes.
const EXTRA_CREDITS: u32 = 8;
/// Credit balance the client asks for: enough for a few pipelined 8 MiB requests.
const TARGET_CREDITS: u32 = 512;
/// Break events kept for slow subscribers.
const BREAK_CHANNEL_CAPACITY: usize = 256;
/// Breaks kept for opens whose CREATE response is still on its way.
const MAX_EARLY_BREAKS: usize = 32;
/// Break acknowledgments that may wait for their answers, on top of one for each open that has something to break.
const EXTRA_BREAK_ACKS: usize = 64;
const EARLY_BREAK_LIFETIME: Duration = Duration::from_secs(2);

/// Keys of a session, shared with the reader task.
pub(crate) use ironsmb_connector::codec::SessionCrypto;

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
    /// Borrowed when the caller may send the request again (after reauthenticating).
    pub(crate) body: Cow<'a, RequestBody>,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) session: Option<&'a SessionCrypto>,
    pub(crate) encrypt: bool,
    /// Largest of the request payload and the expected response payload, for the credit charge.
    pub(crate) payload_size: usize,
    /// Extra header flags (`SMB2_FLAGS_DFS_OPERATIONS`).
    pub(crate) flags: HeaderFlags,
    /// Compress the request when the connection negotiated compression (a WRITE on a compressing tree).
    pub(crate) compress: bool,
    /// `Session.ChannelSequence`, for the header (SMB 3.x, [MS-SMB2] 3.2.4.1.2). Read when the request is written: it
    /// may wait long for its turn or for credits, and the server refuses an older one than it has seen.
    pub(crate) channel_sequence: Option<&'a AtomicU16>,
    /// Held until the request is written: no reauthentication starts meanwhile. Not until the response, which may
    /// take for ever (a lock, a change notification).
    pub(crate) gate: Option<RwLockReadGuard<'a, ()>>,
    /// The request may wait for something else than the server (a lock, a change, a pipe): it has no timeout. The
    /// server's interim response, which says that it has the request and that this one waits, notifies this.
    pub(crate) waits: Option<Arc<Notify>>,
}

impl Request<'_> {
    pub(crate) fn new(body: RequestBody) -> Self {
        Self {
            body: Cow::Owned(body),
            session_id: 0,
            tree_id: 0,
            session: None,
            encrypt: false,
            payload_size: 0,
            flags: HeaderFlags::empty(),
            compress: false,
            channel_sequence: None,
            gate: None,
            waits: None,
        }
    }
}

/// The time a request has left, which starts again when an earlier one is answered: on a slow link, those ahead of
/// it take their time, but a request that the server forgot ends however busy the connection is.
struct Deadline {
    timeout: Duration,
    at: Instant,
    /// `None` until its turn comes.
    message_id: Option<u64>,
}

impl Deadline {
    fn new(timeout: Duration) -> Self {
        let mut deadline = Self {
            timeout,
            at: Instant::now(),
            message_id: None,
        };
        deadline.restart();
        deadline
    }

    fn restart(&mut self) {
        /// Farther than any connection lives, for a timeout that no clock can hold.
        const FAR: Duration = Duration::from_secs(365 * 24 * 60 * 60);
        let now = Instant::now();
        self.at = now.checked_add(self.timeout).unwrap_or_else(|| now + FAR);
    }

    fn after_answer(&mut self, message_id: u64) {
        if self.message_id.is_none_or(|own| message_id < own) {
            self.restart();
        }
    }
}

type Writer = Box<dyn AsyncWrite + Send + Unpin>;

struct Pending {
    /// `None` once the session ended, which the caller was told.
    tx: Option<oneshot::Sender<Result<Response>>>,
    command: Command,
    /// `AsyncId` from an interim response, which a CANCEL must use.
    async_id: Option<u64>,
    /// Told about the interim response ([`Request::waits`]).
    accepted: Option<Arc<Notify>>,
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

/// The request that undoes what an abandoned one did: its caller left before the response came, and nobody else
/// knows the handle, the tree or the locks it made.
struct Undo {
    body: RequestBody,
    session_id: u64,
    tree_id: u32,
    encrypt: bool,
}

impl Undo {
    fn of(
        response: &Response,
        session_id: u64,
        tree_id: u32,
        encrypt: bool,
        unlock: Option<RequestBody>,
    ) -> Option<Self> {
        if !response.header.status.is_success() {
            return None;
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
            ResponseBody::Lock => (unlock?, tree_id),
            _ => return None,
        };
        Some(Self {
            body,
            session_id,
            tree_id,
            encrypt,
        })
    }
}

/// What a frame from the server leaves the connection to do.
#[derive(Default)]
struct Dispatched {
    breaks: Vec<OplockBreakResponse>,
    undo: Vec<Undo>,
}

struct State {
    next_message_id: u64,
    credits: u32,
    /// The most credits held at once, since they were last too few for a request.
    most_credits: u32,
    pending: HashMap<u64, Pending>,
    sessions: HashMap<u64, Arc<SessionCrypto>>,
    /// The sessions being logged off.
    ending: HashSet<u64>,
    /// The sessions that go on without this connection.
    moved: HashSet<u64>,
    closed: Option<String>,
    /// CANCELs of dropped requests, written before the next request.
    cancels: Vec<QueuedCancel>,
    /// Those of the requests under way, by a number of their own.
    deadlines: HashMap<u64, Deadline>,
    next_deadline: u64,
}

impl State {
    /// Whether a request may still go in a session. After its logoff, or its failed reauthentication, a server ends
    /// the connection, which has other sessions to serve, with an encrypted message for a session it does not know.
    fn accepts(&self, session_id: u64, command: Command) -> bool {
        session_id == 0
            || matches!(command, Command::SessionSetup | Command::Logoff)
            || (self.sessions.contains_key(&session_id) && !self.ending.contains(&session_id))
    }
}

/// The opens that hold an oplock or a lease, and their break events. The channels of a session share it: a
/// server may send a break on any of them.
#[derive(Debug)]
pub(crate) struct BreakRegistry {
    state: Mutex<BreakState>,
    events: broadcast::Sender<Break>,
}

#[derive(Debug, Default)]
struct BreakState {
    opens: HashMap<FileId, Weak<OpenRecord>>,
    /// Breaks for opens not registered yet: their CREATE response may still be on its way to its caller.
    early_breaks: VecDeque<EarlyBreak>,
    /// The position of the last one kept.
    last_early_break: u64,
}

#[derive(Debug)]
struct EarlyBreak {
    position: u64,
    received: Instant,
    notice: OplockBreakResponse,
}

impl EarlyBreak {
    fn is_for(&self, record: &OpenRecord) -> bool {
        match &self.notice {
            OplockBreakResponse::Oplock(notification) => notification.file_id == record.file_id,
            OplockBreakResponse::LeaseNotification(notification) => record.lease_key() == Some(notification.lease_key),
            OplockBreakResponse::Lease(_) => false,
        }
    }
}

impl BreakRegistry {
    fn new() -> Self {
        Self {
            state: Mutex::new(BreakState::default()),
            events: broadcast::channel(BREAK_CHANNEL_CAPACITY).0,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BreakState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug, Clone, Copy)]
struct QueuedCancel {
    message_id: u64,
    session_id: u64,
    encrypt: bool,
}

pub(crate) struct Inner {
    writer: Arc<tokio::sync::Mutex<Writer>>,
    state: Mutex<State>,
    credits_available: Notify,
    reader: Mutex<Option<JoinHandle<()>>>,
    large_mtu: std::sync::atomic::AtomicBool,
    /// What NEGOTIATE agreed on for compression.
    compression: Mutex<Option<Arc<CompressionContext>>>,
    request_timeout: Mutex<Option<Duration>>,
    breaks: Mutex<Arc<BreakRegistry>>,
    /// The break acknowledgments without an answer.
    break_acks: AtomicUsize,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.get_mut().unwrap_or_else(PoisonError::into_inner).take() {
            reader.abort();
        }
    }
}

/// Handle to a connection; clones share it.
#[derive(Clone)]
pub(crate) struct Connection {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Starts the reader task on `stream`.
    pub(crate) fn start<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (reader, writer): (ReadHalf<S>, WriteHalf<S>) = tokio::io::split(stream);
        let inner = Arc::new(Inner {
            writer: Arc::new(tokio::sync::Mutex::new(Box::new(writer))),
            state: Mutex::new(State {
                next_message_id: 0,
                credits: 1,
                most_credits: 1,
                pending: HashMap::new(),
                sessions: HashMap::new(),
                ending: HashSet::new(),
                moved: HashSet::new(),
                closed: None,
                cancels: Vec::new(),
                deadlines: HashMap::new(),
                next_deadline: 0,
            }),
            credits_available: Notify::new(),
            reader: Mutex::new(None),
            large_mtu: std::sync::atomic::AtomicBool::new(false),
            compression: Mutex::new(None),
            request_timeout: Mutex::new(None),
            breaks: Mutex::new(Arc::new(BreakRegistry::new())),
            break_acks: AtomicUsize::new(0),
        });
        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            let mut reader = reader;
            let error = loop {
                let frame = match read_frame(&mut reader).await {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break String::from("the server closed the connection"),
                    Err(e) => break format!("read failed: {e}"),
                };
                let Some(inner) = weak.upgrade() else { return };
                match inner.dispatch(frame) {
                    Ok(dispatched) => {
                        let connection = Self { inner };
                        for notice in dispatched.breaks {
                            connection.handle_break(notice);
                        }
                        for undo in dispatched.undo {
                            connection.undo(undo);
                        }
                    }
                    Err(e) => break e,
                }
            };
            if let Some(inner) = weak.upgrade() {
                inner.close(error);
            }
        });
        *inner.reader.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
        Self { inner }
    }

    pub(crate) fn set_large_mtu(&self, enabled: bool) {
        self.inner.large_mtu.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn set_compression(&self, compression: Option<CompressionContext>) {
        *self.inner.compression.lock().unwrap_or_else(PoisonError::into_inner) = compression.map(Arc::new);
    }

    /// The largest payload that the credits held allow in one request.
    pub(crate) fn affordable(&self) -> u32 {
        let credits = self.inner.lock_state().most_credits;
        credits.max(1).saturating_mul(CREDIT_UNIT as u32)
    }

    pub(crate) fn request_timeout(&self) -> Option<Duration> {
        *self
            .inner
            .request_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_request_timeout(&self, timeout: Option<Duration>) {
        *self
            .inner
            .request_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = timeout;
    }

    fn registry(&self) -> Arc<BreakRegistry> {
        Arc::clone(&self.inner.breaks.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Makes this connection, a new channel of a session, share the opens and break events of `other`.
    pub(crate) fn share_breaks_with(&self, other: &Connection) {
        *self.inner.breaks.lock().unwrap_or_else(PoisonError::into_inner) = other.registry();
    }

    pub(crate) fn subscribe_breaks(&self) -> broadcast::Receiver<Break> {
        self.registry().events.subscribe()
    }

    /// Where the breaks are, for [`Connection::register_open`]: to take before the CREATE is sent.
    pub(crate) fn break_position(&self) -> u64 {
        self.registry().lock().last_early_break
    }

    /// Registers an open that holds an oplock or a lease, to process its breaks. `since` is the
    /// [`Connection::break_position`] before its CREATE: an earlier break is one of another open, closed since, that
    /// had the same lease key or the same id.
    pub(crate) fn register_open(&self, record: &Arc<OpenRecord>, since: u64) {
        let early = {
            let registry = self.registry();
            let mut state = registry.lock();
            state.opens.retain(|_, open| open.strong_count() > 0);
            // The opens of one lease share its state, and the freshest one counts ([MS-SMB2] 3.2.5.7.5).
            if let granted @ Caching::Lease { key, epoch, .. } = record.caching() {
                for other in state.opens.values().filter_map(Weak::upgrade) {
                    match other.caching() {
                        current @ Caching::Lease {
                            key: other_key,
                            epoch: other_epoch,
                            ..
                        } if other_key == key => {
                            if newer_epoch(other_epoch, epoch) {
                                record.set_caching(current);
                            } else {
                                other.set_caching(granted);
                            }
                        }
                        _ => {}
                    }
                }
            }
            state.opens.insert(record.file_id, Arc::downgrade(record));
            let (early, others): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut state.early_breaks)
                .into_iter()
                .partition(|kept| kept.is_for(record));
            state.early_breaks = others;
            early
        };
        for kept in early {
            if kept.position > since {
                self.handle_break(kept.notice);
            }
        }
    }

    /// Forgets a closed open. The server may have given its id to another one already, which stays.
    pub(crate) fn unregister_open(&self, record: &Arc<OpenRecord>) {
        let registry = self.registry();
        let mut state = registry.lock();
        let registered = state.opens.get(&record.file_id);
        if registered.is_some_and(|open| core::ptr::eq(open.as_ptr(), Arc::as_ptr(record))) {
            state.opens.remove(&record.file_id);
        }
    }

    /// Ends the connection: its requests, those waiting and those to come, fail with `reason`.
    pub(crate) fn end(&self, reason: String) {
        self.inner.close(reason);
        let reader = self.inner.reader.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(reader) = reader {
            reader.abort();
        }
        // A write that a silent server holds up must not hold up the caller too.
        let writer = Arc::clone(&self.inner.writer);
        tokio::spawn(async move {
            if let Err(error) = tokio::io::AsyncWriteExt::shutdown(&mut **writer.lock().await).await {
                tracing::debug!(%error, "closing the transport failed");
            }
        });
    }

    /// Processes a break notification ([MS-SMB2] 3.2.5.19.1, 3.2.5.19.2).
    fn handle_break(&self, notice: OplockBreakResponse) {
        match notice {
            OplockBreakResponse::Oplock(notification) => {
                let record = self
                    .registry()
                    .lock()
                    .opens
                    .get(&notification.file_id)
                    .and_then(Weak::upgrade);
                let Some(record) = record else {
                    self.keep_early_break(notice);
                    return;
                };
                let old = record.caching();
                let level = notification.oplock_level;
                record.set_caching(if level == OplockLevel::NONE {
                    Caching::None
                } else {
                    Caching::Oplock(level)
                });
                tracing::debug!(file_id = ?notification.file_id, ?old, ?level, "oplock break");
                let _ = self.registry().events.send(Break::Oplock {
                    file_id: notification.file_id,
                    new_level: level,
                });
                // A break from level II needs no acknowledgment.
                if matches!(old, Caching::Oplock(OplockLevel::EXCLUSIVE | OplockLevel::BATCH)) {
                    let ack = OplockBreakRequest::Oplock(OplockBreak {
                        oplock_level: level,
                        file_id: notification.file_id,
                    });
                    self.send_break_ack(ack, record);
                }
            }
            OplockBreakResponse::LeaseNotification(notification) => {
                let records: Vec<Arc<OpenRecord>> = self
                    .registry()
                    .lock()
                    .opens
                    .values()
                    .filter_map(Weak::upgrade)
                    .filter(|r| r.lease_key() == Some(notification.lease_key))
                    .collect();
                let Some(first) = records.first().cloned() else {
                    // No open uses the lease (any more): closing them was the acknowledgment.
                    self.keep_early_break(notice);
                    return;
                };
                // 3.2.5.19.2: with epochs (SMB 3.x; they are zero before), a notification that comes late changes nothing.
                let stale = match first.caching() {
                    Caching::Lease { epoch, .. } => {
                        (epoch, notification.new_epoch) != (0, 0) && !newer_epoch(notification.new_epoch, epoch)
                    }
                    _ => false,
                };
                if stale {
                    tracing::debug!(epoch = notification.new_epoch, "late lease break");
                    if notification.ack_required {
                        let ack = OplockBreakRequest::Lease(LeaseBreakAck {
                            lease_key: notification.lease_key,
                            state: first.caching().lease_state(),
                        });
                        self.send_break_ack(ack, first);
                    }
                    return;
                }
                for record in &records {
                    record.set_caching(Caching::Lease {
                        key: notification.lease_key,
                        state: notification.new_state,
                        epoch: notification.new_epoch,
                    });
                }
                tracing::debug!(
                    current = ?notification.current_state,
                    new = ?notification.new_state,
                    ack_required = notification.ack_required,
                    "lease break"
                );
                let _ = self.registry().events.send(Break::Lease {
                    key: notification.lease_key,
                    current: notification.current_state,
                    new: notification.new_state,
                });
                if notification.ack_required {
                    let ack = OplockBreakRequest::Lease(LeaseBreakAck {
                        lease_key: notification.lease_key,
                        state: notification.new_state,
                    });
                    self.send_break_ack(ack, first);
                }
            }
            OplockBreakResponse::Lease(_) => {
                tracing::debug!("lease break response without a request");
            }
        }
    }

    fn keep_early_break(&self, notice: OplockBreakResponse) {
        let registry = self.registry();
        let mut state = registry.lock();
        let now = Instant::now();
        state
            .early_breaks
            .retain(|kept| now.duration_since(kept.received) < EARLY_BREAK_LIFETIME);
        if state.early_breaks.len() >= MAX_EARLY_BREAKS {
            state.early_breaks.pop_front();
        }
        state.last_early_break += 1;
        let position = state.last_early_break;
        state.early_breaks.push_back(EarlyBreak {
            position,
            received: now,
            notice,
        });
    }

    /// Sends an OPLOCK_BREAK acknowledgment on the open's session and tree ([MS-SMB2] 3.2.4.25 and 3.2.4.26).
    fn send_break_ack(&self, ack: OplockBreakRequest, record: Arc<OpenRecord>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // A server that breaks the same lease again and again, and answers none of the acknowledgments.
        let limit = self.registry().lock().opens.len() + EXTRA_BREAK_ACKS;
        if self.inner.break_acks.fetch_add(1, Ordering::Relaxed) >= limit {
            self.end("the server leaves too many break acknowledgments unanswered".to_owned());
            return;
        }
        let connection = self.clone();
        runtime.spawn(async move {
            let session = connection.inner.lock_state().sessions.get(&record.session_id).cloned();
            let request = Request {
                session_id: record.session_id,
                tree_id: record.tree_id,
                session: session.as_deref(),
                encrypt: record.encrypt,
                ..Request::new(RequestBody::OplockBreak(ack))
            };
            match connection.send(request).await {
                Ok(response) if response.header.status == NtStatus::SUCCESS => {}
                Ok(response) => {
                    // 3.2.5.19.3 and 3.2.5.19.4: the oplock or lease is gone.
                    tracing::debug!(status = %response.header.status, "break acknowledgment refused");
                    record.set_caching(Caching::None);
                }
                Err(error) => tracing::debug!(%error, "break acknowledgment failed"),
            }
            connection.inner.break_acks.fetch_sub(1, Ordering::Relaxed);
        });
    }

    /// Closes the handle, or disconnects the tree, that an abandoned request left on the server.
    fn undo(&self, undo: Undo) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let connection = self.clone();
        runtime.spawn(async move {
            let session = connection.inner.lock_state().sessions.get(&undo.session_id).cloned();
            let request = Request {
                session_id: undo.session_id,
                tree_id: undo.tree_id,
                session: session.as_deref(),
                encrypt: undo.encrypt,
                ..Request::new(undo.body)
            };
            if let Err(error) = connection.send(request).await {
                tracing::debug!(%error, "undoing an abandoned request failed");
            }
        });
    }

    /// `true` once the connection is closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.lock_state().closed.is_some()
    }

    pub(crate) fn register_session(&self, session_id: u64, crypto: Arc<SessionCrypto>) {
        let mut state = self.inner.lock_state();
        state.sessions.insert(session_id, crypto);
        state.moved.remove(&session_id);
    }

    /// Tells that a LOGOFF is about to be sent: nothing more goes in the session.
    pub(crate) fn begin_logoff(&self, session_id: u64) {
        self.inner.lock_state().ending.insert(session_id);
    }

    /// Forgets a session that ended. The server may never answer what waits in it (a watch, a lock): that ends too.
    pub(crate) fn unregister_session(&self, session_id: u64) {
        self.forget_session(session_id, false);
    }

    /// Forgets a session that goes on over other connections: its requests here fail as if this one was lost.
    pub(crate) fn leave_session(&self, session_id: u64) {
        self.forget_session(session_id, true);
    }

    fn forget_session(&self, session_id: u64, goes_on: bool) {
        let waiting: Vec<_> = {
            let mut state = self.inner.lock_state();
            state.sessions.remove(&session_id);
            state.ending.remove(&session_id);
            if goes_on {
                state.moved.insert(session_id);
            }
            // They stay pending, with their keys, for the responses that may still come.
            state
                .pending
                .values_mut()
                .filter(|pending| pending.session_id == session_id)
                .filter_map(|pending| Some((pending.tx.take()?, pending.command)))
                .collect()
        };
        for (tx, command) in waiting {
            let _ = tx.send(Err(if goes_on {
                moved()
            } else {
                let status = NtStatus::USER_SESSION_DELETED;
                Error::Status { command, status }
            }));
        }
    }

    /// Sends a request and waits for its final response (interim `STATUS_PENDING` responses are skipped).
    pub(crate) async fn send(&self, request: Request<'_>) -> Result<Response> {
        self.send_inspect(request, |_| {}).await
    }

    /// Like [`Connection::send`]; `sent` sees the message exactly as written (before encryption), for the
    /// preauthentication integrity hash.
    pub(crate) async fn send_inspect(&self, request: Request<'_>, sent: impl FnOnce(&[u8])) -> Result<Response> {
        let Some(timeout) = self.request_timeout().filter(|_| request.waits.is_none()) else {
            return self.exchange(request, None, sent).await;
        };
        let deadline = DeadlineGuard::new(&self.inner, timeout);
        // The timeout covers the writing too: a server that stops reading holds up the write, and the requests
        // waiting behind it.
        tokio::select! {
            biased;
            result = self.exchange(request, Some(deadline.id), sent) => result,
            () = deadline.passed() => Err(Error::Timeout),
        }
    }

    async fn exchange(
        &self,
        mut request: Request<'_>,
        deadline: Option<u64>,
        sent: impl FnOnce(&[u8]),
    ) -> Result<Response> {
        let encrypt = request.encrypt;
        let gate = request.gate.take();
        let mut guard = self.write_request(request, deadline, sent).await?;
        drop(gate);
        let result = (&mut guard.rx).await;
        guard.armed = false;
        let response = result.map_err(|_| Error::Closed(self.inner.closed_reason()))??;
        if encrypt && !response.encrypted {
            return Err(Error::protocol("the response to an encrypted request is not encrypted"));
        }
        Ok(response)
    }

    async fn write_request(
        &self,
        request: Request<'_>,
        deadline: Option<u64>,
        sent: impl FnOnce(&[u8]),
    ) -> Result<CancelOnDrop> {
        let large_mtu = self.inner.large_mtu.load(Ordering::Relaxed);
        let charge = if large_mtu {
            u16::try_from(request.payload_size.saturating_sub(1) / CREDIT_UNIT + 1).unwrap_or(u16::MAX)
        } else {
            1
        };

        // The writer lock keeps requests in message id order; tokio's mutex is fair.
        let mut writer = Arc::clone(&self.inner.writer).lock_owned().await;
        let (mut guard, credit_request) = loop {
            let notified = self.inner.credits_available.notified();
            // CANCELs cost no credit, and may be what gives some back: they do not wait for credits.
            writer = self.write_frames(writer, self.cancel_frames()?).await?;
            {
                let mut state = self.inner.lock_state();
                if let Some(reason) = &state.closed {
                    return Err(Error::Closed(reason.clone()));
                }
                let command = request.body.command();
                if !state.accepts(request.session_id, command) {
                    if state.moved.contains(&request.session_id) {
                        return Err(moved());
                    }
                    let status = NtStatus::USER_SESSION_DELETED;
                    return Err(Error::Status { command, status });
                }
                if state.credits >= u32::from(charge) {
                    state.credits -= u32::from(charge);
                    let message_id = state.next_message_id;
                    state.next_message_id += u64::from(charge);
                    if let Some(deadline) = deadline.and_then(|id| state.deadlines.get_mut(&id)) {
                        deadline.message_id = Some(message_id);
                    }
                    let (tx, rx) = oneshot::channel();
                    let session = state.sessions.get(&request.session_id).cloned();
                    state.pending.insert(
                        message_id,
                        Pending {
                            tx: Some(tx),
                            command: request.body.command(),
                            async_id: None,
                            accepted: request.waits.clone(),
                            session_id: request.session_id,
                            session,
                            tree_id: request.tree_id,
                            encrypt: request.encrypt,
                            unlock: unlock(&request.body),
                        },
                    );
                    // Dropping the caller's future (or timing out) from here on, even while the request is being
                    // written, cancels it on the server.
                    let guard = CancelOnDrop {
                        connection: self.clone(),
                        message_id,
                        session_id: request.session_id,
                        tree_id: request.tree_id,
                        encrypt: request.encrypt,
                        unlock: unlock(&request.body),
                        rx,
                        armed: true,
                    };
                    // Ask for what this request consumes, plus enough to reach the target balance.
                    let wanted = u32::from(charge) + TARGET_CREDITS.saturating_sub(state.credits).max(EXTRA_CREDITS);
                    break (guard, u16::try_from(wanted).unwrap_or(u16::MAX));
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
                tracing::trace!(credits = state.credits, charge, "waiting for credits");
            }
            notified.await;
        };

        let message_id = guard.message_id;
        let frame = match self.encode(request, message_id, charge, credit_request, sent) {
            Ok(frame) => frame,
            Err(e) => {
                guard.armed = false;
                // Nothing left: the credits and the message ids are still there to use. The writer lock kept other
                // requests from taking the ids after these.
                let mut state = self.inner.lock_state();
                state.pending.remove(&message_id);
                state.credits += u32::from(charge);
                state.next_message_id = message_id;
                drop(state);
                self.inner.credits_available.notify_waiters();
                return Err(e);
            }
        };
        self.write_frames(writer, vec![frame]).await?;
        Ok(guard)
    }

    /// Writes whole frames, on a task of its own: a caller dropped meanwhile must not leave half a frame on the
    /// stream, which would garble everything after it.
    async fn write_frames(
        &self,
        mut writer: OwnedMutexGuard<Writer>,
        frames: Vec<Vec<u8>>,
    ) -> Result<OwnedMutexGuard<Writer>> {
        if frames.is_empty() {
            return Ok(writer);
        }
        let connection = self.clone();
        let task = tokio::spawn(async move {
            for frame in frames {
                if let Err(e) = write_frame(&mut **writer, &frame).await {
                    connection.inner.close(format!("write failed: {e}"));
                    return Err(Error::Io(e));
                }
            }
            Ok(writer)
        });
        task.await
            .unwrap_or_else(|_| Err(Error::Closed(self.inner.closed_reason())))
    }

    /// Queues the CANCEL of a request ([MS-SMB2] 3.2.4.24). It is written before any request sent after this
    /// call, so a request that is cancelled cannot be answered with what a later request did.
    fn queue_cancel(&self, cancel: QueuedCancel) {
        self.inner.lock_state().cancels.push(cancel);
        // A request waiting for credits has the writer: it writes the CANCEL.
        self.inner.credits_available.notify_waiters();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let connection = self.clone();
        runtime.spawn(async move {
            let writer = Arc::clone(&connection.inner.writer).lock_owned().await;
            let written = match connection.cancel_frames() {
                Ok(frames) => connection.write_frames(writer, frames).await.map(drop),
                Err(error) => Err(error),
            };
            if let Err(error) = written {
                tracing::debug!(%error, "cancel failed");
            }
        });
    }

    /// The queued CANCELs, to write now; the caller holds the writer lock.
    fn cancel_frames(&self) -> Result<Vec<Vec<u8>>> {
        let cancels = std::mem::take(&mut self.inner.lock_state().cancels);
        cancels
            .into_iter()
            .filter_map(|cancel| self.cancel_frame(cancel).transpose())
            .collect()
    }

    /// The CANCEL of a request, unless it was answered: with the `AsyncId` of its interim response when there was
    /// one, else with its `MessageId`. CANCEL consumes no credit and gets no response.
    fn cancel_frame(&self, cancel: QueuedCancel) -> Result<Option<Vec<u8>>> {
        let QueuedCancel {
            message_id,
            session_id,
            encrypt,
        } = cancel;
        let (async_id, session) = {
            let state = self.inner.lock_state();
            if state.closed.is_some() {
                return Ok(None);
            }
            let Some(pending) = state.pending.get(&message_id) else {
                // Already answered.
                return Ok(None);
            };
            if pending.command == Command::Logoff || !state.accepts(session_id, pending.command) {
                // It ended with its session.
                return Ok(None);
            }
            (pending.async_id, state.sessions.get(&session_id).cloned())
        };
        let mut header = Header::new(Command::Cancel);
        header.session_id = session_id;
        // The MessageId of the request in both cases; it consumes no sequence number.
        header.message_id = message_id;
        if let Some(async_id) = async_id {
            header.flags |= HeaderFlags::ASYNC_COMMAND;
            header.async_id = async_id;
        }
        // A CANCEL is encrypted when the request was and the key is still known, signed otherwise.
        let encrypt = encrypt && session.as_ref().is_some_and(|s| s.encryption.is_some());
        tracing::debug!(message_id, ?async_id, "cancel");
        let sealed = seal_request_with(header, &RequestBody::Cancel, session.as_deref(), encrypt, None)?;
        Ok(Some(sealed.into_frame()))
    }

    /// The frame of a request.
    fn encode(
        &self,
        request: Request<'_>,
        message_id: u64,
        charge: u16,
        credit_request: u16,
        sent: impl FnOnce(&[u8]),
    ) -> Result<Vec<u8>> {
        let command = request.body.command();
        let mut header = Header::new(command);
        header.message_id = message_id;
        header.credit_charge = if self.inner.large_mtu.load(Ordering::Relaxed) {
            charge
        } else {
            0
        };
        header.credits = credit_request;
        header.session_id = request.session_id;
        header.tree_id = request.tree_id;
        header.flags |= request.flags;
        // In a request, the Status field carries the ChannelSequence (SMB 3.x).
        let sequence = request
            .channel_sequence
            .map_or(0, |sequence| sequence.load(Ordering::Relaxed));
        header.status = NtStatus(u32::from(sequence));

        let encrypted = request.encrypt;
        let compression = if request.compress {
            self.inner.compression()
        } else {
            None
        };
        let sealed = seal_request_with(
            header,
            &request.body,
            request.session,
            request.encrypt,
            compression.as_deref(),
        )?;
        sent(&sealed.message);
        tracing::trace!(
            ?command,
            message_id,
            len = sealed.message.len(),
            encrypted,
            compressed = sealed.compressed.as_ref().map(Vec::len),
            "send"
        );
        let frame = sealed.into_frame();
        if frame.len() > MAX_TRANSPORT_FRAME {
            return Err(Error::InvalidInput(String::from("SMB frame larger than 16 MiB")));
        }
        Ok(frame)
    }
}

/// Keeps the deadline of a request while it is under way.
struct DeadlineGuard<'a> {
    inner: &'a Inner,
    id: u64,
}

impl<'a> DeadlineGuard<'a> {
    fn new(inner: &'a Inner, timeout: Duration) -> Self {
        let mut state = inner.lock_state();
        let id = state.next_deadline;
        state.next_deadline += 1;
        state.deadlines.insert(id, Deadline::new(timeout));
        drop(state);
        Self { inner, id }
    }

    /// Waits until the time is over. It is only ever put off, so there is nothing to wake up for before.
    async fn passed(&self) {
        while let Some(at) = self.at()
            && at > Instant::now()
        {
            tokio::time::sleep_until(at.into()).await;
        }
    }

    fn at(&self) -> Option<Instant> {
        self.inner
            .lock_state()
            .deadlines
            .get(&self.id)
            .map(|deadline| deadline.at)
    }
}

impl Drop for DeadlineGuard<'_> {
    fn drop(&mut self) {
        self.inner.lock_state().deadlines.remove(&self.id);
    }
}

/// Cancels a request whose response is no longer awaited, or undoes it when the response just came.
struct CancelOnDrop {
    connection: Connection,
    message_id: u64,
    session_id: u64,
    tree_id: u32,
    encrypt: bool,
    unlock: Option<RequestBody>,
    rx: oneshot::Receiver<Result<Response>>,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // A response from now on goes back to the reader, which undoes it.
        self.rx.close();
        if let Ok(answer) = self.rx.try_recv() {
            if let Ok(response) = answer
                && let Some(undo) = Undo::of(
                    &response,
                    self.session_id,
                    self.tree_id,
                    self.encrypt,
                    self.unlock.take(),
                )
            {
                self.connection.undo(undo);
            }
            return;
        }
        self.connection.queue_cancel(QueuedCancel {
            message_id: self.message_id,
            session_id: self.session_id,
            encrypt: self.encrypt,
        });
    }
}

impl Inner {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn compression(&self) -> Option<Arc<CompressionContext>> {
        self.compression.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn closed_reason(&self) -> String {
        self.lock_state()
            .closed
            .clone()
            .unwrap_or_else(|| String::from("connection dropped"))
    }

    fn close(&self, reason: String) {
        tracing::debug!(%reason, "connection closed");
        let pending = {
            let mut state = self.lock_state();
            if state.closed.is_none() {
                state.closed = Some(reason.clone());
            }
            core::mem::take(&mut state.pending)
        };
        for (_, p) in pending {
            if let Some(tx) = p.tx {
                let _ = tx.send(Err(Error::Closed(reason.clone())));
            }
        }
        self.credits_available.notify_waiters();
    }

    /// Handles one frame from the server. An error closes the connection.
    fn dispatch(&self, frame: Vec<u8>) -> core::result::Result<Dispatched, String> {
        let compression = self.compression();
        let mut encrypted_by = None;
        let opened = open_frame_with(
            frame,
            |session_id| {
                encrypted_by = Some(session_id);
                let state = self.lock_state();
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
        let mut dispatched = Dispatched::default();
        for message in messages {
            self.dispatch_message(message, encrypted_by, &mut dispatched);
        }
        Ok(dispatched)
    }

    /// `encrypted_by` is the session whose key decrypted the message, if it was encrypted.
    fn dispatch_message(&self, message: &[u8], encrypted_by: Option<u64>, dispatched: &mut Dispatched) {
        let header = match Header::decode(&mut ReadCursor::new(message)) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "undecodable response header");
                return;
            }
        };
        if header.message_id == UNSOLICITED_MESSAGE_ID {
            // Break notifications are not signed ([MS-SMB2] 3.2.5.1.3).
            match Message::decode_response(message) {
                Ok(Message {
                    body: ResponseBody::OplockBreak(notice),
                    ..
                }) => dispatched.breaks.push(notice),
                Ok(_) => tracing::debug!(command = header.command, "ignoring unsolicited server message"),
                Err(error) => tracing::warn!(%error, "undecodable break notification"),
            }
            return;
        }

        let interim = header.status == NtStatus::PENDING && header.is_async();
        let pending = {
            let mut state = self.lock_state();
            state.credits = state.credits.saturating_add(u32::from(header.credits));
            state.most_credits = state.most_credits.max(state.credits);
            if interim {
                if let Some(pending) = state.pending.get_mut(&header.message_id) {
                    pending.async_id = Some(header.async_id);
                    if let Some(accepted) = &pending.accepted {
                        accepted.notify_one();
                    }
                }
                None
            } else {
                let pending = state.pending.remove(&header.message_id);
                if pending.is_some() {
                    for deadline in state.deadlines.values_mut() {
                        deadline.after_answer(header.message_id);
                    }
                }
                pending
            }
        };
        self.credits_available.notify_waiters();
        if interim {
            tracing::trace!(
                message_id = header.message_id,
                async_id = header.async_id,
                "interim response"
            );
            return;
        }
        let Some(pending) = pending else {
            tracing::debug!(message_id = header.message_id, "response without a pending request");
            return;
        };

        let Some(tx) = pending.tx else {
            return;
        };

        let session = self
            .lock_state()
            .sessions
            .get(&pending.session_id)
            .cloned()
            .or(pending.session);
        let encrypted = encrypted_by == Some(pending.session_id);
        let signature_error = verify_response(message, &header, session.as_deref(), encrypted)
            .err()
            .map(|e| match e {
                ironsmb_connector::ConnectorError::Protocol(reason) => reason,
                other => other.to_string(),
            });
        let result = match signature_error {
            Some(e) => Err(Error::Protocol(e)),
            None if header.command != pending.command as u16 => Err(Error::protocol(format!(
                "the response to a {:?} is for command 0x{:04X}",
                pending.command, header.command
            ))),
            None => Message::decode_response(message)
                .map(|m| Response {
                    header: m.header,
                    body: m.body,
                    raw: message.to_vec(),
                    encrypted,
                })
                .map_err(Error::from),
        };
        if let Err(Ok(abandoned)) = tx.send(result) {
            dispatched.undo.extend(Undo::of(
                &abandoned,
                pending.session_id,
                pending.tree_id,
                pending.encrypt,
                pending.unlock,
            ));
        }
    }
}

fn moved() -> Error {
    Error::Closed(String::from("the session left this connection"))
}

/// Whether a lease epoch comes after another; epochs wrap around ([MS-SMB2] 3.2.5.19.2).
fn newer_epoch(new: u16, old: u16) -> bool {
    new != old && new.wrapping_sub(old) <= 32767
}

#[cfg(test)]
mod tests {
    use ironsmb_pdu::oplock::{LeaseBreakNotification, LeaseState};
    use ironsmb_pdu::{
        CreateRequest, CreateResponse, ErrorResponse, IoctlResponse, LockElement, LockFlags, LockRequest, Message,
    };

    use super::*;

    /// Leaves the connection with no credit and one pending request; returns the peer's end and the request.
    async fn without_credits() -> (Connection, tokio::io::DuplexStream, JoinHandle<Result<Response>>) {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        let waiting = tokio::spawn({
            let connection = connection.clone();
            async move { connection.send(Request::new(RequestBody::Echo)).await }
        });
        let request = read_frame(&mut peer).await.unwrap().unwrap();
        let mut header = Message::decode_request(&request).unwrap().header;
        header.flags |= HeaderFlags::SERVER_TO_REDIR | HeaderFlags::ASYNC_COMMAND;
        header.async_id = 7;
        header.status = NtStatus::PENDING;
        header.credits = 0;
        let interim = Message::response(header, ResponseBody::Error(ErrorResponse::default()));
        write_frame(&mut peer, &interim.encode().unwrap()).await.unwrap();
        (connection, peer, waiting)
    }

    /// A CANCEL may be what frees credits: it goes out while a request waits for some.
    #[tokio::test]
    async fn cancels_do_not_wait_for_credits() {
        let (connection, mut peer, waiting) = without_credits().await;
        let second = tokio::spawn({
            let connection = connection.clone();
            async move { connection.send(Request::new(RequestBody::Echo)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        waiting.abort();
        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut peer))
            .await
            .expect("a CANCEL")
            .unwrap()
            .unwrap();
        let message = Message::decode_request(&frame).unwrap();
        assert!(matches!(message.body, RequestBody::Cancel));
        second.abort();
    }

    /// A channel may be lost while a request waits for credits: it goes with the sequence of the moment it is
    /// written, an older one being refused.
    #[tokio::test]
    async fn the_channel_sequence_is_that_of_the_sending() {
        let (connection, mut peer, waiting) = without_credits().await;
        let sequence = Arc::new(AtomicU16::new(0));
        let second = tokio::spawn({
            let (connection, sequence) = (connection.clone(), Arc::clone(&sequence));
            async move {
                let request = Request {
                    channel_sequence: Some(&sequence),
                    ..Request::new(RequestBody::Echo)
                };
                connection.send(request).await
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        sequence.store(1, Ordering::Relaxed);
        let mut header = Header::new(Command::Echo);
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.credits = 10;
        let answer = Message::response(header, ResponseBody::Echo);
        write_frame(&mut peer, &answer.encode().unwrap()).await.unwrap();
        waiting.await.unwrap().unwrap();
        assert_eq!(next_request(&mut peer).await.header.status, NtStatus(1));
        second.abort();
    }

    /// A session ends with a request waiting in it: its caller hears of it, and an encrypted answer that comes all
    /// the same does not end the connection, which has other sessions to serve.
    #[tokio::test]
    async fn an_encrypted_answer_after_the_session() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        let key = ironsmb_crypto::EncryptionKey::new(ironsmb_crypto::Cipher::Aes128Gcm, vec![7; 16]).unwrap();
        let crypto = Arc::new(SessionCrypto {
            signer: None,
            encryption: Some(key.clone()),
            decryption: Some(key.clone()),
            signing_required: false,
            sign_requests: false,
            sign_tree_connects: false,
        });
        connection.register_session(5, Arc::clone(&crypto));
        let waiting = tokio::spawn({
            let (connection, crypto) = (connection.clone(), Arc::clone(&crypto));
            async move {
                let request = Request {
                    session_id: 5,
                    session: Some(&crypto),
                    encrypt: true,
                    ..Request::new(RequestBody::Echo)
                };
                connection.send(request).await
            }
        });
        read_frame(&mut peer).await.unwrap().unwrap();
        connection.unregister_session(5);
        let ended = tokio::time::timeout(Duration::from_secs(5), waiting).await;
        let error = ended.expect("it ends").unwrap().unwrap_err();
        assert_eq!(error.status(), Some(NtStatus::USER_SESSION_DELETED));

        let answer = |message_id, session_id| {
            let mut header = Header::new(Command::Echo);
            header.flags |= HeaderFlags::SERVER_TO_REDIR;
            header.credits = 10;
            header.message_id = message_id;
            header.session_id = session_id;
            Message::response(header, ResponseBody::Echo).encode().unwrap()
        };
        let late = key.encrypt(5, &answer(0, 5)).unwrap();
        write_frame(&mut peer, &late).await.unwrap();
        let other = tokio::spawn(async move { connection.send(Request::new(RequestBody::Echo)).await });
        assert_eq!(next_request(&mut peer).await.header.message_id, 1);
        write_frame(&mut peer, &answer(1, 0)).await.unwrap();
        other.await.unwrap().expect("the connection goes on");
    }

    /// The next request the client sent, CANCELs aside.
    async fn next_request(peer: &mut tokio::io::DuplexStream) -> Message<RequestBody> {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(peer))
                .await
                .expect("a request")
                .unwrap()
                .unwrap();
            let message = Message::decode_request(&frame).unwrap();
            if !matches!(message.body, RequestBody::Cancel) {
                return message;
            }
        }
    }

    /// The server may have opened the file before the CANCEL of a dropped CREATE reached it: nobody knows the
    /// handle, which would keep the file open as long as the session lives.
    #[tokio::test]
    async fn the_handle_of_an_abandoned_create_is_closed() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        let opening = tokio::spawn({
            let connection = connection.clone();
            async move {
                let request = Request {
                    tree_id: 5,
                    ..Request::new(RequestBody::Create(CreateRequest::default()))
                };
                connection.send(request).await
            }
        });
        let mut header = next_request(&mut peer).await.header;
        opening.abort();
        assert!(opening.await.unwrap_err().is_cancelled());
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.status = NtStatus::SUCCESS;
        header.credits = 10;
        let file_id = FileId {
            persistent: 3,
            volatile: 4,
        };
        let body = ResponseBody::Create(CreateResponse {
            file_id,
            ..CreateResponse::default()
        });
        write_frame(&mut peer, &Message::response(header, body).encode().unwrap())
            .await
            .unwrap();
        let close = next_request(&mut peer).await;
        assert_eq!(close.header.tree_id, 5);
        assert!(matches!(close.body, RequestBody::Close(request) if request.file_id == file_id));
    }

    /// The same for a lock granted before its CANCEL came: only the ranges it took go back.
    #[tokio::test]
    async fn an_abandoned_lock_is_given_back() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        let range = LockElement {
            offset: 10,
            length: 20,
            flags: LockFlags::EXCLUSIVE_LOCK,
        };
        let locking = tokio::spawn({
            let connection = connection.clone();
            async move {
                let request = Request {
                    tree_id: 5,
                    ..Request::new(RequestBody::Lock(LockRequest {
                        lock_sequence: 0,
                        file_id: FileId::default(),
                        locks: vec![range],
                    }))
                };
                connection.send(request).await
            }
        });
        let mut header = next_request(&mut peer).await.header;
        locking.abort();
        assert!(locking.await.unwrap_err().is_cancelled());
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.status = NtStatus::SUCCESS;
        header.credits = 10;
        let granted = Message::response(header, ResponseBody::Lock).encode().unwrap();
        write_frame(&mut peer, &granted).await.unwrap();
        let undo = next_request(&mut peer).await;
        assert_eq!(undo.header.tree_id, 5);
        let RequestBody::Lock(undo) = undo.body else {
            panic!("LOCK expected");
        };
        assert_eq!(
            undo.locks,
            [LockElement {
                flags: LockFlags::UNLOCK,
                ..range
            }]
        );
    }

    /// A caller that goes while its request is being written leaves a request the server gets whole: it must be
    /// cancelled like any other, or an abandoned lock would be taken.
    #[tokio::test]
    async fn a_request_dropped_while_it_is_written_is_cancelled() {
        // Too small for the request: the write waits for the peer to read.
        let (client, mut peer) = tokio::io::duplex(16);
        let connection = Connection::start(client);
        let waiting = tokio::spawn({
            let connection = connection.clone();
            async move { connection.send(Request::new(RequestBody::Echo)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        let echo = read_frame(&mut peer).await.unwrap().unwrap();
        assert!(matches!(
            Message::decode_request(&echo).unwrap().body,
            RequestBody::Echo
        ));
        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut peer))
            .await
            .expect("a CANCEL")
            .unwrap()
            .unwrap();
        assert!(matches!(
            Message::decode_request(&frame).unwrap().body,
            RequestBody::Cancel
        ));
    }

    /// A server that answers with another command has not done what it was asked.
    #[tokio::test]
    async fn a_response_to_another_command_is_refused() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        let flush = RequestBody::Flush(ironsmb_pdu::FlushRequest {
            file_id: FileId::default(),
        });
        let (result, ()) = tokio::join!(connection.send(Request::new(flush)), async {
            let mut request = next_request(&mut peer).await;
            request.header.command = Command::Echo as u16;
            answer(&mut peer, &request, ResponseBody::Echo).await;
        });
        assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
    }

    /// A server that breaks a lease for ever, and answers no acknowledgment, does not get as many tasks as it likes.
    #[tokio::test]
    async fn unanswered_break_acknowledgments_are_limited() {
        let (client, peer) = tokio::io::duplex(1 << 20);
        let connection = Connection::start(client);
        let file_id = FileId {
            persistent: 1,
            volatile: 2,
        };
        let key = [7; 16];
        let record = OpenRecord::new(
            file_id,
            1,
            1,
            false,
            Caching::Lease {
                key,
                state: LeaseState::RW,
                epoch: 0,
            },
        );
        connection.register_open(&record, 0);
        connection.register_session(
            1,
            Arc::new(SessionCrypto {
                signer: None,
                encryption: None,
                decryption: None,
                signing_required: false,
                sign_requests: false,
                sign_tree_connects: false,
            }),
        );
        let mut header = Header::new(Command::OplockBreak);
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.message_id = UNSOLICITED_MESSAGE_ID;
        let notice = OplockBreakResponse::LeaseNotification(LeaseBreakNotification {
            new_epoch: 0,
            ack_required: true,
            lease_key: key,
            current_state: LeaseState::RW,
            new_state: LeaseState::READ,
        });
        let notice = Message::response(header, ResponseBody::OplockBreak(notice))
            .encode()
            .unwrap();
        let (mut requests, mut responses) = tokio::io::split(peer);
        // It reads what the client sends, and says nothing of it.
        let reading = tokio::spawn(async move { while let Ok(Some(_)) = read_frame(&mut requests).await {} });
        for _ in 0..200 {
            if write_frame(&mut responses, &notice).await.is_err() {
                break;
            }
        }
        tokio::time::timeout(Duration::from_secs(10), reading)
            .await
            .expect("the client closes the connection")
            .unwrap();
        assert!(connection.is_closed());
    }

    fn leased(key: [u8; 16], volatile: u64) -> Arc<OpenRecord> {
        let file_id = FileId {
            persistent: 1,
            volatile,
        };
        let state = LeaseState::RWH;
        OpenRecord::new(file_id, 1, 1, false, Caching::Lease { key, state, epoch: 1 })
    }

    fn lease_break(key: [u8; 16]) -> OplockBreakResponse {
        OplockBreakResponse::LeaseNotification(LeaseBreakNotification {
            new_epoch: 2,
            ack_required: false,
            lease_key: key,
            current_state: LeaseState::RWH,
            new_state: LeaseState::READ,
        })
    }

    /// A break may come before the caller of its CREATE has the answer; one that came before the CREATE is another's.
    #[tokio::test]
    async fn early_breaks_go_to_their_open() {
        let connection = Connection::start(tokio::io::duplex(1024).0);
        connection.handle_break(lease_break([1; 16]));
        let since = connection.break_position();
        connection.handle_break(lease_break([2; 16]));
        let first = leased([1; 16], 1);
        connection.register_open(&first, since);
        assert_eq!(first.caching().lease_state(), LeaseState::RWH);
        let second = leased([2; 16], 2);
        connection.register_open(&second, since);
        assert_eq!(second.caching().lease_state(), LeaseState::READ);
    }

    /// The server may give the id of a file that it just closed to the next one, before the caller of the CLOSE runs.
    #[tokio::test]
    async fn a_late_close_leaves_the_next_open_of_the_same_id() {
        let connection = Connection::start(tokio::io::duplex(1024).0);
        let (closed, next) = (leased([1; 16], 1), leased([2; 16], 1));
        connection.register_open(&closed, 0);
        connection.register_open(&next, 0);
        connection.unregister_open(&closed);
        connection.handle_break(lease_break([2; 16]));
        assert_eq!(next.caching().lease_state(), LeaseState::READ);
        connection.unregister_open(&next);
        assert!(connection.registry().lock().opens.is_empty());
    }

    /// The request timeout covers the wait for credits.
    #[tokio::test]
    async fn waiting_for_credits_times_out() {
        let (connection, _peer, waiting) = without_credits().await;
        connection.set_request_timeout(Some(Duration::from_millis(50)));
        let result = tokio::time::timeout(Duration::from_secs(5), connection.send(Request::new(RequestBody::Echo)))
            .await
            .expect("the timeout of the request");
        assert!(matches!(result, Err(Error::Timeout)));
        waiting.abort();
    }

    /// Answers `request`, with credits to spare.
    async fn answer(peer: &mut tokio::io::DuplexStream, request: &Message<RequestBody>, body: ResponseBody) {
        let mut header = request.header.clone();
        header.flags |= HeaderFlags::SERVER_TO_REDIR;
        header.credits = 10;
        write_frame(peer, &Message::response(header, body).encode().unwrap())
            .await
            .unwrap();
    }

    /// On a slow link, the answers to earlier requests start the time again, those to later ones do not: a request
    /// that the server forgot ends.
    #[tokio::test]
    async fn the_timeout_starts_again_with_earlier_answers() {
        const TIMEOUT: Duration = Duration::from_secs(3);
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        let echo = || {
            let connection = connection.clone();
            tokio::spawn(async move { connection.send(Request::new(RequestBody::Echo)).await })
        };
        let (credits, request) = (echo(), next_request(&mut peer).await);
        answer(&mut peer, &request, ResponseBody::Echo).await;
        credits.await.unwrap().unwrap();

        connection.set_request_timeout(Some(TIMEOUT));
        let (first, one) = (echo(), next_request(&mut peer).await);
        tokio::time::sleep(TIMEOUT / 2).await;
        let (second, _two) = (echo(), next_request(&mut peer).await);
        tokio::time::sleep(TIMEOUT / 3).await;
        answer(&mut peer, &one, ResponseBody::Echo).await;
        first.await.unwrap().unwrap();
        tokio::time::sleep(TIMEOUT * 4 / 5).await;
        // Longer than the timeout after it was sent.
        assert!(!second.is_finished());
        let (third, three) = (echo(), next_request(&mut peer).await);
        answer(&mut peer, &three, ResponseBody::Echo).await;
        third.await.unwrap().unwrap();
        let result = tokio::time::timeout(TIMEOUT * 4 / 5, second)
            .await
            .expect("the timeout of the request");
        assert!(matches!(result.unwrap(), Err(Error::Timeout)));
    }

    #[tokio::test]
    async fn requests_that_wait_for_others_have_no_timeout() {
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let connection = Connection::start(client);
        connection.set_request_timeout(Some(Duration::from_millis(50)));
        let waiting = tokio::spawn({
            let connection = connection.clone();
            async move {
                let request = Request {
                    waits: Some(Arc::default()),
                    ..Request::new(RequestBody::Echo)
                };
                connection.send(request).await
            }
        });
        let request = next_request(&mut peer).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        answer(&mut peer, &request, ResponseBody::Echo).await;
        waiting.await.unwrap().unwrap();
        // One that no clock can hold is none.
        connection.set_request_timeout(Some(Duration::MAX));
        let echo = connection.send(Request::new(RequestBody::Echo));
        let (response, ()) = tokio::join!(echo, async {
            let request = next_request(&mut peer).await;
            answer(&mut peer, &request, ResponseBody::Echo).await;
        });
        response.unwrap();
    }

    /// A server that stops reading holds up the write of a request: the request timeout ends the wait, for that
    /// request and for those that wait to be written after it.
    #[tokio::test]
    async fn a_write_held_up_by_the_server_times_out() {
        // Too small for the request, and nobody reads.
        let (client, _peer) = tokio::io::duplex(16);
        let connection = Connection::start(client);
        connection.set_request_timeout(Some(Duration::from_millis(50)));
        for request in ["held up", "behind it"] {
            let result = tokio::time::timeout(Duration::from_secs(5), connection.send(Request::new(RequestBody::Echo)))
                .await
                .expect(request);
            assert!(matches!(result, Err(Error::Timeout)), "{request}");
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
