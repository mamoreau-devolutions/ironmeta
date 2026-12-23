//! One client connection: transport framing, signing and encryption, sessions, and command dispatch.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironsmb_crypto::{Cipher, PreauthHash, SessionKeys, Signer, SigningAlgorithm, transform_session_id};
use ironsmb_pdu::compression::{CompressionContext, compress_message, decompress_message};
use ironsmb_pdu::fscc::{AccessMask, DirectoryEntry};
use ironsmb_pdu::network::NetworkInterfaceInfo;
use ironsmb_pdu::oplock::{OplockBreakRequest, OplockBreakResponse};
use ironsmb_pdu::{
    COMPRESSION_PROTOCOL_ID, Capabilities, Command, CreateRequest, Dialect, ErrorResponse, FLAGS_OFFSET, FileId,
    FrameKind, HEADER_SIZE, Header, HeaderFlags, Message, NegotiateRequest, NtStatus, OutputBufferResponse,
    ReadRequest, RequestBody, ResponseBody, SecurityMode, SequenceWindow, SessionSetupFlags, UNSOLICITED_MESSAGE_ID,
    chain_compound, split_compound, transport_frame, transport_frame_len,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Notify, broadcast, mpsc};
use tracing::{debug, trace, warn};

use crate::auth::Acceptor;
use crate::config::{ServerConfig, Share};
use crate::durable::{DurableInfo, DurableTable};
use crate::handlers::{close_lost_durable, finish_open};
use crate::locks::{LockSequences, LockTable, Owner, Range};
use crate::notify::{Change, ChangeHub, Watch};
use crate::oplocks::{Notice, OplockTable};
use crate::pipe::OpenPipe;
use crate::security::SecurityTable;

/// Requests a connection may have waiting: their interim responses give their credits back, which limit nothing then.
const MAX_PENDING: usize = 512;

/// Ends the connection.
#[derive(Debug)]
pub(crate) struct Disconnect(pub(crate) &'static str);

/// Why a command failed.
pub(crate) enum Fail {
    Status(NtStatus),
    Disconnect(&'static str),
    /// A CREATE has to wait for oplock or lease breaks on `path`, until `deadline` at the latest.
    Wait {
        path: PathBuf,
        deadline: Instant,
    },
}

impl From<NtStatus> for Fail {
    fn from(status: NtStatus) -> Self {
        Self::Status(status)
    }
}

pub(crate) type HandlerResult = Result<Reply, Fail>;

/// The response to one request.
pub(crate) struct Reply {
    pub(crate) status: NtStatus,
    pub(crate) body: ResponseBody,
    /// `SessionId` of the response, when it differs from the request's (new session).
    pub(crate) session_id: Option<u64>,
    /// `TreeId` of the response, when it differs from the request's (new tree connect).
    pub(crate) tree_id: Option<u32>,
    /// Forces signing of the response (final SESSION_SETUP response).
    pub(crate) force_sign: bool,
    /// Signs the response with this key rather than the session's (session binding).
    pub(crate) signer: Option<Signer>,
    /// File created by the request, for related compound requests.
    pub(crate) file_id: Option<FileId>,
    /// Makes the reply an interim response with this `AsyncId`; the final response comes later.
    pub(crate) async_id: Option<u64>,
}

impl Reply {
    pub(crate) fn ok(body: ResponseBody) -> Self {
        Self::with_status(NtStatus::SUCCESS, body)
    }

    pub(crate) fn with_status(status: NtStatus, body: ResponseBody) -> Self {
        Self {
            status,
            body,
            session_id: None,
            tree_id: None,
            force_sign: false,
            signer: None,
            file_id: None,
            async_id: None,
        }
    }
}

/// A request that got an interim response and is completed later ([MS-SMB2] 3.3.4.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct AsyncRequest {
    pub(crate) command: Command,
    pub(crate) async_id: u64,
    pub(crate) message_id: u64,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) file_id: FileId,
    pub(crate) encrypted: bool,
    pub(crate) signed: bool,
    pub(crate) credit_charge: u16,
}

/// A LOCK request waiting for its range.
pub(crate) struct PendingLock {
    pub(crate) request: AsyncRequest,
    pub(crate) owner: Owner,
    pub(crate) range: Range,
    /// `LockSequence`, when the open keeps them.
    pub(crate) sequence: Option<u32>,
}

/// A CREATE waiting for oplock or lease breaks.
pub(crate) struct PendingCreate {
    pub(crate) request: AsyncRequest,
    pub(crate) create: CreateRequest,
    pub(crate) dfs_operation: bool,
    pub(crate) path: PathBuf,
    pub(crate) deadline: Instant,
}

/// A READ on a named pipe with no message yet: it waits for one, as a blocking-mode pipe read does on Windows.
pub(crate) struct PendingPipeRead {
    pub(crate) request: AsyncRequest,
    pub(crate) length: u32,
    /// The `CtlCode` of an `FSCTL_PIPE_TRANSCEIVE` (answered with an IOCTL response); `None` for a READ.
    pub(crate) transceive: Option<u32>,
}

/// A CHANGE_NOTIFY request waiting for changes.
pub(crate) struct PendingNotify {
    pub(crate) request: AsyncRequest,
    pub(crate) output_buffer_length: u32,
}

/// Result of NEGOTIATE.
pub(crate) struct Negotiated {
    pub(crate) dialect: Dialect,
    pub(crate) cipher: Option<Cipher>,
    pub(crate) signing: SigningAlgorithm,
    pub(crate) client_capabilities: Capabilities,
    pub(crate) client_guid: [u8; 16],
    pub(crate) client_security_mode: SecurityMode,
    pub(crate) client_dialects: Vec<Dialect>,
    pub(crate) server_capabilities: Capabilities,
    pub(crate) server_security_mode: SecurityMode,
    pub(crate) max_io: u32,
    /// `Connection.CompressionIds` and `Connection.SupportsChainedCompression`.
    pub(crate) compression: Option<CompressionContext>,
    /// `Connection.AcceptTransportSecurity`: QUIC's security replaces SMB encryption on this connection.
    pub(crate) accept_transport_security: bool,
}

pub(crate) struct Session {
    /// Present while authentication is in progress.
    pub(crate) acceptor: Option<Acceptor>,
    pub(crate) preauth: PreauthHash,
    pub(crate) keys: Option<SessionKeys>,
    /// The session of a guest or of nobody, which nothing protects.
    pub(crate) unproven: bool,
    pub(crate) signing_required: bool,
    pub(crate) encrypt_data: bool,
    pub(crate) user: String,
    pub(crate) trees: HashMap<u32, TreeConnect>,
    pub(crate) next_tree_id: u32,
    pub(crate) opens: HashMap<u64, Open>,
    /// When the session expires (see [`ServerConfig::session_lifetime`]).
    pub(crate) expires_at: Option<Instant>,
    /// The connections bound to the session ([MS-SMB2] 3.3.1.14), with the key that signs its messages on
    /// each: `None` for the connection that set the session up, which uses the session's key.
    pub(crate) channels: HashMap<u64, Option<Signer>>,
    /// Dialect and `ClientGuid` of the connection that set the session up, which bindings must match.
    pub(crate) dialect: Dialect,
    pub(crate) client_guid: [u8; 16],
}

impl Session {
    pub(crate) fn is_valid(&self) -> bool {
        self.acceptor.is_none() && self.keys.is_some()
    }

    /// `true` while a reauthentication is in progress: the session keeps its keys.
    pub(crate) fn is_reauthenticating(&self) -> bool {
        self.acceptor.is_some() && self.keys.is_some()
    }

    pub(crate) fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|t| Instant::now() >= t)
    }

    /// The key that signs the session's messages on `connection`; the session's own key when the connection
    /// is no channel yet (a binding in progress).
    pub(crate) fn signer(&self, connection: u64) -> Option<&Signer> {
        match self.channels.get(&connection) {
            Some(Some(signer)) => Some(signer),
            _ => self.keys.as_ref().map(|keys| &keys.signer),
        }
    }
}

/// The sessions of every connection: a session belongs to all the connections bound to it.
pub(crate) struct SessionTable {
    sessions: Mutex<HashMap<u64, Session>>,
    next_id: AtomicU64,
    /// Closes a connection from another one (its session was replaced).
    closers: Mutex<HashMap<u64, Arc<Notify>>>,
    /// Replaces [`ServerConfig::network_interfaces`] once set ([`crate::ServerHandle::set_network_interfaces`]).
    interfaces: Mutex<Option<Vec<NetworkInterfaceInfo>>>,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0x0000_0400_0000_0001),
            closers: Mutex::new(HashMap::new()),
            interfaces: Mutex::new(None),
        }
    }
}

impl SessionTable {
    /// Closes every connection.
    pub(crate) fn close_connections(&self) {
        for closer in self.closers().values() {
            closer.notify_one();
        }
    }

    pub(crate) fn set_network_interfaces(&self, interfaces: Vec<NetworkInterfaceInfo>) {
        *self.interfaces.lock().unwrap_or_else(PoisonError::into_inner) = Some(interfaces);
    }

    pub(crate) fn network_interfaces(&self) -> Option<Vec<NetworkInterfaceInfo>> {
        self.interfaces.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Session>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closers(&self) -> MutexGuard<'_, HashMap<u64, Arc<Notify>>> {
        self.closers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Expires every established session now (see `ServerHandle::expire_sessions`).
    pub(crate) fn expire_all(&self) {
        let now = Instant::now();
        for session in self.lock().values_mut() {
            session.expires_at = Some(now);
        }
    }
}

/// A session binding in progress on a connection ([MS-SMB2] 3.3.5.5: `Connection.PreauthSessionTable`).
pub(crate) struct Binding {
    pub(crate) acceptor: Acceptor,
    pub(crate) preauth: PreauthHash,
}

/// State shared by the connections of a server.
#[derive(Clone)]
pub(crate) struct Shared {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) locks: Arc<LockTable>,
    pub(crate) changes: ChangeHub,
    pub(crate) oplocks: Arc<OplockTable>,
    pub(crate) durable: Arc<DurableTable>,
    pub(crate) sessions: Arc<SessionTable>,
    pub(crate) security: Arc<SecurityTable>,
}

pub(crate) struct TreeConnect {
    /// `None` for `IPC$`.
    pub(crate) share: Option<Share>,
    pub(crate) encrypt: bool,
}

pub(crate) struct Open {
    pub(crate) tree_id: u32,
    /// `FileId.Persistent`; the volatile part is the key in [`Session::opens`]. They differ once a durable
    /// open is reclaimed on a new connection.
    pub(crate) persistent: u64,
    /// Set when the open is durable.
    pub(crate) durable: Option<DurableInfo>,
    /// The connection that holds the open's locks and oplock or lease; another channel of the session takes
    /// them over when it goes.
    pub(crate) owner: u64,
    pub(crate) path: PathBuf,
    /// Path relative to the share root, `\`-separated, empty for the root.
    pub(crate) relative: String,
    pub(crate) file: Option<File>,
    pub(crate) is_dir: bool,
    pub(crate) access: AccessMask,
    pub(crate) delete_on_close: bool,
    pub(crate) search: Option<Search>,
    /// Named pipe state, for opens on `IPC$`.
    pub(crate) pipe: Option<OpenPipe>,
    /// Change notification state of a directory, from its first CHANGE_NOTIFY.
    pub(crate) watch: Option<Watch>,
    /// `Open.CreateGuid` and `Open.IsReplayEligible` ([MS-SMB2] 3.3.5.9.10): a replayed CREATE with this
    /// `CreateGuid` gets this open back.
    pub(crate) replay_guid: Option<[u8; 16]>,
    pub(crate) lock_sequences: LockSequences,
    /// `Open.ChannelSequence` ([MS-SMB2] 3.3.5.2.10).
    pub(crate) channel_sequence: u16,
    /// `Open.OutstandingRequestCount`: requests with `channel_sequence` not answered yet.
    pub(crate) outstanding: u32,
    /// `Open.OutstandingPreRequestCount`: requests with an older ChannelSequence not answered yet.
    pub(crate) outstanding_pre: u32,
}

/// A request counted in the outstanding requests of an open ([MS-SMB2] 3.3.5.2.10), until its final response
/// (3.3.4.1).
#[derive(Clone, Copy)]
pub(crate) struct Counted {
    session_id: u64,
    volatile: u64,
    sequence: u16,
}

/// State of a directory enumeration.
pub(crate) struct Search {
    pub(crate) pattern: String,
    pub(crate) entries: Vec<DirectoryEntry>,
    pub(crate) position: usize,
}

/// Values a related compound request inherits from the previous one.
#[derive(Default)]
struct CompoundState {
    session_id: u64,
    tree_id: u32,
    /// The handle the previous request opened or named.
    file_id: Option<FileId>,
    /// Status of a failed CREATE or of a chain that cannot be, which fails the related requests that follow.
    failed: Option<NtStatus>,
    started: bool,
}

struct Outgoing {
    bytes: Vec<u8>,
    /// The key that signs the response.
    sign: Option<Signer>,
    /// The request asked for a compressed response (`Request.CompressReply`).
    compress: bool,
}

pub(crate) struct Connection {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) negotiated: Option<Negotiated>,
    /// Connection preauthentication hash (3.1.1).
    pub(crate) preauth: PreauthHash,
    /// Every session of the server while the connection handles something (see
    /// [`Connection::with_sessions`]); empty otherwise.
    pub(crate) sessions: HashMap<u64, Session>,
    pub(crate) shared_sessions: Arc<SessionTable>,
    /// Session bindings in progress, by `SessionId`.
    pub(crate) bindings: HashMap<u64, Binding>,
    /// Requests gone async that count in the outstanding requests of an open, by `AsyncId`.
    counted: HashMap<u64, Counted>,
    /// Woken by pipes whose messages come from elsewhere ([`crate::PipeWaker`]).
    pub(crate) pipe_wake: Arc<Notify>,
    /// Local address of the connection, reported as the server's network interface.
    pub(crate) local_addr: Option<SocketAddr>,
    /// The message ids the client may use: its credits.
    window: SequenceWindow,
    /// Sessions logged off by the current frame, removed once its responses are sealed.
    pub(crate) logged_off: Vec<u64>,
    /// Identifies the connection in the lock table.
    pub(crate) id: u64,
    pub(crate) locks: Arc<LockTable>,
    pub(crate) pending_locks: Vec<PendingLock>,
    pub(crate) security: Arc<SecurityTable>,
    pub(crate) changes: ChangeHub,
    pub(crate) pending_notifies: Vec<PendingNotify>,
    pub(crate) pending_pipe_reads: Vec<PendingPipeRead>,
    pub(crate) oplocks: Arc<OplockTable>,
    pub(crate) pending_creates: Vec<PendingCreate>,
    pub(crate) durable: Arc<DurableTable>,
    next_async_id: u64,
    /// The frame being handled holds more than one request.
    pub(crate) in_compound: bool,
    /// The connection runs over QUIC.
    pub(crate) over_quic: bool,
    /// Somebody authenticated on this connection.
    pub(crate) logged_in: Arc<AtomicBool>,
}

/// How long the client may send nothing at the end of a connection, once the last answer is written.
const ENDING_PATIENCE: Duration = Duration::from_secs(5);
/// How long that end may take whatever the client sends.
const LONGEST_ENDING: Duration = Duration::from_secs(30);

/// Serves one connection: a TCP stream, or the bidirectional stream of a QUIC connection. `local_addr` is the
/// address the client reached (reported as the server's interface). `peer_closed` completes when the client closed
/// the transport, if the end of the stream does not say that.
///
/// A socket that is closed before everything was read, or that gets something afterwards, resets the connection, and
/// the last answers may not get to the client. So this ends the sending half, and reads until the client closes too.
pub(crate) async fn serve<S>(
    stream: S,
    local_addr: Option<SocketAddr>,
    over_quic: bool,
    shared: Shared,
    id: u64,
    peer_closed: impl Future<Output = ()>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Reading in its own task keeps `select!` from dropping a half-read frame.
    let (tx, frames) = mpsc::channel(4);
    let dropped = Arc::new(Notify::new());
    let drops = Arc::clone(&dropped);
    let mut reading = AbortOnDrop(tokio::spawn(async move {
        loop {
            let frame = read_frame(&mut reader).await;
            let end = !matches!(frame, Ok(Some(_)));
            if tx.send(frame).await.is_err() || end {
                break;
            }
        }
        // Nobody wants the rest.
        let mut buf = vec![0u8; 16 * 1024];
        while matches!(reader.read(&mut buf).await, Ok(1..)) {
            drops.notify_one();
        }
    }));
    let notices = shared.oplocks.add_connection(id);
    let locks = Arc::clone(&shared.locks);
    let mut connection = Connection::new(shared, id);
    connection.local_addr = local_addr;
    connection.over_quic = over_quic;
    let closer = Arc::new(Notify::new());
    connection.shared_sessions.closers().insert(id, Arc::clone(&closer));
    let login_timeout = connection.config.login_timeout;
    let logged_in = Arc::clone(&connection.logged_in);
    // Whatever the connection is doing: a client that does not read holds up the writes.
    let result = tokio::select! {
        result = run(&mut writer, frames, &mut connection, &locks, notices) => Some(result),
        () = closer.notified() => {
            debug!("closing connection: its session was replaced, or the server closes it");
            None
        }
        () = nobody_logs_in(login_timeout, &logged_in) => {
            debug!("closing connection: nobody logged in in time");
            None
        }
    };
    connection.shared_sessions.closers().remove(&id);
    connection.with_sessions(Connection::disconnect);
    let Some(result) = result else { return Ok(()) };
    let ending = async {
        if writer.shutdown().await.is_ok() {
            let _ = (&mut reading.0).await;
            peer_closed.await;
        }
    };
    let idle = async { while tokio::time::timeout(ENDING_PATIENCE, dropped.notified()).await.is_ok() {} };
    tokio::select! {
        () = ending => {}
        () = idle => {}
        () = tokio::time::sleep(LONGEST_ENDING) => {}
    }
    result
}

async fn run(
    writer: &mut (impl AsyncWrite + Unpin),
    mut frames: mpsc::Receiver<io::Result<Option<Vec<u8>>>>,
    connection: &mut Connection,
    locks: &LockTable,
    mut notices: mpsc::UnboundedReceiver<Notice>,
) -> io::Result<()> {
    let oplocks = Arc::clone(&connection.oplocks);
    let mut changes = connection.changes.subscribe();
    let pipe_wake = Arc::clone(&connection.pipe_wake);

    loop {
        let released = locks.released();
        tokio::pin!(released);
        released.as_mut().enable();
        let oplocks_changed = oplocks.changed();
        tokio::pin!(oplocks_changed);
        oplocks_changed.as_mut().enable();

        let responses = match connection.with_sessions(Connection::complete_pending) {
            Ok(frames) => frames,
            Err(Disconnect(reason)) => {
                debug!(reason, "closing connection");
                return Ok(());
            }
        };
        for response in responses {
            write_response(writer, &response).await?;
        }
        let create_deadline = connection.pending_creates.iter().map(|p| p.deadline).min();

        tokio::select! {
            frame = frames.recv() => {
                let Some(frame) = frame.transpose()?.flatten() else {
                    return Ok(());
                };
                match connection.with_sessions(|c| c.handle_frame(&frame)) {
                    Ok(Some(response)) => write_response(writer, &response).await?,
                    Ok(None) => {}
                    Err(Disconnect(reason)) => {
                        debug!(reason, "closing connection");
                        return Ok(());
                    }
                }
            }
            () = pipe_wake.notified(), if !connection.pending_pipe_reads.is_empty() => {}
            () = &mut released, if !connection.pending_locks.is_empty() => {}
            () = &mut oplocks_changed, if create_deadline.is_some() => {}
            () = sleep_until_or_never(create_deadline) => {}
            notice = notices.recv() => {
                if let Some(notice) = notice {
                    match connection.with_sessions(|c| c.encode_notice(&notice)) {
                        Ok(Some(frame)) => write_response(writer, &frame).await?,
                        Ok(None) => {}
                        Err(Disconnect(reason)) => {
                            debug!(reason, "closing connection");
                            return Ok(());
                        }
                    }
                }
            }
            change = changes.recv() => match change {
                Ok(change) => connection.with_sessions(|c| c.record_change(&change)),
                Err(broadcast::error::RecvError::Lagged(_)) => connection.with_sessions(Connection::lose_changes),
                Err(broadcast::error::RecvError::Closed) => {}
            },
        }
    }
}

/// Ends once a connection has been without a login for too long ([MS-SMB2] 3.3.6.3).
async fn nobody_logs_in(timeout: Duration, logged_in: &AtomicBool) {
    tokio::time::sleep(timeout).await;
    if logged_in.load(Ordering::Relaxed) {
        std::future::pending().await
    }
}

async fn sleep_until_or_never(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn write_response(writer: &mut (impl AsyncWrite + Unpin), response: &[u8]) -> io::Result<()> {
    let framed = transport_frame(response).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    writer.write_all(&framed).await
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = transport_frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // Grows as the bytes come: a peer announcing 16 MiB and sending nothing costs little.
    let mut frame = Vec::with_capacity(len.min(64 * 1024));
    let read = (&mut *stream).take(len as u64).read_to_end(&mut frame).await?;
    if read < len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(frame))
}

impl Connection {
    fn new(shared: Shared, id: u64) -> Self {
        let Shared {
            config,
            locks,
            changes,
            oplocks,
            durable,
            sessions,
            security,
        } = shared;
        Self {
            id,
            locks,
            oplocks,
            durable,
            shared_sessions: sessions,
            security,
            bindings: HashMap::new(),
            counted: HashMap::new(),
            pipe_wake: Arc::new(Notify::new()),
            local_addr: None,
            pending_creates: Vec::new(),
            pending_locks: Vec::new(),
            changes,
            pending_notifies: Vec::new(),
            pending_pipe_reads: Vec::new(),
            next_async_id: 1,
            in_compound: false,
            over_quic: false,
            logged_in: Arc::default(),
            config,
            negotiated: None,
            preauth: PreauthHash::default(),
            sessions: HashMap::new(),
            window: SequenceWindow::default(),
            logged_off: Vec::new(),
        }
    }

    /// Runs `f` with every session of the server in [`Connection::sessions`]: the connections handle their
    /// requests one at a time, and see each other's changes to the sessions they share.
    pub(crate) fn with_sessions<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let table = Arc::clone(&self.shared_sessions);
        let mut sessions = table.lock();
        core::mem::swap(&mut self.sessions, &mut *sessions);
        let result = f(self);
        core::mem::swap(&mut self.sessions, &mut *sessions);
        result
    }

    /// A session this connection is a channel of.
    pub(crate) fn channel_session(&self, session_id: u64) -> Option<&Session> {
        self.sessions
            .get(&session_id)
            .filter(|session| session.channels.contains_key(&self.id))
    }

    pub(crate) fn channel_session_mut(&mut self, session_id: u64) -> Option<&mut Session> {
        let id = self.id;
        self.sessions
            .get_mut(&session_id)
            .filter(|session| session.channels.contains_key(&id))
    }

    pub(crate) fn negotiated(&self) -> Result<&Negotiated, Fail> {
        self.negotiated
            .as_ref()
            .ok_or(Fail::Disconnect("request before NEGOTIATE"))
    }

    pub(crate) fn allocate_async_id(&mut self) -> u64 {
        let id = self.next_async_id;
        self.next_async_id += 1;
        id
    }

    /// The interim response of a request completed later, and the request to complete.
    pub(crate) fn go_async(
        &mut self,
        header: &Header,
        command: Command,
        file_id: FileId,
        encrypted: bool,
    ) -> Result<(AsyncRequest, Reply), NtStatus> {
        let pending = self.pending_creates.len()
            + self.pending_locks.len()
            + self.pending_notifies.len()
            + self.pending_pipe_reads.len();
        if pending >= MAX_PENDING {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let async_id = self.allocate_async_id();
        debug!(async_id, message_id = header.message_id, ?command, "pending");
        let request = AsyncRequest {
            command,
            async_id,
            message_id: header.message_id,
            session_id: header.session_id,
            tree_id: header.tree_id,
            file_id,
            encrypted,
            signed: header.flags.contains(HeaderFlags::SIGNED),
            credit_charge: header.credit_charge,
        };
        let mut reply = Reply::with_status(NtStatus::PENDING, ResponseBody::Error(ErrorResponse::default()));
        reply.async_id = Some(async_id);
        Ok((request, reply))
    }

    /// Completes the pending requests that can be: returns the response frames.
    fn complete_pending(&mut self) -> Result<Vec<Vec<u8>>, Disconnect> {
        let mut frames = self.retry_pending_locks()?;
        frames.extend(self.complete_notifies()?);
        frames.extend(self.complete_pipe_reads()?);
        frames.extend(self.retry_pending_creates()?);
        Ok(frames)
    }

    /// Runs again the CREATEs whose breaks were acknowledged or timed out.
    fn retry_pending_creates(&mut self) -> Result<Vec<Vec<u8>>, Disconnect> {
        let now = Instant::now();
        let mut frames = Vec::new();
        let mut index = 0;
        while index < self.pending_creates.len() {
            let mut pending = self.pending_creates.remove(index);
            if pending.deadline <= now {
                self.oplocks.expire(&pending.path, now);
            }
            let request = pending.request;
            let result = self.create(
                request.session_id,
                request.tree_id,
                &pending.create,
                pending.dfs_operation,
                true,
                false,
            );
            let (status, body) = match result {
                Ok(reply) => (reply.status, reply.body),
                Err(Fail::Status(status)) => (status, ResponseBody::Error(ErrorResponse::default())),
                Err(Fail::Disconnect(reason)) => return Err(Disconnect(reason)),
                Err(Fail::Wait { path, deadline }) => {
                    pending.path = path;
                    pending.deadline = deadline;
                    self.pending_creates.insert(index, pending);
                    index += 1;
                    continue;
                }
            };
            debug!(async_id = request.async_id, %status, "pending create completed");
            if let Some(frame) = self.complete_async(&request, status, body)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// An oplock or lease break notification ([MS-SMB2] 3.3.4.6, 3.3.4.7): not signed, encrypted when the open
    /// needs it.
    fn encode_notice(&self, notice: &Notice) -> Result<Option<Vec<u8>>, Disconnect> {
        let session = self.channel_session(notice.session_id).filter(|s| s.is_valid());
        let encrypt = notice.encrypt && session.is_some_and(|s| s.keys.is_some());
        let header = Header {
            credit_charge: 0,
            status: NtStatus::SUCCESS,
            command: Command::OplockBreak as u16,
            credits: 0,
            flags: HeaderFlags::empty(),
            next_command: 0,
            message_id: UNSOLICITED_MESSAGE_ID,
            async_id: 0,
            tree_id: 0,
            // Lease breaks carry no session ([MS-SMB2] 3.3.4.7).
            session_id: match notice.body {
                OplockBreakResponse::Oplock(_) => notice.session_id,
                _ => 0,
            },
            signature: [0; 16],
        };
        let bytes = Message::response(header, ResponseBody::OplockBreak(notice.body))
            .encode()
            .map_err(|_| Disconnect("failed to encode a break notification"))?;
        self.seal(
            vec![Outgoing {
                bytes,
                sign: None,
                compress: false,
            }],
            encrypt.then_some(notice.session_id),
        )
        .map(Some)
    }

    /// Buffers a change in the watches it concerns.
    fn record_change(&mut self, change: &Change) {
        for session in self.sessions.values_mut() {
            for open in session.opens.values_mut() {
                if let Some(watch) = open.watch.as_mut() {
                    watch.record(change);
                }
            }
        }
    }

    /// Changes were missed: every watch reports an overflow.
    fn lose_changes(&mut self) {
        warn!("change notifications lost");
        for session in self.sessions.values_mut() {
            for open in session.opens.values_mut() {
                if let Some(watch) = open.watch.as_mut() {
                    watch.overflow = true;
                    watch.buffered.clear();
                }
            }
        }
    }

    /// Answers the CHANGE_NOTIFY requests whose watch has changes, and those whose handle was closed
    /// (`STATUS_NOTIFY_CLEANUP`, [MS-SMB2] 3.3.5.10).
    fn complete_notifies(&mut self) -> Result<Vec<Vec<u8>>, Disconnect> {
        let mut frames = Vec::new();
        let mut index = 0;
        while index < self.pending_notifies.len() {
            let pending = &self.pending_notifies[index];
            let (request, output) = (pending.request, pending.output_buffer_length);
            let watch = self
                .sessions
                .get_mut(&request.session_id)
                .and_then(|s| s.opens.get_mut(&request.file_id.volatile))
                .map(|open| open.watch.as_mut());
            let (status, body) = match watch {
                None => (
                    NtStatus::NOTIFY_CLEANUP,
                    ResponseBody::ChangeNotify(OutputBufferResponse::default()),
                ),
                Some(Some(watch)) if watch.marked_deleted => {
                    (NtStatus::DELETE_PENDING, ResponseBody::Error(ErrorResponse::default()))
                }
                Some(Some(watch)) if watch.has_news() => crate::handlers::notify_response(watch, output),
                Some(_) => {
                    index += 1;
                    continue;
                }
            };
            self.pending_notifies.remove(index);
            debug!(async_id = request.async_id, %status, "change notify completed");
            if let Some(frame) = self.complete_async(&request, status, body)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// Answers the pending pipe READs whose pipe has a message now (after a write to it, say), and those whose
    /// handle was closed (`STATUS_PIPE_BROKEN`).
    fn complete_pipe_reads(&mut self) -> Result<Vec<Vec<u8>>, Disconnect> {
        let mut frames = Vec::new();
        let mut index = 0;
        while index < self.pending_pipe_reads.len() {
            let PendingPipeRead {
                request,
                length,
                transceive,
            } = self.pending_pipe_reads[index];
            let pipe = self
                .sessions
                .get_mut(&request.session_id)
                .and_then(|s| s.opens.get_mut(&request.file_id.volatile))
                .and_then(|open| open.pipe.as_mut());
            let (status, body) = match pipe {
                None => (NtStatus::PIPE_BROKEN, ResponseBody::Error(ErrorResponse::default())),
                Some(pipe) => match pipe.read(length as usize) {
                    Some((data, more)) => match transceive {
                        None => crate::handlers::pipe_read_response(data, more),
                        Some(ctl_code) => crate::handlers::transceive_response(ctl_code, request.file_id, data, more),
                    },
                    None => {
                        index += 1;
                        continue;
                    }
                },
            };
            self.pending_pipe_reads.remove(index);
            debug!(async_id = request.async_id, %status, "pipe read completed");
            if let Some(frame) = self.complete_async(&request, status, body)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// Grants the pending locks whose range is now free (and cancels those whose open is gone); returns the
    /// response frames.
    fn retry_pending_locks(&mut self) -> Result<Vec<Vec<u8>>, Disconnect> {
        let mut frames = Vec::new();
        let mut index = 0;
        while index < self.pending_locks.len() {
            let pending = &self.pending_locks[index];
            // The path of the open now: it may have been renamed.
            let path = self
                .channel_session(pending.request.session_id)
                .and_then(|s| s.opens.get(&pending.request.file_id.volatile))
                .map(|open| open.path.as_path());
            let status = if path.is_none() {
                NtStatus::CANCELLED
            } else if path.is_some_and(|path| self.locks.try_lock(path, pending.owner, &[pending.range])) {
                NtStatus::SUCCESS
            } else {
                index += 1;
                continue;
            };
            let pending = self.pending_locks.remove(index);
            if status == NtStatus::SUCCESS
                && let Some(sequence) = pending.sequence
                && let Some(session) = self.channel_session_mut(pending.request.session_id)
                && let Some(open) = session.opens.get_mut(&pending.request.file_id.volatile)
            {
                open.lock_sequences.succeeded(sequence);
            }
            debug!(async_id = pending.request.async_id, %status, "pending lock completed");
            let body = if status == NtStatus::SUCCESS {
                ResponseBody::Lock
            } else {
                ResponseBody::Error(ErrorResponse::default())
            };
            if let Some(frame) = self.complete_async(&pending.request, status, body)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// The final response of an asynchronous request ([MS-SMB2] 3.3.4.2).
    fn complete_async(
        &mut self,
        pending: &AsyncRequest,
        status: NtStatus,
        body: ResponseBody,
    ) -> Result<Option<Vec<u8>>, Disconnect> {
        if let Some(counted) = self.counted.remove(&pending.async_id) {
            self.uncount(counted);
        }
        let Some(session) = self.channel_session(pending.session_id) else {
            return Ok(None);
        };
        let header = Header {
            credit_charge: pending.credit_charge,
            status,
            command: pending.command as u16,
            credits: 0,
            flags: HeaderFlags::ASYNC_COMMAND,
            next_command: 0,
            message_id: pending.message_id,
            async_id: pending.async_id,
            tree_id: pending.tree_id,
            session_id: pending.session_id,
            signature: [0; 16],
        };
        let bytes = Message::response(header, body)
            .encode()
            .map_err(|_| Disconnect("failed to encode a response"))?;
        let sign = (!pending.encrypted && session.is_valid() && (pending.signed || session.signing_required))
            .then(|| session.signer(self.id).cloned())
            .flatten();
        let encrypted_session = pending.encrypted.then_some(pending.session_id);
        self.seal(
            vec![Outgoing {
                bytes,
                sign,
                compress: false,
            }],
            encrypted_session,
        )
        .map(Some)
    }

    /// SMB2 CANCEL ([MS-SMB2] 3.3.5.16): completes the matching pending request with `STATUS_CANCELLED`.
    fn cancel(&mut self, header: &Header, raw: &[u8]) -> Result<Option<Vec<u8>>, Disconnect> {
        if header.flags.contains(HeaderFlags::SIGNED)
            && let Some(signer) = self.channel_session(header.session_id).and_then(|s| s.signer(self.id))
            && !signer.verify(raw)
        {
            warn!(session_id = header.session_id, "bad signature on CANCEL");
            return Ok(None);
        }
        let matches = |p: &AsyncRequest| {
            p.session_id == header.session_id
                && if header.is_async() {
                    p.async_id == header.async_id
                } else {
                    p.message_id == header.message_id
                }
        };
        let request = if let Some(position) = self.pending_locks.iter().position(|p| matches(&p.request)) {
            self.pending_locks.remove(position).request
        } else if let Some(position) = self.pending_notifies.iter().position(|p| matches(&p.request)) {
            self.pending_notifies.remove(position).request
        } else if let Some(position) = self.pending_pipe_reads.iter().position(|p| matches(&p.request)) {
            self.pending_pipe_reads.remove(position).request
        } else if let Some(position) = self.pending_creates.iter().position(|p| matches(&p.request)) {
            self.pending_creates.remove(position).request
        } else {
            debug!(
                message_id = header.message_id,
                async_id = header.async_id,
                "nothing to cancel"
            );
            return Ok(None);
        };
        debug!(async_id = request.async_id, "request cancelled");
        let body = ResponseBody::Error(ErrorResponse::default());
        self.complete_async(&request, NtStatus::CANCELLED, body)
    }

    /// Closes connection `id` (another one of this server).
    pub(crate) fn close_connection(&self, id: u64) {
        if let Some(closer) = self.shared_sessions.closers().get(&id) {
            closer.notify_one();
        }
    }

    pub(crate) fn allocate_session_id(&self) -> u64 {
        self.shared_sessions.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Handles one transport frame; returns the response frame payload, if any.
    fn handle_frame(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, Disconnect> {
        let kind = FrameKind::detect(frame).map_err(|_| Disconnect("unrecognized frame"))?;
        let (plain, encrypted_session): (Cow<'_, [u8]>, Option<u64>) = match kind {
            FrameKind::Smb2 => (Cow::Borrowed(frame), None),
            FrameKind::Transform => {
                let session_id = transform_session_id(frame).ok_or(Disconnect("short transform header"))?;
                let key = self
                    .channel_session(session_id)
                    .and_then(|s| s.keys.as_ref())
                    .and_then(|k| k.client_to_server.as_ref())
                    .ok_or(Disconnect("encrypted message for an unknown session"))?;
                let plain = key.decrypt(frame).map_err(|_| Disconnect("decryption failed"))?;
                (Cow::Owned(plain), Some(session_id))
            }
            FrameKind::Compressed => (Cow::Owned(self.decompress(frame)?), None),
            FrameKind::Smb1 => return self.smb1_negotiate(frame).map(Some),
        };
        // A compressed message inside an encrypted one ([MS-SMB2] 3.3.5.2.1.1).
        let plain = if encrypted_session.is_some() && plain.starts_with(&COMPRESSION_PROTOCOL_ID) {
            Cow::Owned(self.decompress(&plain)?)
        } else {
            plain
        };

        let messages = split_compound(&plain).map_err(|_| Disconnect("malformed compound"))?;
        if let Some(session_id) = encrypted_session {
            check_encrypted_session(&messages, session_id)?;
        }
        // CANCEL is answered (if at all) by the response of the request it cancels.
        if let [message] = messages.as_slice()
            && let Ok(header) = Header::decode(&mut ironsmb_core::ReadCursor::new(message))
            && header.command() == Some(Command::Cancel)
        {
            return self.cancel(&header, message);
        }
        // The whole chain is paid with the credits the client holds now: those granted with its responses have not
        // reached it yet.
        let charged: u32 = messages
            .iter()
            .filter_map(|message| Header::decode(&mut ironsmb_core::ReadCursor::new(message)).ok())
            .filter(|header| header.command() != Some(Command::Cancel))
            .map(|header| u32::from(header.credit_charge.max(1)))
            .sum();
        if charged > self.window.credits() {
            return Err(Disconnect("requests beyond the credits granted"));
        }
        self.in_compound = messages.len() > 1;
        let mut state = CompoundState::default();
        let mut outgoing = Vec::with_capacity(messages.len());
        for message in messages {
            if let Some(response) = self.handle_message(message, encrypted_session.is_some(), &mut state)? {
                outgoing.push(response);
            }
        }

        let result = if outgoing.is_empty() {
            None
        } else {
            Some(self.seal(outgoing, encrypted_session)?)
        };
        for session_id in std::mem::take(&mut self.logged_off) {
            // With what a request after the LOGOFF in its frame opened.
            self.remove_session(session_id);
        }
        Ok(result)
    }

    /// The answer to an SMB1 NEGOTIATE that offers SMB2 ([MS-SMB2] 3.3.5.3): the client negotiates again, in SMB2,
    /// unless SMB 2.0.2 is all there is.
    fn smb1_negotiate(&mut self, frame: &[u8]) -> Result<Vec<u8>, Disconnect> {
        const UNSUPPORTED: Disconnect = Disconnect("SMB1 is not supported");

        let request = NegotiateRequest::from_smb1(frame).ok_or(UNSUPPORTED)?;
        if self.negotiated.is_some() || !self.window.take(0, 1) {
            return Err(Disconnect("an SMB1 NEGOTIATE on a connection that has begun"));
        }
        let body = if request.dialects.contains(&Dialect::WILDCARD)
            && self.config.dialects.iter().any(|d| *d >= Dialect::SMB_2_1)
        {
            self.wildcard_response()
        } else {
            self.negotiate(&request).map_err(|_| UNSUPPORTED)?.body
        };
        let mut header = Header {
            command: Command::Negotiate as u16,
            flags: HeaderFlags::SERVER_TO_REDIR,
            ..Header::default()
        };
        header.credits = self.grant_credits(&header);
        Message::response(header, body)
            .encode()
            .map_err(|_| Disconnect("failed to encode a response"))
    }

    /// Decompresses a compressed request ([MS-SMB2] 3.3.5.2.1.2).
    fn decompress(&self, frame: &[u8]) -> Result<Vec<u8>, Disconnect> {
        let context = self
            .negotiated
            .as_ref()
            .and_then(|n| n.compression.as_ref())
            .ok_or(Disconnect("compressed message without negotiated compression"))?;
        let max = usize::try_from(self.negotiated.as_ref().map_or(0, |n| n.max_io))
            .unwrap_or(usize::MAX)
            .saturating_add(64 * 1024);
        decompress_message(frame, context, max).map_err(|error| {
            debug!(%error, "decompression failed");
            Disconnect("invalid compressed message")
        })
    }

    /// Compresses a response chain when one of its responses asked for it and that makes it smaller.
    fn compress(&self, chain: Vec<u8>, wanted: bool) -> Vec<u8> {
        let context = self.negotiated.as_ref().and_then(|n| n.compression.as_ref());
        match context {
            // The header and the fixed part of the READ response stay uncompressed, as Windows does.
            Some(context) if wanted => compress_message(&chain, HEADER_SIZE + 16, context).unwrap_or(chain),
            _ => chain,
        }
    }

    /// Chains, signs, compresses and encrypts the responses of a frame.
    fn seal(&self, outgoing: Vec<Outgoing>, encrypted_session: Option<u64>) -> Result<Vec<u8>, Disconnect> {
        let compress = outgoing.iter().any(|o| o.compress);
        let (mut messages, signers): (Vec<Vec<u8>>, Vec<Option<Signer>>) =
            outgoing.into_iter().map(|o| (o.bytes, o.sign)).unzip();
        chain_compound(&mut messages);

        if let Some(session_id) = encrypted_session {
            let key = self
                .channel_session(session_id)
                .and_then(|s| s.keys.as_ref())
                .and_then(|k| k.server_to_client.as_ref())
                .ok_or(Disconnect("no encryption key"))?;
            let chain = self.compress(messages.concat(), compress);
            return key
                .encrypt(session_id, &chain)
                .map_err(|_| Disconnect("encryption failed"));
        }

        for (message, signer) in messages.iter_mut().zip(signers) {
            let Some(signer) = signer else { continue };
            let flags = u32::from_le_bytes([
                message[FLAGS_OFFSET],
                message[FLAGS_OFFSET + 1],
                message[FLAGS_OFFSET + 2],
                message[FLAGS_OFFSET + 3],
            ]) | HeaderFlags::SIGNED.bits();
            message[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_le_bytes());
            signer.sign(message).map_err(|_| Disconnect("signing failed"))?;
        }
        Ok(self.compress(messages.concat(), compress))
    }

    /// The credits granted with the response to `header`, whose charge its request already spent.
    fn grant_credits(&mut self, header: &Header) -> u16 {
        let requested = u32::from(header.credits.max(1));
        let mut grant = requested.min(self.config.max_credits.saturating_sub(self.window.credits()));
        if self.window.credits() + grant == 0 {
            grant = 1;
        }
        self.window.grant(grant);
        u16::try_from(grant).unwrap_or(u16::MAX)
    }

    fn handle_message(
        &mut self,
        raw: &[u8],
        encrypted: bool,
        state: &mut CompoundState,
    ) -> Result<Option<Outgoing>, Disconnect> {
        let (mut header, body) = match Message::decode_request(raw) {
            Ok(message) => (message.header, Some(message.body)),
            Err(error) => {
                let mut cursor = ironsmb_core::ReadCursor::new(raw);
                let header = Header::decode(&mut cursor).map_err(|_| Disconnect("malformed header"))?;
                debug!(%error, command = header.command, "malformed request");
                (header, None)
            }
        };
        if header.is_response() {
            return Err(Disconnect("response sent to the server"));
        }

        let related = header.flags.contains(HeaderFlags::RELATED_OPERATIONS);
        if related {
            header.session_id = state.session_id;
            header.tree_id = state.tree_id;
            if !state.started {
                // [MS-SMB2] 3.3.5.2.7.2: related to nothing.
                state.failed = Some(NtStatus::INVALID_PARAMETER);
            }
        } else {
            state.failed = None;
            state.file_id = None;
        }
        state.started = true;
        let named = body.as_ref().and_then(named_file_id);
        if related && named == Some(FileId::RELATED) && state.file_id.is_none() && state.failed.is_none() {
            state.failed = Some(NtStatus::INVALID_HANDLE);
        }
        let command = header.command();
        let signed = header.flags.contains(HeaderFlags::SIGNED);
        trace!(
            ?command,
            message_id = header.message_id,
            session_id = header.session_id,
            "request"
        );

        if command == Some(Command::Cancel) {
            return Ok(None);
        }
        // [MS-SMB2] 3.3.5.2.3: a request spends the credits it is charged (CANCEL spends none); a client spending
        // credits it was not granted is ended, so it cannot pile up requests (pending ones especially).
        // The message ids it takes must be granted, and new.
        if !self.window.take(header.message_id, header.credit_charge) {
            return Err(Disconnect("a message id not granted, or used before"));
        }
        // [MS-SMB2] 3.3.5.2.6.
        if command.is_none() {
            return Err(Disconnect("unknown command"));
        }
        if self.negotiated.is_none() && command != Some(Command::Negotiate) {
            return Err(Disconnect("request before NEGOTIATE"));
        }

        let result = match body {
            None => Err(Fail::Status(NtStatus::INVALID_PARAMETER)),
            Some(_) if related && state.failed.is_some() => {
                Err(Fail::Status(state.failed.unwrap_or(NtStatus::INVALID_PARAMETER)))
            }
            // [MS-SMB2] 3.3.5.2.5: the charge covers the payload.
            Some(body)
                if body.credit_charge() > header.credit_charge.max(1)
                    && self.negotiated.as_ref().is_some_and(|n| n.dialect >= Dialect::SMB_2_1) =>
            {
                Err(Fail::Status(NtStatus::INVALID_PARAMETER))
            }
            // [MS-SMB2] 3.3.5.2.4: nothing to sign a NEGOTIATE with.
            Some(RequestBody::Negotiate(_)) if signed => Err(Fail::Status(NtStatus::INVALID_PARAMETER)),
            // [MS-SMB2] 3.3.5.15, 3.3.5.18, 3.3.5.19, 3.3.5.20: no response larger than `MaxTransactSize`.
            Some(
                body @ (RequestBody::Ioctl(_)
                | RequestBody::QueryDirectory(_)
                | RequestBody::QueryInfo(_)
                | RequestBody::ChangeNotify(_)
                | RequestBody::SetInfo(_)),
            ) if self
                .negotiated
                .as_ref()
                .is_some_and(|n| body.payload_size() > n.max_io as usize) =>
            {
                Err(Fail::Status(NtStatus::INVALID_PARAMETER))
            }
            Some(body) => self.check_and_dispatch(raw, &header, body, encrypted, signed, state),
        };

        let reply = match result {
            Ok(reply) => reply,
            Err(Fail::Status(status)) => {
                if command == Some(Command::Create) {
                    state.failed = Some(status);
                }
                Reply::with_status(status, ResponseBody::Error(ErrorResponse::default()))
            }
            Err(Fail::Disconnect(reason)) => return Err(Disconnect(reason)),
            Err(Fail::Wait { .. }) => return Err(Disconnect("unexpected wait")),
        };

        let mut response_header = Header {
            credit_charge: header.credit_charge,
            status: reply.status,
            command: header.command,
            credits: self.grant_credits(&header),
            flags: header.flags & HeaderFlags::RELATED_OPERATIONS,
            next_command: 0,
            message_id: header.message_id,
            async_id: 0,
            tree_id: reply.tree_id.unwrap_or(header.tree_id),
            session_id: reply.session_id.unwrap_or(header.session_id),
            signature: [0; 16],
        };
        if header.flags.contains(HeaderFlags::PRIORITY_MASK) {
            response_header.flags |= header.flags & HeaderFlags::PRIORITY_MASK;
        }
        if let Some(async_id) = reply.async_id {
            response_header.flags |= HeaderFlags::ASYNC_COMMAND;
            response_header.async_id = async_id;
        }
        state.session_id = response_header.session_id;
        state.tree_id = response_header.tree_id;
        if let Some(file_id) = reply.file_id.or(named).filter(|&id| id != FileId::RELATED) {
            state.file_id = Some(file_id);
        }

        let session_id = response_header.session_id;
        let reply_signer = reply.signer;
        let bytes = Message::response(response_header, reply.body)
            .encode()
            .map_err(|_| Disconnect("failed to encode a response"))?;

        self.after_response(command, reply.status, session_id, raw, &bytes);

        // Interim responses are not signed ([MS-SMB2] 3.3.4.1.1).
        let sign = if encrypted || reply.async_id.is_some() {
            None
        } else if reply_signer.is_some() {
            reply_signer
        } else {
            let session = self.channel_session(session_id).filter(|s| s.keys.is_some());
            match session {
                Some(session) if reply.force_sign || (session.is_valid() && (signed || session.signing_required)) => {
                    session.signer(self.id).cloned()
                }
                _ => None,
            }
        };
        // [MS-SMB2] 3.3.5.12: a READ with SMB2_READFLAG_REQUEST_COMPRESSED gets a compressed response.
        let compress = command == Some(Command::Read)
            && raw
                .get(HEADER_SIZE + 3)
                .is_some_and(|flags| flags & ReadRequest::FLAG_REQUEST_COMPRESSED != 0);
        Ok(Some(Outgoing { bytes, sign, compress }))
    }

    /// Updates the preauthentication hashes with the NEGOTIATE and SESSION_SETUP exchanges (3.1.1).
    fn after_response(
        &mut self,
        command: Option<Command>,
        status: NtStatus,
        session_id: u64,
        raw: &[u8],
        bytes: &[u8],
    ) {
        if self.negotiated.as_ref().is_none_or(|n| n.dialect != Dialect::SMB_3_1_1) {
            return;
        }
        match command {
            Some(Command::Negotiate) if status == NtStatus::SUCCESS => {
                self.preauth = PreauthHash::default();
                self.preauth.update(raw);
                self.preauth.update(bytes);
            }
            Some(Command::SessionSetup) if status == NtStatus::MORE_PROCESSING_REQUIRED => {
                // Not for a reauthentication: the keys are already derived.
                if let Some(binding) = self.bindings.get_mut(&session_id) {
                    // The session's key signs these responses: the client hashes them signed, as received.
                    let mut signed = bytes.to_vec();
                    let flags = u32::from_le_bytes([
                        signed[FLAGS_OFFSET],
                        signed[FLAGS_OFFSET + 1],
                        signed[FLAGS_OFFSET + 2],
                        signed[FLAGS_OFFSET + 3],
                    ]) | HeaderFlags::SIGNED.bits();
                    signed[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_le_bytes());
                    let signer = self
                        .sessions
                        .get(&session_id)
                        .and_then(|s| s.keys.as_ref())
                        .map(|k| &k.signer);
                    if signer.is_some_and(|signer| signer.sign(&mut signed).is_ok()) {
                        binding.preauth.update(&signed);
                    }
                } else if let Some(session) = self.channel_session_mut(session_id)
                    && session.keys.is_none()
                {
                    session.preauth.update(bytes);
                }
            }
            _ => {}
        }
    }

    /// Applies the session, signing, encryption and tree checks, then runs the command.
    fn check_and_dispatch(
        &mut self,
        raw: &[u8],
        header: &Header,
        body: RequestBody,
        encrypted: bool,
        signed: bool,
        state: &CompoundState,
    ) -> HandlerResult {
        let needs_session = !matches!(
            body,
            RequestBody::Negotiate(_) | RequestBody::SessionSetup(_) | RequestBody::Echo
        );

        // A binding is signed with the session's key, which the SESSION_SETUP handler checks.
        let binding = matches!(&body, RequestBody::SessionSetup(r) if r.flags.contains(SessionSetupFlags::BINDING));
        // [MS-SMB2] 3.3.5.7: the TREE_CONNECT of SMB 3.1.1 authenticates the connection, whatever signing it uses.
        let protected = encrypted || signed;
        if matches!(body, RequestBody::TreeConnect(_))
            && !protected
            && self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.dialect == Dialect::SMB_3_1_1)
            && !self.channel_session(header.session_id).is_some_and(|s| s.unproven)
        {
            return Err(Fail::Disconnect("an unsigned TREE_CONNECT"));
        }
        if let Some(session) = self.channel_session(header.session_id) {
            if signed
                && !encrypted
                && !binding
                && let Some(signer) = session.signer(self.id)
                && !signer.verify(raw)
            {
                warn!(session_id = header.session_id, "bad signature");
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            if (needs_session || session.is_reauthenticating()) && session.keys.is_some() && !encrypted {
                if session.encrypt_data {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                if session.signing_required && !signed {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
            }
            // [MS-SMB2] 3.3.5.2.9: an expired session only accepts LOGOFF, CLOSE and LOCK (and reauthentication).
            if session.is_valid()
                && session.is_expired()
                && !matches!(
                    body,
                    RequestBody::Logoff | RequestBody::Close(_) | RequestBody::Lock(_) | RequestBody::SessionSetup(_)
                )
            {
                debug!(session_id = header.session_id, "session expired");
                return Err(NtStatus::NETWORK_SESSION_EXPIRED.into());
            }
        }

        if needs_session {
            let session = self
                .channel_session(header.session_id)
                // [MS-SMB2] 3.3.5.2.9: these three go on during a reauthentication.
                .filter(|s| {
                    let goes_on = matches!(body, RequestBody::Logoff | RequestBody::Close(_) | RequestBody::Lock(_));
                    s.is_valid() || (goes_on && s.is_reauthenticating())
                })
                .ok_or(NtStatus::USER_SESSION_DELETED)?;
            let needs_tree = !matches!(body, RequestBody::Logoff | RequestBody::TreeConnect(_));
            if needs_tree {
                let tree = session
                    .trees
                    .get(&header.tree_id)
                    .ok_or(NtStatus::NETWORK_NAME_DELETED)?;
                if tree.encrypt && !encrypted {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
            }
        }

        let file_id = |id: FileId| {
            if id == FileId::RELATED {
                state.file_id.unwrap_or(id)
            } else {
                id
            }
        };
        let sid = header.session_id;
        let tid = header.tree_id;
        let counted = match request_file_id(&body) {
            Some(id) => self.verify_channel_sequence(sid, file_id(id), header, &body)?,
            None => None,
        };
        // An open that was used is no longer one whose CREATE went unanswered: that CREATE is not replayed any more.
        let used = match &body {
            RequestBody::Close(_) => None,
            RequestBody::OplockBreak(OplockBreakRequest::Oplock(ack)) => Some(ack.file_id),
            body => named_file_id(body),
        };
        if let Some(used) = used
            && let Ok(session) = self.session(sid)
            && let Some(open) = session.opens.get_mut(&file_id(used).volatile)
        {
            open.replay_guid = None;
        }
        let result = self.dispatch_request(raw, header, body, encrypted, sid, tid, file_id);
        if let Some(counted) = counted {
            match &result {
                Ok(Reply {
                    async_id: Some(async_id),
                    ..
                }) => {
                    self.counted.insert(*async_id, counted);
                }
                _ => self.uncount(counted),
            }
        }
        result
    }

    #[expect(clippy::too_many_arguments, reason = "the parts of a checked request")]
    fn dispatch_request(
        &mut self,
        raw: &[u8],
        header: &Header,
        body: RequestBody,
        encrypted: bool,
        sid: u64,
        tid: u32,
        file_id: impl Fn(FileId) -> FileId,
    ) -> HandlerResult {
        match body {
            RequestBody::Negotiate(request) => self.negotiate(&request),
            RequestBody::SessionSetup(request) => self.session_setup(raw, header, &request),
            RequestBody::Logoff => self.logoff(sid),
            RequestBody::TreeConnect(request) => self.tree_connect(sid, &request),
            RequestBody::TreeDisconnect => self.tree_disconnect(sid, tid),
            RequestBody::Create(request) => {
                let dfs_operation = header.flags.contains(HeaderFlags::DFS_OPERATIONS);
                let may_wait = !self.in_compound;
                let replay = header.flags.contains(HeaderFlags::REPLAY_OPERATION);
                match self.create(sid, tid, &request, dfs_operation, may_wait, replay) {
                    Err(Fail::Wait { path, deadline }) => {
                        let (pending, reply) = self.go_async(header, Command::Create, FileId::default(), encrypted)?;
                        self.pending_creates.push(PendingCreate {
                            request: pending,
                            create: request,
                            dfs_operation,
                            path,
                            deadline,
                        });
                        Ok(reply)
                    }
                    result => result,
                }
            }
            RequestBody::Close(request) => self.close(sid, tid, file_id(request.file_id), request.flags),
            RequestBody::Flush(request) => self.flush(sid, tid, file_id(request.file_id)),
            RequestBody::Read(mut request) => {
                request.file_id = file_id(request.file_id);
                self.read(header, encrypted, &request)
            }
            RequestBody::Write(mut request) => {
                request.file_id = file_id(request.file_id);
                self.write(sid, tid, &request)
            }
            RequestBody::Lock(mut request) => {
                request.file_id = file_id(request.file_id);
                self.lock(header, encrypted, &request)
            }
            RequestBody::Ioctl(mut request) => {
                request.file_id = file_id(request.file_id);
                self.ioctl(header, encrypted, &request)
            }
            RequestBody::Echo => Ok(Reply::ok(ResponseBody::Echo)),
            RequestBody::QueryDirectory(mut request) => {
                request.file_id = file_id(request.file_id);
                self.query_directory(sid, tid, &request)
            }
            RequestBody::QueryInfo(mut request) => {
                request.file_id = file_id(request.file_id);
                self.query_info(sid, tid, &request)
            }
            RequestBody::SetInfo(mut request) => {
                request.file_id = file_id(request.file_id);
                self.set_info(sid, tid, &request)
            }
            RequestBody::ChangeNotify(mut request) => {
                request.file_id = file_id(request.file_id);
                self.change_notify(header, encrypted, &request)
            }
            RequestBody::OplockBreak(request) => self.oplock_break(sid, tid, &request),
            RequestBody::Cancel => Err(NtStatus::INVALID_PARAMETER.into()),
        }
    }

    pub(crate) fn session(&mut self, session_id: u64) -> Result<&mut Session, Fail> {
        self.channel_session_mut(session_id)
            .ok_or(Fail::Status(NtStatus::USER_SESSION_DELETED))
    }

    pub(crate) fn tree(&mut self, session_id: u64, tree_id: u32) -> Result<&mut TreeConnect, Fail> {
        self.session(session_id)?
            .trees
            .get_mut(&tree_id)
            .ok_or(Fail::Status(NtStatus::NETWORK_NAME_DELETED))
    }

    pub(crate) fn open(&mut self, session_id: u64, tree_id: u32, file_id: FileId) -> Result<&mut Open, Fail> {
        self.session(session_id)?
            .opens
            .get_mut(&file_id.volatile)
            .filter(|open| open.tree_id == tree_id && open.persistent == file_id.persistent)
            .ok_or(Fail::Status(NtStatus::FILE_CLOSED))
    }

    /// Closes the opens of a connection that ended, except the durable ones, which wait for their client to
    /// reclaim them ([MS-SMB2] 3.3.7.1).
    fn disconnect(&mut self) {
        let connection = self.id;
        // The requests still outstanding on this connection end with it.
        for (_, counted) in core::mem::take(&mut self.counted) {
            self.uncount(counted);
        }
        // A session with other channels goes on: one of them takes over what this connection held.
        let mut ended = Vec::new();
        for (session_id, session) in &mut self.sessions {
            if session.channels.remove(&connection).is_none() {
                continue;
            }
            let Some(&heir) = session.channels.keys().next() else {
                ended.push(*session_id);
                continue;
            };
            debug!(session_id, heir, "channel lost");
            for (id, open) in &mut session.opens {
                if open.owner == connection {
                    let old = Owner { connection, file: *id };
                    self.locks.rehome(
                        old,
                        Owner {
                            connection: heir,
                            file: *id,
                        },
                    );
                    self.oplocks.rehome(&open.path, old, heir);
                    open.owner = heir;
                }
            }
        }

        // The other sessions end: their opens close (which releases their locks), except the durable ones, which
        // keep their locks.
        let owner = |file| Owner { connection, file };
        let mut durable = Vec::new();
        for session_id in ended {
            let Some(session) = self.sessions.remove(&session_id) else {
                continue;
            };
            for (id, open) in session.opens {
                if open
                    .durable
                    .as_ref()
                    .is_some_and(|d| d.persistent || self.oplocks.durable_qualifies(&open.path, owner(id)))
                {
                    durable.push((id, open));
                } else {
                    finish_open(&self.locks, &self.changes, &self.oplocks, id, open);
                }
            }
        }
        let keep: Vec<Owner> = durable.iter().map(|(id, _)| owner(*id)).collect();
        // Breaks in progress end here: what is left may not be enough to stay durable.
        self.oplocks.remove_connection(connection, &keep);
        for (id, mut open) in durable {
            match open.durable.take() {
                Some(info) if info.persistent || self.oplocks.durable_qualifies(&open.path, owner(id)) => {
                    debug!(path = %open.path.display(), "durable open kept");
                    open.search = None;
                    self.durable.park(open, info, owner(id));
                }
                _ => finish_open(&self.locks, &self.changes, &self.oplocks, id, open),
            }
        }
    }

    /// Closes the disconnected durable opens of `path` that a break left without what keeps them durable
    /// ([MS-SMB2] 3.3.4.6).
    pub(crate) fn close_lost_durable(&self, path: &Path) {
        close_lost_durable(&self.durable, &self.locks, &self.changes, &self.oplocks, path);
    }
}

/// The handle that a request names.
fn named_file_id(body: &RequestBody) -> Option<FileId> {
    match body {
        RequestBody::QueryDirectory(request) => Some(request.file_id),
        RequestBody::ChangeNotify(request) => Some(request.file_id),
        RequestBody::Close(request) => Some(request.file_id),
        body => request_file_id(body),
    }
}

/// The open a request works on, for the commands whose ChannelSequence the server verifies.
fn request_file_id(body: &RequestBody) -> Option<FileId> {
    match body {
        RequestBody::Read(r) => Some(r.file_id),
        RequestBody::Write(r) => Some(r.file_id),
        RequestBody::SetInfo(r) => Some(r.file_id),
        RequestBody::QueryInfo(r) => Some(r.file_id),
        RequestBody::Ioctl(r) if r.file_id != FileId::RELATED && r.file_id.volatile != u64::MAX => Some(r.file_id),
        RequestBody::Lock(r) => Some(r.file_id),
        RequestBody::Flush(r) => Some(r.file_id),
        _ => None,
    }
}

impl Connection {
    /// Verifies the ChannelSequence of a request on an open ([MS-SMB2] 3.3.5.2.10): a newer sequence (a channel
    /// was lost) becomes the open's, and the requests of the older one still outstanding are counted apart. A
    /// request that changes the file (WRITE, SET_INFO, IOCTL) fails with `STATUS_FILE_NOT_AVAILABLE` when its
    /// sequence is older than the open's, or when it is a replay while requests of an older sequence are still
    /// outstanding: the original may still be running. Returns what to uncount at the final response.
    fn verify_channel_sequence(
        &mut self,
        session_id: u64,
        id: FileId,
        header: &Header,
        body: &RequestBody,
    ) -> Result<Option<Counted>, Fail> {
        if !self.negotiated()?.dialect.is_smb3() {
            return Ok(None);
        }
        let sequence = (header.status.0 & 0xFFFF) as u16;
        let replay = header.flags.contains(HeaderFlags::REPLAY_OPERATION);
        let modifies = matches!(
            body,
            RequestBody::Write(_) | RequestBody::SetInfo(_) | RequestBody::Ioctl(_)
        );
        let Some(open) = self
            .channel_session_mut(session_id)
            .and_then(|session| session.opens.get_mut(&id.volatile))
        else {
            return Ok(None);
        };
        let counted = Counted {
            session_id,
            volatile: id.volatile,
            sequence,
        };
        let stale = || {
            debug!(sequence, replay, "stale ChannelSequence");
            Fail::Status(NtStatus::FILE_NOT_AVAILABLE)
        };
        let newer = sequence != open.channel_sequence && sequence.wrapping_sub(open.channel_sequence) <= 0x7FFF;
        if newer {
            open.outstanding_pre += open.outstanding;
            open.channel_sequence = sequence;
            open.outstanding = 0;
        } else if sequence != open.channel_sequence {
            // Older: not counted, as it gets no say in the open's sequence.
            return if modifies { Err(stale()) } else { Ok(None) };
        }
        if replay && open.outstanding_pre > 0 && modifies {
            return Err(stale());
        }
        open.outstanding += 1;
        Ok(Some(counted))
    }

    /// The final response to a counted request was sent ([MS-SMB2] 3.3.4.1).
    fn uncount(&mut self, counted: Counted) {
        let Some(open) = self
            .sessions
            .get_mut(&counted.session_id)
            .and_then(|session| session.opens.get_mut(&counted.volatile))
        else {
            return;
        };
        if counted.sequence == open.channel_sequence {
            open.outstanding = open.outstanding.saturating_sub(1);
        } else {
            open.outstanding_pre = open.outstanding_pre.saturating_sub(1);
        }
    }
}

/// An encrypted message belongs to the session whose key decrypted it ([MS-SMB2] 3.3.5.2.1.1).
fn check_encrypted_session(messages: &[&[u8]], session_id: u64) -> Result<(), Disconnect> {
    for (index, message) in messages.iter().enumerate() {
        let header = Header::decode(&mut ironsmb_core::ReadCursor::new(message))
            .map_err(|_| Disconnect("malformed header in an encrypted message"))?;
        let related = header.flags.contains(HeaderFlags::RELATED_OPERATIONS);
        if related && index == 0 {
            return Err(Disconnect("an encrypted chain starts with a related operation"));
        }
        if !related && header.session_id != session_id {
            return Err(Disconnect("the encrypted message names another session"));
        }
    }
    Ok(())
}
