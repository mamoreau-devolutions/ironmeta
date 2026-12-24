//! The Tokio driver of the terminate-and-reoriginate mode.

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ironsmb_pdu::copychunk::{ResumeKey, decode_resume_key};
use ironsmb_pdu::{
    CloseFlags, CloseRequest, Command, CreateContext, FileId, Header, HeaderFlags, LockFlags, LockRequest, NtStatus,
    RequestBody, ResponseBody, ShareFlags, ShareType, TreeConnectResponse,
    fscc::{OplockLevel, fsctl},
};
use ironsmb_tokio::Session;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::driver::{self, ProxyError, write_frames};
use crate::ending::{Watched, while_moving};
use crate::filter::{Filter, RequestInfo, Verdict, Visibility, is_dfs_share, request_file_id, set_request_file_id};
use crate::pipe::{self, Opened, Pipe, PipeInterceptor, Reader, Taken};
use crate::relay::FrameReader;
use crate::terminate::{Call, Event, InboundConfig, Terminator};

/// How long a call may take before the client gets an interim response: clients time out requests that neither
/// complete nor go async.
const INTERIM_DELAY: Duration = Duration::from_millis(500);

/// The answers that may wait for a client that does not read them, before the proxy stops reading its requests.
const MAX_QUEUED: usize = 16 << 20;

/// The calls that may be without a final answer. Credits do not limit those that got an interim response.
const MAX_CALLS: usize = 1024;

/// Create contexts that tie an open to the client's connection: oplock-free re-origination drops them.
const DROPPED_CONTEXTS: [&[u8]; 5] = [b"RqLs", b"DHnQ", b"DH2Q", b"DHnC", b"DH2C"];

/// How long the proxy waits for the server to disconnect the trees of a client that left.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Tree {
    /// Tells it from another one with its id.
    serial: u64,
    /// The client's session, the only one that may use the tree: they all share the proxy's session.
    session_id: u64,
    share: String,
    encrypt: bool,
    /// The server said that the share is a DFS one.
    dfs: bool,
    response: TreeConnectResponse,
}

#[derive(Debug)]
struct Open {
    /// Tells it from another one with its id.
    serial: u64,
    session_id: u64,
    tree_id: u32,
    share: Option<String>,
    path: String,
    /// A pipe that may be served here.
    pipe: Option<Arc<Pipe>>,
    /// What names it as the source of a copy by the server.
    resume_key: Option<ResumeKey>,
}

impl Open {
    fn service(&self) -> Option<Arc<Taken>> {
        self.pipe.as_ref()?.service()
    }
}

#[derive(Debug, Default)]
struct Tracker {
    trees: HashMap<u32, Tree>,
    opens: HashMap<FileId, Open>,
    last_serial: u64,
}

/// The tree and the open that a request named when it was made: the server may give their ids to others before its
/// answer is seen.
#[derive(Debug, Clone, Copy)]
struct Named {
    tree: Option<u64>,
    open: Option<u64>,
}

impl Tracker {
    fn next_serial(&mut self) -> u64 {
        self.last_serial += 1;
        self.last_serial
    }

    fn named(&self, tree_id: u32, file_id: Option<FileId>) -> Named {
        Named {
            tree: self.trees.get(&tree_id).map(|tree| tree.serial),
            open: file_id.and_then(|id| self.opens.get(&id)).map(|open| open.serial),
        }
    }

    /// Follows the answer to a TREE_DISCONNECT.
    fn disconnected(&mut self, tree_id: u32, named: Named) {
        if self.named(tree_id, None).tree == named.tree {
            self.forget_tree(tree_id);
        }
    }

    /// Follows the answer to a CLOSE.
    fn closed(&mut self, file_id: FileId, named: Named) {
        if self.opens.get(&file_id).map(|open| open.serial) != named.open {
            return;
        }
        let open = self.opens.remove(&file_id);
        if let Some(service) = open.as_ref().and_then(Open::service) {
            service.abandon();
        }
    }

    /// Forgets a tree and its opens, which the server closes with it.
    fn forget_tree(&mut self, tree_id: u32) {
        self.trees.remove(&tree_id);
        self.opens.retain(|_, open| {
            let stays = open.tree_id != tree_id;
            if !stays && let Some(service) = open.service() {
                service.abandon();
            }
            stays
        });
    }

    /// The services of the pipes for which `on` is true.
    fn services(&self, on: impl Fn(&Open) -> bool) -> Vec<Arc<Taken>> {
        self.opens
            .values()
            .filter(|open| on(open))
            .filter_map(Open::service)
            .collect()
    }

    /// Takes out the trees of a session (of all of them for `None`); returns their ids and whether they encrypt.
    fn take_trees(&mut self, session_id: Option<u64>) -> Vec<(u32, bool)> {
        let trees: Vec<(u32, bool)> = self
            .trees
            .iter()
            .filter(|(_, tree)| session_id.is_none_or(|id| tree.session_id == id))
            .map(|(id, tree)| (*id, tree.encrypt))
            .collect();
        for (id, _) in &trees {
            self.forget_tree(*id);
        }
        trees
    }
}

/// The request that undoes what a cancelled one made, and its tree: nobody would close the handle, disconnect the tree
/// or unlock the range. `unlock` gives back what a LOCK took.
fn undo_of(
    unlock: Option<LockRequest>,
    tree_id: u32,
    header: &Header,
    body: &ResponseBody,
) -> Option<(RequestBody, u32)> {
    match body {
        _ if !header.status.is_success() => None,
        ResponseBody::Create(created) => {
            let close = CloseRequest {
                flags: CloseFlags::empty(),
                file_id: created.file_id,
            };
            Some((RequestBody::Close(close), tree_id))
        }
        ResponseBody::TreeConnect(_) => Some((RequestBody::TreeDisconnect, header.tree_id)),
        ResponseBody::Lock => unlock.map(|unlock| (RequestBody::Lock(unlock), tree_id)),
        _ => None,
    }
}

/// Disconnects trees on the server, which closes what is open on them.
async fn disconnect_trees(outbound: &Session, trees: Vec<(u32, bool)>) {
    let disconnect = async {
        for (tree_id, encrypt) in trees {
            let request = outbound.request_raw(RequestBody::TreeDisconnect, tree_id, encrypt, HeaderFlags::empty());
            if let Err(error) = request.await {
                tracing::debug!(%error, tree_id, "cannot disconnect a tree of the client");
            }
        }
    };
    if tokio::time::timeout(CLEANUP_TIMEOUT, disconnect).await.is_err() {
        tracing::warn!("the server did not disconnect the trees of the client in time");
    }
}

struct InFlight {
    call: Call,
    /// Ends this call, not the others of its compound.
    cancel: Arc<Notify>,
    async_id: Arc<Mutex<Option<u64>>>,
    /// The server made it, or it has a message of a pipe that nobody else gets: too late to cancel it.
    committed: bool,
}

/// The answers to write to the client.
#[derive(Clone)]
struct Answers {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// The bytes that wait to be written.
    queued: Arc<AtomicUsize>,
    /// Some were written.
    written: Arc<Notify>,
    /// Some came.
    came: Arc<Notify>,
}

impl Answers {
    fn send(&self, frame: Vec<u8>) {
        self.queued.fetch_add(frame.len(), Ordering::Relaxed);
        self.came.notify_one();
        // The connection is ending when nobody writes any more.
        let _ = self.tx.send(frame);
    }

    /// Waits while the client does not read its answers; `false` when they cannot be written any more.
    async fn room(&self) -> bool {
        while !self.tx.is_closed() && self.queued.load(Ordering::Relaxed) > MAX_QUEUED {
            self.written.notified().await;
        }
        !self.tx.is_closed()
    }
}

type Shared<T> = Arc<Mutex<T>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Terminates a client's connection on the proxy and makes each request again on `outbound`, a session the proxy
/// set up to the server with its own credentials (credential injection). Runs until the client leaves: it closes the
/// connection, or its stream fails; returns the filter.
///
/// The client negotiates with and authenticates to the proxy ([`InboundConfig`]); the filter sees every request
/// in the clear ([`Visibility::Terminated`]) and may deny or rewrite any of them. Opens are made without oplocks,
/// leases or durable handles, which belong to a connection the client does not have.
pub async fn reoriginate<C, F>(
    client: C,
    outbound: Session,
    inbound: Arc<InboundConfig>,
    filter: F,
) -> Result<F, ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + 'static,
    F: Filter + 'static,
{
    run(client, outbound, inbound, filter, None).await
}

/// Like [`reoriginate`], but `pipes` may take over the named pipes the client opens (those of `IPC$`), each at its
/// first write: what the client writes to the pipe and reads from it then goes to the service it returns, not to
/// the server. The filter still sees every request. No service outlives this future.
pub async fn reoriginate_with_pipes<C, F>(
    client: C,
    outbound: Session,
    inbound: Arc<InboundConfig>,
    filter: F,
    pipes: Arc<dyn PipeInterceptor>,
) -> Result<F, ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + 'static,
    F: Filter + 'static,
{
    run(client, outbound, inbound, filter, Some(pipes)).await
}

async fn run<C, F>(
    client: C,
    outbound: Session,
    inbound: Arc<InboundConfig>,
    filter: F,
    pipes: Option<Arc<dyn PipeInterceptor>>,
) -> Result<F, ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + 'static,
    F: Filter + 'static,
{
    let moves = Arc::new(Notify::new());
    let (mut reader, mut writer) = tokio::io::split(Watched::new(Box::pin(client), &moves));
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let tx = Answers {
        tx,
        queued: Arc::default(),
        written: Arc::default(),
        came: Arc::default(),
    };
    let (queued, written) = (Arc::clone(&tx.queued), Arc::clone(&tx.written));
    // Gives whether the client got everything, and may still have something to read.
    let mut writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let size = frame.len();
            if !matches!(write_frames(&mut writer, vec![frame]).await, Ok(true)) {
                drop(rx);
                written.notify_one();
                return false;
            }
            queued.fetch_sub(size, Ordering::Relaxed);
            written.notify_one();
        }
        writer.shutdown().await.is_ok()
    });

    // A larger request would be one the server refuses.
    let mut inbound = Arc::unwrap_or_clone(inbound);
    inbound.max_io_size = inbound.max_io_size.min(outbound.client().max_io_size());
    let login_timeout = inbound.login_timeout;
    let terminator = Arc::new(Mutex::new(Terminator::new(Arc::new(inbound))));
    let filter = Arc::new(Mutex::new(filter));
    let tracker: Shared<Tracker> = Arc::default();
    let in_flight: Shared<HashMap<u64, InFlight>> = Arc::default();
    let mut tasks = JoinSet::new();
    let mut frames = FrameReader::new();
    let mut buf = vec![0u8; 64 * 1024];

    let mut login_deadline = Instant::now().checked_add(login_timeout);

    let result = 'outer: loop {
        // Reap finished calls.
        while let Some(done) = tasks.try_join_next() {
            if let Err(e) = done
                && e.is_panic()
            {
                break 'outer Err(ProxyError::Protocol("a call panicked".to_owned()));
            }
        }
        if lock(&terminator).has_session() {
            login_deadline = None;
        }
        let read = async {
            // A client that does not read its answers gets no more of them.
            if !tx.room().await {
                return 0;
            }
            tokio::select! {
                n = driver::read(&mut reader, &mut buf) => n,
                // A write found out that the client left.
                () = tx.tx.closed() => 0,
            }
        };
        let n = match login_deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, read).await {
                Ok(n) => n,
                Err(_) => {
                    tracing::debug!("closing the client connection: nobody logged in in time");
                    // Nothing is due to it: it ends at once.
                    writer_task.abort();
                    break Ok(());
                }
            },
            None => read.await,
        };
        if n == 0 {
            break Ok(());
        }
        frames.push(&buf[..n]);
        loop {
            let frame = match frames.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(e) => break 'outer Err(e.into()),
            };
            let events = lock(&terminator).receive(&frame);
            for event in events {
                match event {
                    Event::Send(frame) => {
                        tx.send(frame);
                    }
                    Event::Logoff { session_id, answer } => {
                        // Its calls end unanswered: the keys to answer them are gone.
                        lock(&in_flight).retain(|_, flight| {
                            let stays = flight.call.header.session_id != session_id;
                            if !stays {
                                flight.cancel.notify_one();
                                lock(&terminator).abandon(&flight.call, *lock(&flight.async_id));
                            }
                            stays
                        });
                        let services = lock(&tracker).services(|open| open.session_id == session_id);
                        let (outbound, tx, tracker) = (outbound.clone(), tx.clone(), Arc::clone(&tracker));
                        tasks.spawn(async move {
                            pipe::end_all(services).await;
                            let trees = lock(&tracker).take_trees(Some(session_id));
                            disconnect_trees(&outbound, trees).await;
                            tx.send(answer);
                        });
                    }
                    Event::Close(reason) => {
                        tracing::debug!(reason, "closing the client connection");
                        break 'outer Ok(());
                    }
                    Event::Cancel { message_id, async_id } => {
                        let found = {
                            let mut in_flight = lock(&in_flight);
                            let key = in_flight
                                .iter()
                                .find(|(id, f)| match async_id {
                                    _ if f.committed => false,
                                    // The client gave up what these close: were they not made, it would stay open on
                                    // the server.
                                    _ if matches!(f.call.body, RequestBody::Close(_) | RequestBody::TreeDisconnect) => {
                                        false
                                    }
                                    Some(a) => *lock(&f.async_id) == Some(a),
                                    None => **id == message_id,
                                })
                                .map(|(id, _)| *id);
                            key.and_then(|k| in_flight.remove(&k))
                        };
                        if let Some(flight) = found {
                            flight.cancel.notify_one();
                            let async_id = *lock(&flight.async_id);
                            if let Ok(frame) =
                                lock(&terminator).respond_error(&flight.call, NtStatus::CANCELLED, async_id)
                            {
                                tx.send(frame);
                            }
                        }
                    }
                    Event::Calls(calls) => {
                        let groups: Vec<Vec<Call>> = if calls.iter().any(|c| c.related) {
                            vec![calls]
                        } else {
                            calls.into_iter().map(|c| vec![c]).collect()
                        };
                        for group in groups {
                            if lock(&in_flight).len() + group.len() > MAX_CALLS {
                                for call in &group {
                                    let status = NtStatus::INSUFFICIENT_RESOURCES;
                                    if let Ok(frame) = lock(&terminator).respond_error(call, status, None) {
                                        tx.send(frame);
                                    }
                                }
                                continue;
                            }
                            let ids: Vec<(u64, Call)> =
                                group.iter().map(|c| (c.header.message_id, c.clone())).collect();
                            let async_ids: Vec<Arc<Mutex<Option<u64>>>> = ids.iter().map(|_| Arc::default()).collect();
                            let cancels: Vec<Arc<Notify>> = ids.iter().map(|_| Arc::default()).collect();
                            let context = CallContext {
                                outbound: outbound.clone(),
                                terminator: Arc::clone(&terminator),
                                filter: Arc::clone(&filter),
                                tracker: Arc::clone(&tracker),
                                in_flight: Arc::clone(&in_flight),
                                tx: tx.clone(),
                                pipes: pipes.clone(),
                            };
                            let (task_async_ids, task_cancels) = (async_ids.clone(), cancels.clone());
                            // Registered before the task can finish: it removes its calls when they complete.
                            let mut in_flight = lock(&in_flight);
                            tasks.spawn(async move { context.run(group, task_async_ids, task_cancels).await });
                            for (((message_id, call), async_id), cancel) in ids.into_iter().zip(async_ids).zip(cancels)
                            {
                                let flight = InFlight {
                                    call,
                                    cancel,
                                    async_id,
                                    committed: false,
                                };
                                in_flight.insert(message_id, flight);
                            }
                        }
                    }
                }
            }
        }
    };
    // What the client still sends is read, or it might not read its answers. The set ends its task with this future.
    let mut draining = JoinSet::new();
    draining.spawn(async move { driver::drain(&mut reader).await });
    // The calls that the server answers by itself are answered, as they would be without the proxy; the others end here.
    for flight in lock(&in_flight).values().filter(|flight| !flight.committed) {
        if waits(&flight.call, &lock(&tracker)) {
            flight.cancel.notify_one();
        }
    }
    let settled = async {
        tokio::select! {
            () = async { while tasks.join_next().await.is_some() {} } => {}
            () = tx.tx.closed() => {}
        }
    };
    let _ = while_moving(&tx.came, settled).await;
    // The calls hold the filter: they must be gone, not only told to stop.
    tasks.shutdown().await;
    let services = lock(&tracker).services(|_| true);
    pipe::end_all(services).await;
    // The caller may keep the session for other clients.
    let trees = lock(&tracker).take_trees(None);
    drop(tx);
    // Closed before everything was read, a socket would drop the last answers.
    let ending = async {
        if matches!((&mut writer_task).await, Ok(true)) {
            draining.join_next().await;
        }
    };
    let ((), ended) = tokio::join!(disconnect_trees(&outbound, trees), while_moving(&moves, ending));
    if ended.is_none() {
        writer_task.abort();
    }
    let filter = Arc::try_unwrap(filter)
        .map_err(|_| ProxyError::Protocol("the filter is still in use".to_owned()))?
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    result.map(|()| filter)
}

/// Whether a call may take as long as others please: the other end of the pipe, or whoever holds the range or changes
/// the directory.
fn waits(call: &Call, tracker: &Tracker) -> bool {
    match &call.body {
        RequestBody::ChangeNotify(_) => true,
        RequestBody::Lock(request) => request
            .locks
            .iter()
            .any(|range| !range.flags.intersects(LockFlags::FAIL_IMMEDIATELY | LockFlags::UNLOCK)),
        RequestBody::Read(_) | RequestBody::Ioctl(_) => tracker
            .trees
            .get(&call.header.tree_id)
            .is_some_and(|tree| tree.response.share_type == ShareType::PIPE),
        _ => false,
    }
}

struct CallContext<F> {
    outbound: Session,
    terminator: Shared<Terminator>,
    filter: Shared<F>,
    tracker: Shared<Tracker>,
    in_flight: Shared<HashMap<u64, InFlight>>,
    tx: Answers,
    pipes: Option<Arc<dyn PipeInterceptor>>,
}

impl<F: Filter> CallContext<F> {
    /// Makes the calls of a group in order; a related call uses the handle the previous one opened.
    async fn run(self, calls: Vec<Call>, async_ids: Vec<Arc<Mutex<Option<u64>>>>, cancels: Vec<Arc<Notify>>) {
        let mut previous_file: Option<FileId> = None;
        // A failed CREATE fails the related calls after it; after another failure they go on, so that the CLOSE of a
        // CREATE, READ, CLOSE chain is made whatever the READ gives.
        let mut create_failed: Option<NtStatus> = None;
        // The tree a TREE_CONNECT of this group connected.
        let mut connected: Option<u32> = None;
        for ((mut call, async_id), cancel) in calls.into_iter().zip(async_ids).zip(cancels) {
            let message_id = call.header.message_id;
            if !call.related {
                previous_file = None;
                create_failed = None;
                connected = None;
            } else if let Some(status) = create_failed {
                // Unless it was cancelled, and answered so.
                if lock(&self.in_flight).remove(&message_id).is_some() {
                    self.finish(&call, Err(status), None);
                }
                continue;
            }
            // [MS-SMB2] 3.3.5.2.7.2: a related request uses the tree of the one before it.
            if call.related
                && let Some(tree_id) = connected
            {
                call.header.tree_id = tree_id;
            }
            if request_file_id(&call.body) == Some(FileId::RELATED)
                && let Some(file_id) = previous_file
            {
                set_request_file_id(&mut call.body, file_id);
            }
            // The handle a later related call means: the one this call names, or opens.
            previous_file = request_file_id(&call.body).or(previous_file);
            let result = tokio::select! {
                // First, so that a call cancelled before its turn is not made.
                biased;
                () = cancel.notified() => Err(NtStatus::CANCELLED),
                result = self.call(&call, &async_id) => result,
            };
            match &result {
                Ok((_, ResponseBody::Create(create))) => previous_file = Some(create.file_id),
                Ok((header, ResponseBody::TreeConnect(_))) => connected = Some(header.tree_id),
                Ok((header, _)) if call.body.command() == Command::Create => create_failed = Some(header.status),
                Err(status) if call.body.command() == Command::Create => create_failed = Some(*status),
                _ => {}
            }
            if lock(&self.in_flight).remove(&message_id).is_none() {
                // Cancelled meanwhile: the client already has its answer.
                continue;
            }
            let async_id = *lock(&async_id);
            self.finish(&call, result, async_id);
        }
    }

    fn finish(&self, call: &Call, result: Result<(Header, ResponseBody), NtStatus>, async_id: Option<u64>) {
        let mut terminator = lock(&self.terminator);
        let frame = match result {
            Ok((header, body)) => terminator.respond(call, header.status, header.tree_id, body, async_id),
            Err(status) => terminator.respond_error(call, status, async_id),
        };
        match frame {
            Ok(frame) => {
                self.tx.send(frame);
            }
            Err(reason) => tracing::warn!(reason, "cannot answer the client"),
        }
    }

    fn describe(&self, call: &Call) -> (RequestInfo, Named) {
        let tracker = lock(&self.tracker);
        let file_id = request_file_id(&call.body);
        let open = file_id.and_then(|id| tracker.opens.get(&id));
        let tree = tracker.trees.get(&call.header.tree_id);
        let share = match &call.body {
            RequestBody::TreeConnect(tc) => Some(tc.path.clone()),
            _ => tree
                .map(|tree| tree.share.clone())
                .or_else(|| open.and_then(|o| o.share.clone())),
        };
        let path = match &call.body {
            RequestBody::Create(create) => Some(create.name.clone()),
            _ => open.map(|o| o.path.clone()),
        };
        let named = tracker.named(call.header.tree_id, file_id);
        let info = RequestInfo {
            command: call.body.command(),
            message_id: call.header.message_id,
            session_id: call.header.session_id,
            tree_id: call.header.tree_id,
            share,
            path,
            dfs: call.header.flags.contains(HeaderFlags::DFS_OPERATIONS),
            dfs_share: tree.is_some_and(|tree| tree.dfs),
            file_id,
            visibility: Visibility::Terminated,
            body: Some(call.body.clone()),
        };
        (info, named)
    }

    /// Fails a call on a tree or a handle of another session of the client ([MS-SMB2] 3.3.5.2.11, 3.3.5.10): the
    /// server cannot tell them apart, they all come from the proxy's session.
    fn check_owner(&self, call: &Call) -> Result<(), NtStatus> {
        if call.body.command() == Command::TreeConnect {
            return Ok(());
        }
        let session_id = call.header.session_id;
        let tracker = lock(&self.tracker);
        if tracker
            .trees
            .get(&call.header.tree_id)
            .is_none_or(|tree| tree.session_id != session_id)
        {
            return Err(NtStatus::NETWORK_NAME_DELETED);
        }
        // A copy names its source, which must be of the session too.
        if let RequestBody::Ioctl(ioctl) = &call.body
            && matches!(ioctl.ctl_code, fsctl::SRV_COPYCHUNK | fsctl::SRV_COPYCHUNK_WRITE)
        {
            let key = decode_resume_key(&ioctl.input).ok();
            if key.is_none()
                || !tracker
                    .opens
                    .values()
                    .any(|open| open.session_id == session_id && open.resume_key == key)
            {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
        }
        match request_file_id(&call.body) {
            // Requests that are not about a handle (some FSCTLs) carry the RELATED one.
            Some(id) if id != FileId::RELATED => match tracker.opens.get(&id) {
                Some(open) if open.session_id == session_id => Ok(()),
                _ => Err(NtStatus::FILE_CLOSED),
            },
            _ => Ok(()),
        }
    }

    async fn call(&self, call: &Call, async_id: &Mutex<Option<u64>>) -> Result<(Header, ResponseBody), NtStatus> {
        self.check_owner(call)?;
        let (info, named) = self.describe(call);
        let verdict = lock(&self.filter).on_request(&info);
        let mut body = match verdict {
            Verdict::Allow => call.body.clone(),
            Verdict::Rewrite(body) => body,
            Verdict::Deny(status) => return Err(status),
        };
        if let RequestBody::Create(create) = &mut body {
            create.requested_oplock_level = OplockLevel::NONE;
            create
                .contexts
                .retain(|c: &CreateContext| !DROPPED_CONTEXTS.contains(&c.name.as_slice()));
        }
        let unlock = match &body {
            RequestBody::Lock(request) => request.undo(),
            _ => None,
        };
        let request = self.answer(call, body);
        tokio::pin!(request);
        let response = tokio::select! {
            response = &mut request => response,
            // Not for a TREE_CONNECT: an async response has no field for the id of the new tree.
            () = tokio::time::sleep(INTERIM_DELAY), if call.body.command() != Command::TreeConnect => {
                self.interim(call, async_id);
                request.await
            }
        };
        let (header, body) = match response {
            Ok(response) => response,
            // From a service: like an answer of the server.
            Err(Failure::Pipe(status)) => {
                lock(&self.filter).on_response(&info, status);
                return Err(status);
            }
            Err(Failure::Outbound) => return Err(NtStatus::UNEXPECTED_NETWORK_ERROR),
        };
        // From here on it is too late to cancel the call. When it was, the client knows nothing of what it made.
        let undo = {
            let mut in_flight = lock(&self.in_flight);
            let undo = match in_flight.get_mut(&call.header.message_id) {
                Some(flight) => {
                    flight.committed = true;
                    None
                }
                None => undo_of(unlock, call.header.tree_id, &header, &body),
            };
            if undo.is_none() {
                self.learn(&info, named, &header, &body);
            }
            undo
        };
        lock(&self.filter).on_response(&info, header.status);
        if let Some((undo, tree_id)) = undo {
            let encrypt = match &body {
                ResponseBody::TreeConnect(connected) => connected.share_flags.contains(ShareFlags::ENCRYPT_DATA),
                _ => lock(&self.tracker).trees.get(&tree_id).is_some_and(|tree| tree.encrypt),
            };
            let outbound = self.outbound.clone();
            // On its own: the cancelled call ends here.
            tokio::spawn(async move {
                let request = outbound.request_raw(undo, tree_id, encrypt, HeaderFlags::empty());
                if !matches!(tokio::time::timeout(CLEANUP_TIMEOUT, request).await, Ok(Ok(_))) {
                    tracing::debug!(tree_id, "cannot undo a cancelled request");
                }
            });
            return Err(NtStatus::CANCELLED);
        }
        Ok((header, body))
    }

    /// Makes a request that the filter let through: on the server, or on the service of its pipe.
    async fn answer(&self, call: &Call, body: RequestBody) -> Result<(Header, ResponseBody), Failure> {
        if self.pipes.is_none() {
            return self.outbound(call, body).await;
        }
        if body.command() == Command::TreeDisconnect {
            let services = lock(&self.tracker).services(|open| open.tree_id == call.header.tree_id);
            pipe::end_all(services).await;
            return self.outbound(call, body).await;
        }
        let pipe = request_file_id(&body)
            .and_then(|file_id| lock(&self.tracker).opens.get(&file_id).and_then(|o| o.pipe.clone()));
        let Some(pipe) = pipe else {
            return self.outbound(call, body).await;
        };
        let commit = || self.commit(call);
        let (status, body) = match &body {
            RequestBody::Close(_) => {
                if let Some(service) = pipe.service() {
                    service.end().await;
                }
                return self.outbound(call, body).await;
            }
            RequestBody::Write(write) => match pipe.writer(&self.outbound, &call.user, &write.data)? {
                Some((service, written)) => {
                    if !written {
                        service.write(&write.data).await?;
                    }
                    pipe::write_response(write.data.len())
                }
                None => return self.outbound(call, body).await,
            },
            RequestBody::Read(read) => {
                let service = match self.reader(call, &body, &pipe).await? {
                    ControlFlow::Continue(service) => service,
                    ControlFlow::Break(answer) => return Ok(answer),
                };
                pipe::read_response(service.read(read.length as usize, commit).await?)
            }
            RequestBody::Ioctl(ioctl) if ioctl.ctl_code == fsctl::PIPE_TRANSCEIVE => {
                let service = match pipe.writer(&self.outbound, &call.user, &ioctl.input)? {
                    Some((service, written)) => {
                        if !written {
                            service.write(&ioctl.input).await?;
                        }
                        service
                    }
                    // It only reads, also while nobody has the pipe.
                    None if ioctl.input.is_empty() => match self.reader(call, &body, &pipe).await? {
                        ControlFlow::Continue(service) => service,
                        ControlFlow::Break(answer) => return Ok(answer),
                    },
                    None => return self.outbound(call, body).await,
                };
                let output = service.read(ioctl.max_output_response as usize, commit).await?;
                pipe::ioctl_response(ioctl.ctl_code, ioctl.file_id, output)
            }
            RequestBody::Ioctl(ioctl) if ioctl.ctl_code == fsctl::PIPE_PEEK => {
                let Some(service) = pipe.service() else {
                    return self.outbound(call, body).await;
                };
                let output = service.peek(ioctl.max_output_response as usize)?;
                pipe::ioctl_response(ioctl.ctl_code, ioctl.file_id, output)
            }
            _ => return self.outbound(call, body).await,
        };
        let header = Header {
            status,
            tree_id: call.header.tree_id,
            ..Header::default()
        };
        Ok((header, body))
    }

    /// The service that answers a read, or the answer of the server. A read that waits there when the pipe is taken is
    /// cancelled, and goes to the service.
    async fn reader(
        &self,
        call: &Call,
        body: &RequestBody,
        pipe: &Pipe,
    ) -> Result<ControlFlow<(Header, ResponseBody), Arc<Taken>>, Failure> {
        match pipe.reader() {
            Reader::Service(service) => Ok(ControlFlow::Continue(service)),
            Reader::Server => self.outbound(call, body.clone()).await.map(ControlFlow::Break),
            Reader::Nobody => Err(NtStatus::PIPE_BROKEN.into()),
            Reader::ServerUntilTaken(mut taken) => {
                // Dropped before `taken`, which cancels it on the server.
                let request = self.outbound(call, body.clone());
                tokio::select! {
                    biased;
                    answer = request => return answer.map(ControlFlow::Break),
                    () = pipe::taken(&mut taken) => {}
                }
                drop(taken);
                Ok(ControlFlow::Continue(pipe.service().ok_or(NtStatus::PIPE_BROKEN)?))
            }
        }
    }

    /// Makes a request on the server.
    async fn outbound(&self, call: &Call, body: RequestBody) -> Result<(Header, ResponseBody), Failure> {
        let tree_id = call.header.tree_id;
        let encrypt = lock(&self.tracker).trees.get(&tree_id).is_some_and(|t| t.encrypt);
        let flags = call.header.flags & HeaderFlags::DFS_OPERATIONS;
        match self.outbound.request_raw(body, tree_id, encrypt, flags).await {
            Ok(response) => Ok((response.header, response.body)),
            Err(error) => {
                tracing::debug!(%error, "the outbound request failed");
                Err(Failure::Outbound)
            }
        }
    }

    /// The client can no longer cancel a call, whose answer takes a message out of a pipe; `false` when it did.
    fn commit(&self, call: &Call) -> bool {
        let mut in_flight = lock(&self.in_flight);
        let flight = in_flight.get_mut(&call.header.message_id);
        if let Some(flight) = flight {
            flight.committed = true;
            return true;
        }
        false
    }

    /// Tells the client that a call takes time, unless it was cancelled and answered.
    fn interim(&self, call: &Call, async_id: &Mutex<Option<u64>>) {
        let in_flight = lock(&self.in_flight);
        if !in_flight.contains_key(&call.header.message_id) {
            return;
        }
        if let Ok((id, frame)) = lock(&self.terminator).interim(call) {
            *lock(async_id) = Some(id);
            self.tx.send(frame);
        }
    }

    fn learn(&self, request: &RequestInfo, named: Named, header: &Header, body: &ResponseBody) {
        let mut tracker = lock(&self.tracker);
        match (request.command, body) {
            (Command::TreeConnect, ResponseBody::TreeConnect(tc)) => {
                let encrypt = tc.share_flags.contains(ShareFlags::ENCRYPT_DATA);
                // The answer to the TREE_DISCONNECT of the one that had this id may come later.
                tracker.forget_tree(header.tree_id);
                let serial = tracker.next_serial();
                tracker.trees.insert(
                    header.tree_id,
                    Tree {
                        serial,
                        session_id: request.session_id,
                        share: request.share.clone().unwrap_or_default(),
                        encrypt,
                        dfs: is_dfs_share(tc),
                        response: tc.clone(),
                    },
                );
            }
            (Command::TreeDisconnect, _) => {
                tracker.disconnected(request.tree_id, named);
            }
            (Command::Create, ResponseBody::Create(create)) => {
                let tree = tracker.trees.get(&request.tree_id);
                let pipe = self
                    .pipes
                    .as_ref()
                    .zip(tree.filter(|tree| tree.response.share_type == ShareType::PIPE))
                    .map(|(pipes, tree)| {
                        let opened = Opened {
                            tree_id: request.tree_id,
                            encrypt: tree.encrypt,
                            share: tree.share.clone(),
                            tree: tree.response.clone(),
                            create: create.clone(),
                        };
                        Arc::new(Pipe::new(
                            request.path.clone().unwrap_or_default(),
                            opened,
                            Arc::clone(pipes),
                        ))
                    });
                let serial = tracker.next_serial();
                tracker.opens.insert(
                    create.file_id,
                    Open {
                        serial,
                        session_id: request.session_id,
                        tree_id: request.tree_id,
                        share: request.share.clone(),
                        path: request.path.clone().unwrap_or_default(),
                        pipe,
                        resume_key: None,
                    },
                );
            }
            (Command::Ioctl, ResponseBody::Ioctl(ioctl)) if ioctl.ctl_code == fsctl::SRV_REQUEST_RESUME_KEY => {
                if let Some(open) = request.file_id.and_then(|id| tracker.opens.get_mut(&id))
                    && Some(open.serial) == named.open
                {
                    open.resume_key = decode_resume_key(&ioctl.output).ok();
                }
            }
            (Command::Close, _) => {
                if let Some(file_id) = request.file_id {
                    tracker.closed(file_id, named);
                }
            }
            _ => {}
        }
    }
}

/// Why a request has no answer of the server.
enum Failure {
    Outbound,
    /// What the service of a pipe, or its end, answers.
    Pipe(NtStatus),
}

impl From<NtStatus> for Failure {
    fn from(status: NtStatus) -> Self {
        Self::Pipe(status)
    }
}

#[cfg(test)]
mod tests {
    use ironsmb_pdu::{CreateResponse, LockElement};

    use super::*;

    const FILE: FileId = FileId {
        persistent: 1,
        volatile: 2,
    };

    fn insert(tracker: &mut Tracker) {
        let serial = tracker.next_serial();
        let tree = Tree {
            serial,
            session_id: 1,
            share: String::new(),
            encrypt: false,
            dfs: false,
            response: TreeConnectResponse::default(),
        };
        tracker.trees.insert(5, tree);
        let open = Open {
            serial,
            session_id: 1,
            tree_id: 5,
            share: None,
            path: String::new(),
            pipe: None,
            resume_key: None,
        };
        tracker.opens.insert(FILE, open);
    }

    /// The server may give the id of what it just closed to another client request, whose answer is seen first.
    #[test]
    fn a_late_answer_to_a_closing_leaves_what_took_its_id() {
        let mut tracker = Tracker::default();
        insert(&mut tracker);
        let before = tracker.named(5, Some(FILE));
        insert(&mut tracker);
        tracker.closed(FILE, before);
        tracker.disconnected(5, before);
        assert_eq!((tracker.trees.len(), tracker.opens.len()), (1, 1));

        let now = tracker.named(5, Some(FILE));
        tracker.closed(FILE, now);
        assert_eq!((tracker.trees.len(), tracker.opens.len()), (1, 0));
        tracker.disconnected(5, now);
        assert!(tracker.trees.is_empty());
    }

    #[test]
    fn what_a_cancelled_call_made_is_undone() {
        let mut header = Header {
            tree_id: 7,
            ..Header::default()
        };
        let created = ResponseBody::Create(CreateResponse {
            file_id: FILE,
            ..CreateResponse::default()
        });
        assert!(matches!(
            undo_of(None, 5, &header, &created),
            Some((RequestBody::Close(close), 5)) if close.file_id == FILE
        ));
        let connected = ResponseBody::TreeConnect(TreeConnectResponse::default());
        assert!(matches!(
            undo_of(None, 5, &header, &connected),
            Some((RequestBody::TreeDisconnect, 7))
        ));
        let locking = LockRequest {
            lock_sequence: 0,
            file_id: FILE,
            locks: vec![LockElement {
                offset: 1,
                length: 2,
                flags: LockFlags::EXCLUSIVE_LOCK,
            }],
        };
        assert!(matches!(
            undo_of(locking.undo(), 5, &header, &ResponseBody::Lock),
            Some((RequestBody::Lock(_), 5))
        ));
        header.status = NtStatus::ACCESS_DENIED;
        assert!(undo_of(None, 5, &header, &created).is_none());
    }
}
