//! Named pipes that the proxy serves itself ([`PipeInterceptor`]).

use std::collections::VecDeque;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ironsmb_pdu::{
    CreateResponse, FileId, IoctlResponse, NtStatus, ReadResponse, ResponseBody, TreeConnectResponse, WriteResponse,
};
use ironsmb_tokio::{File, Session};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// How long a service may take to finish once its client is gone, before it is aborted.
const GRACE: Duration = Duration::from_secs(1);

/// How long an aborted service may take to end: more than a moment only when it blocks its thread.
const ABORT_TIMEOUT: Duration = Duration::from_secs(5);

/// The messages that wait in each direction, before who sends them waits.
const QUEUED: usize = 1;

/// The fixed part of a `FILE_PIPE_PEEK_BUFFER` ([MS-FSCC] 2.3.46).
const PEEK_HEADER: usize = 16;

/// `FILE_PIPE_CONNECTED_STATE` and `FILE_PIPE_CLOSING_STATE`.
const CONNECTED: u32 = 3;
const CLOSING: u32 = 4;

/// A pipe the client opened on a share of type `PIPE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeOpen {
    /// The name as the client opened it, before the filter changed it.
    pub name: String,
    /// The user the client authenticated as.
    pub user: String,
}

/// Decides which named pipes the proxy serves itself, instead of relaying what goes through them
/// ([`reoriginate_with_pipes`](crate::reoriginate_with_pipes)).
pub trait PipeInterceptor: Send + Sync {
    /// Called at most once per open, with the first bytes the client writes (a WRITE, or the input of
    /// `FSCTL_PIPE_TRANSCEIVE`) and that the filter let through. `None`: the pipe is relayed. Must not block. When it
    /// panics, nothing goes to the server and the client gets `STATUS_PIPE_BROKEN`.
    fn intercept(&self, open: &PipeOpen, first: &[u8]) -> Option<PipeService>;
}

/// Serves a pipe between its client and the pipe that the client's CREATE opened on the server.
///
/// It ends when the client is gone ([`PipeReader::receive`] gives `None`); it is aborted when it does not within a
/// second. When it returns first, the client reads the messages that are left, then gets `STATUS_PIPE_BROKEN`.
///
/// The [`File`] is lent: closing or dropping it does nothing, and the handle is closed on the server when the
/// client closes its own. Its tree and session are those of the proxy, shared with the client's other requests.
pub type PipeService = Box<dyn FnOnce(ClientPipe, File) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// The client's end of a pipe, in halves that can go to two tasks.
#[derive(Debug)]
pub struct ClientPipe {
    pub reader: PipeReader,
    pub writer: PipeWriter,
}

/// What the client writes.
#[derive(Debug)]
pub struct PipeReader(mpsc::Receiver<Vec<u8>>);

impl PipeReader {
    /// The bytes of the client's next write, the first one included; `None` once the client is gone. Its writes wait
    /// while this is not called. Can be dropped and called again without losing any.
    pub async fn receive(&mut self) -> Option<Vec<u8>> {
        self.0.recv().await
    }
}

/// Sends messages to the client.
#[derive(Debug, Clone)]
pub struct PipeWriter(mpsc::Sender<Vec<u8>>);

impl PipeWriter {
    /// Sends one message, which the client reads in parts if it is larger than its reads. Waits while the client
    /// does not read those before; `false` once it is gone. An empty message is not sent.
    pub async fn send(&self, message: Vec<u8>) -> bool {
        if message.is_empty() {
            return !self.0.is_closed();
        }
        self.0.send(message).await.is_ok()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A task that ends with this.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the server answered to the client's TREE_CONNECT and CREATE, to make a [`File`] of.
#[derive(Debug, Clone)]
pub(crate) struct Opened {
    pub(crate) tree_id: u32,
    pub(crate) encrypt: bool,
    pub(crate) share: String,
    pub(crate) tree: TreeConnectResponse,
    pub(crate) create: CreateResponse,
}

/// An open pipe, until and after the decision of who serves it.
pub(crate) struct Pipe {
    opened: Opened,
    name: String,
    interceptor: Arc<dyn PipeInterceptor>,
    state: Mutex<State>,
    /// `true` once the pipe is taken. The READs that wait at the server from before hold a receiver, until they are
    /// cancelled: the service must not read next to them.
    taken: watch::Sender<bool>,
}

enum State {
    Undecided,
    Relayed,
    Taken(Arc<Taken>),
    /// The interceptor panicked: nobody serves the pipe.
    Failed,
}

/// Who answers a READ.
pub(crate) enum Reader {
    Service(Arc<Taken>),
    Server,
    Nobody,
    /// The server, until the pipe is taken ([`taken`]).
    ServerUntilTaken(watch::Receiver<bool>),
}

/// Waits until the pipe is taken; for ever when it never is.
pub(crate) async fn taken(taken: &mut watch::Receiver<bool>) {
    if taken.wait_for(|taken| *taken).await.is_err() {
        std::future::pending::<()>().await;
    }
}

impl core::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pipe").field("name", &self.name).finish_non_exhaustive()
    }
}

impl Pipe {
    pub(crate) fn new(name: String, opened: Opened, interceptor: Arc<dyn PipeInterceptor>) -> Self {
        Self {
            opened,
            name,
            interceptor,
            state: Mutex::new(State::Undecided),
            taken: watch::Sender::new(false),
        }
    }

    /// The service of the pipe, if it was taken.
    pub(crate) fn service(&self) -> Option<Arc<Taken>> {
        match &*lock(&self.state) {
            State::Taken(service) => Some(Arc::clone(service)),
            _ => None,
        }
    }

    pub(crate) fn reader(&self) -> Reader {
        match &*lock(&self.state) {
            State::Taken(service) => Reader::Service(Arc::clone(service)),
            State::Relayed => Reader::Server,
            State::Failed => Reader::Nobody,
            State::Undecided => Reader::ServerUntilTaken(self.taken.subscribe()),
        }
    }

    /// Who gets what the client writes, `None` for the server; the first write decides. The `bool` says that the
    /// service has `data` already.
    pub(crate) fn writer(
        &self,
        session: &Session,
        user: &str,
        data: &[u8],
    ) -> Result<Option<(Arc<Taken>, bool)>, NtStatus> {
        let mut state = lock(&self.state);
        match &*state {
            State::Taken(service) => return Ok(Some((Arc::clone(service), false))),
            State::Relayed => return Ok(None),
            State::Failed => return Err(NtStatus::PIPE_BROKEN),
            // Not the first bytes yet.
            State::Undecided if data.is_empty() => return Ok(None),
            State::Undecided => {}
        }
        let open = PipeOpen {
            name: self.name.clone(),
            user: user.to_owned(),
        };
        // The state stays as it is when the interceptor panics, and a call that panics leaves its client waiting.
        let decision = catch_unwind(AssertUnwindSafe(|| self.interceptor.intercept(&open, data)));
        let service = match decision {
            Ok(Some(service)) => service,
            Ok(None) => {
                *state = State::Relayed;
                return Ok(None);
            }
            Err(_) => {
                tracing::error!(name = open.name, "the interceptor of pipes panicked: refusing the pipe");
                *state = State::Failed;
                // A READ that waits at the server ends too.
                self.taken.send_replace(true);
                return Err(NtStatus::PIPE_BROKEN);
            }
        };
        tracing::debug!(name = open.name, "serving a pipe of the client");
        let opened = &self.opened;
        let file = session.lend_file(
            opened.tree_id,
            opened.encrypt,
            &opened.tree,
            &opened.share,
            &opened.create,
        );
        let taken = Arc::new(Taken::start(service, file, data, self.taken.clone()));
        *state = State::Taken(Arc::clone(&taken));
        self.taken.send_replace(true);
        Ok(Some((taken, true)))
    }
}

/// A pipe served by a [`PipeService`].
pub(crate) struct Taken {
    /// `None` once the client is gone.
    incoming: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    outgoing: tokio::sync::Mutex<Outgoing>,
    /// `true` once the client is gone: what waits here ends.
    ended: watch::Sender<bool>,
    task: Mutex<Option<Task>>,
}

struct Outgoing {
    rx: mpsc::Receiver<Vec<u8>>,
    /// The next message, or what is left of it.
    current: VecDeque<u8>,
}

impl Outgoing {
    /// Waits for a message; `false` when no more come. Loses nothing when dropped.
    async fn fill(&mut self) -> bool {
        if self.current.is_empty()
            && let Some(message) = self.rx.recv().await
        {
            self.current = message.into();
        }
        !self.current.is_empty()
    }

    fn copy(&self, max: usize) -> Vec<u8> {
        self.current.iter().take(max).copied().collect()
    }
}

impl Taken {
    fn start(service: PipeService, file: File, first: &[u8], early_reads: watch::Sender<bool>) -> Self {
        let (to_service, incoming) = mpsc::channel(QUEUED);
        let (to_client, outgoing) = mpsc::channel(QUEUED);
        // There is room for the first.
        let _ = to_service.try_send(first.to_vec());
        let client = ClientPipe {
            reader: PipeReader(incoming),
            writer: PipeWriter(to_client),
        };
        let task = tokio::spawn(async move {
            // The CANCEL of a read goes to the server before what the service writes.
            early_reads.closed().await;
            service(client, file).await;
        });
        Self {
            incoming: Mutex::new(Some(to_service)),
            outgoing: tokio::sync::Mutex::new(Outgoing {
                rx: outgoing,
                current: VecDeque::new(),
            }),
            ended: watch::Sender::new(false),
            task: Mutex::new(Some(Task(task))),
        }
    }

    /// What `work` gives, unless the client closes the pipe first.
    async fn until_ended<T>(&self, work: impl Future<Output = Result<T, NtStatus>>) -> Result<T, NtStatus> {
        let mut ended = self.ended.subscribe();
        tokio::select! {
            biased;
            _ = ended.wait_for(|ended| *ended) => Err(NtStatus::PIPE_BROKEN),
            result = work => result,
        }
    }

    /// Gives what the client writes to the service; waits while it does not take it.
    pub(crate) async fn write(&self, data: &[u8]) -> Result<(), NtStatus> {
        if data.is_empty() {
            return Ok(());
        }
        self.until_ended(async {
            let incoming = lock(&self.incoming).clone().ok_or(NtStatus::PIPE_BROKEN)?;
            incoming.send(data.to_vec()).await.map_err(|_| NtStatus::PIPE_BROKEN)
        })
        .await
    }

    /// Up to `max` bytes of the next message, and whether it has more; waits for one. The bytes are taken only when
    /// `commit` agrees: the client of a call cancelled meanwhile does not get them.
    pub(crate) async fn read(&self, max: usize, commit: impl Fn() -> bool) -> Result<(Vec<u8>, bool), NtStatus> {
        self.until_ended(async {
            // Reads get the messages in the order they came in.
            let mut outgoing = self.outgoing.lock().await;
            if !outgoing.fill().await {
                return Err(NtStatus::PIPE_BROKEN);
            }
            if !commit() {
                return Err(NtStatus::CANCELLED);
            }
            let size = outgoing.current.len().min(max);
            let data = outgoing.current.drain(..size).collect();
            Ok((data, !outgoing.current.is_empty()))
        })
        .await
    }

    /// The answer to `FSCTL_PIPE_PEEK` ([MS-FSCC] 2.3.46): the message a read would get now, which stays.
    pub(crate) fn peek(&self, max: usize) -> Result<(Vec<u8>, bool), NtStatus> {
        let room = max.checked_sub(PEEK_HEADER).ok_or(NtStatus::INFO_LENGTH_MISMATCH)?;
        let mut state = CONNECTED;
        let (mut length, mut data) = (0, Vec::new());
        // When a read waits, there is nothing.
        if let Ok(mut outgoing) = self.outgoing.try_lock() {
            if outgoing.current.is_empty() {
                match outgoing.rx.try_recv() {
                    Ok(message) => outgoing.current = message.into(),
                    Err(mpsc::error::TryRecvError::Empty) => {}
                    Err(mpsc::error::TryRecvError::Disconnected) => return Err(NtStatus::PIPE_BROKEN),
                }
            }
            if outgoing.rx.is_closed() {
                state = CLOSING;
            }
            length = outgoing.current.len();
            data = outgoing.copy(room);
        }
        let more = data.len() < length;
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        let mut output = Vec::with_capacity(PEEK_HEADER + data.len());
        // NamedPipeState, ReadDataAvailable, NumberOfMessages, MessageLength.
        for field in [state, length, u32::from(length > 0), length] {
            output.extend_from_slice(&field.to_le_bytes());
        }
        output.extend(data);
        Ok((output, more))
    }

    /// Ends the client's half, without waiting for the service, which is aborted.
    pub(crate) fn abandon(&self) {
        self.ended.send_replace(true);
        lock(&self.incoming).take();
        lock(&self.task).take();
    }

    /// Ends the client's half, then the service: what the client wrote last still gets through, but a service that
    /// does not end is aborted.
    pub(crate) async fn end(&self) {
        self.ended.send_replace(true);
        lock(&self.incoming).take();
        self.outgoing.lock().await.rx.close();
        let Some(mut task) = lock(&self.task).take() else {
            return;
        };
        if tokio::time::timeout(GRACE, &mut task.0).await.is_err() {
            tracing::debug!("the service of a pipe does not end with its client: aborting it");
            task.0.abort();
            if tokio::time::timeout(ABORT_TIMEOUT, &mut task.0).await.is_err() {
                tracing::warn!("the service of a pipe blocks its thread");
            }
        }
    }
}

/// Ends the services of pipes, all at once.
pub(crate) async fn end_all(pipes: Vec<Arc<Taken>>) {
    let mut tasks = tokio::task::JoinSet::new();
    for pipe in pipes {
        tasks.spawn(async move { pipe.end().await });
    }
    while tasks.join_next().await.is_some() {}
}

fn status_of(more: bool) -> NtStatus {
    if more {
        NtStatus::BUFFER_OVERFLOW
    } else {
        NtStatus::SUCCESS
    }
}

pub(crate) fn write_response(size: usize) -> (NtStatus, ResponseBody) {
    let count = u32::try_from(size).unwrap_or(u32::MAX);
    (
        NtStatus::SUCCESS,
        ResponseBody::Write(WriteResponse { count, remaining: 0 }),
    )
}

pub(crate) fn read_response((data, more): (Vec<u8>, bool)) -> (NtStatus, ResponseBody) {
    let body = ReadResponse {
        data_remaining: 0,
        data,
    };
    (status_of(more), ResponseBody::Read(body))
}

pub(crate) fn ioctl_response(
    ctl_code: u32,
    file_id: FileId,
    (output, more): (Vec<u8>, bool),
) -> (NtStatus, ResponseBody) {
    let body = IoctlResponse {
        ctl_code,
        file_id,
        input: Vec::new(),
        output,
    };
    (status_of(more), ResponseBody::Ioctl(body))
}
