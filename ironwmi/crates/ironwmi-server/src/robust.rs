//! Robust connections ([MS-WSMV] 3.1.4.1.39): the requests that go on without their connection, and the answers kept for the
//! clients that come back for them.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use ironwmi_wsman::robust::{RETENTION, RobustOperation};
use tokio::sync::{oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::{ClientIdentity, Session};

/// The most requests of one client that are kept without a connection. The one that lost its connection first goes first.
const MAX_LOST: usize = 64;

/// The most finished requests to know, of all clients. The oldest goes first.
const MAX_ENDED: usize = 16 * 1024;

/// The requests that outlive their connection, of all the connections of a server: those whose client gives them an
/// `OperationID` ([MS-WSMV] 3.1.4.1.39). When the connection is lost, the request goes on, and its answer is kept for the
/// client, which asks for it over another connection. Only the same [`ClientIdentity`] gets it.
///
/// Clones share the requests. The last one that is dropped ends them.
#[derive(Clone)]
pub struct RobustConnections {
    table: Arc<Table>,
}

impl core::fmt::Debug for RobustConnections {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RobustConnections")
            .field("retention", &self.table.retention)
            .finish_non_exhaustive()
    }
}

impl Default for RobustConnections {
    fn default() -> Self {
        Self::new()
    }
}

impl RobustConnections {
    /// Keeps a request for 3 minutes and 15 seconds after its connection is lost, as Windows does. Clients count on it.
    pub fn new() -> Self {
        Self::with_retention(RETENTION)
    }

    /// Keeps a request for `retention` after its connection is lost. A client that comes later has its request run again.
    pub fn with_retention(retention: Duration) -> Self {
        Self {
            table: Arc::new(Table {
                retention,
                state: Mutex::default(),
            }),
        }
    }

    /// Starts `operation` on a connection, unless it is known: then the connection takes it over.
    pub(crate) fn begin(&self, client: &ClientIdentity, operation: &RobustOperation) -> Begun {
        let key = Key {
            client: client.clone(),
            id: operation.id.clone(),
        };
        let mut table = self.table.lock();
        table.links += 1;
        let link = table.links;
        let known = table.operations.get(&key).map(Arc::clone);
        table.forget_ended(self.table.retention);
        if !operation.is_repeated && (known.is_some() || table.ended.contains_key(&key)) {
            return Begun::Refused;
        }
        let is_known = known.is_some();
        let state = known.unwrap_or_default();
        state.send_modify(|s| s.link = Some(link));
        table.operations.insert(key.clone(), Arc::clone(&state));
        drop(table);
        let link = Link {
            table: Arc::downgrade(&self.table),
            key,
            link,
            state,
        };
        if is_known { Begun::Known(link) } else { Begun::New(link) }
    }
}

/// What [`RobustConnections::begin`] found.
pub(crate) enum Begun {
    New(Link),
    Known(Link),
    /// A new request with the number of another one: of one that goes on, or that ended lately.
    Refused,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    client: ClientIdentity,
    id: String,
}

struct Table {
    retention: Duration,
    state: Mutex<Operations>,
}

impl Table {
    fn lock(&self) -> MutexGuard<'_, Operations> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Operations {
    operations: HashMap<Key, Arc<watch::Sender<State>>>,
    /// The operations that ended, for as long as an answer would be kept. A request that was on its way when its connection was
    /// lost may arrive after its repetition, and even after the client has the answer: it must not run again.
    ended: HashMap<Key, Instant>,
    endings: VecDeque<(Key, Instant)>,
    /// How many times a connection got an operation, which numbers them.
    links: u64,
}

impl Operations {
    fn end(&mut self, key: &Key, retention: Duration) {
        if self.operations.remove(key).is_some() {
            let now = Instant::now();
            self.ended.insert(key.clone(), now);
            self.endings.push_back((key.clone(), now));
            self.forget_ended(retention);
        }
    }

    fn forget_ended(&mut self, retention: Duration) {
        while let Some((_, time)) = self.endings.front()
            && (self.endings.len() > MAX_ENDED || time.elapsed() > retention)
            && let Some((key, time)) = self.endings.pop_front()
        {
            // Not if it was repeated too late, ran, and ended again.
            if self.ended.get(&key) == Some(&time) {
                self.ended.remove(&key);
            }
        }
    }
}

/// An operation.
#[derive(Default)]
struct State {
    /// Whose it is now; `None` once the connection is lost.
    link: Option<u64>,
    /// The last link, once it is lost.
    lost: u64,
    is_over: bool,
    /// `None` when it is over and gave none.
    answer: Option<Arc<str>>,
    task: Option<AbortHandle>,
}

impl Drop for State {
    fn drop(&mut self) {
        // Nobody can ask for its answer any more.
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// What a connection has of its last request. The request is lost with it, unless it is [`Link::forget`].
pub(crate) struct Link {
    table: Weak<Table>,
    key: Key,
    link: u64,
    state: Arc<watch::Sender<State>>,
}

/// Tells that the operation is over, however its task ends.
struct Ending(Weak<watch::Sender<State>>);

impl Drop for Ending {
    fn drop(&mut self) {
        if let Some(state) = self.0.upgrade() {
            state.send_modify(|s| s.is_over = true);
        }
    }
}

impl Link {
    /// Has `session` answer `envelope`, whatever happens to the connection. The session comes back with the answer.
    pub(crate) fn run(&self, mut session: Box<dyn Session>, envelope: String) -> oneshot::Receiver<Box<dyn Session>> {
        let (sender, receiver) = oneshot::channel();
        // The task does not keep the operation: dropping that ends it.
        let ending = Ending(Arc::downgrade(&self.state));
        let task = tokio::spawn(async move {
            let answer: Arc<str> = session.respond(&envelope).await.into();
            // Dropped when the connection is gone.
            drop(sender.send(session));
            if let Some(state) = ending.0.upgrade() {
                state.send_modify(|s| s.answer = Some(answer));
            }
        });
        self.state.send_modify(|s| s.task = Some(task.abort_handle()));
        receiver
    }

    /// The answer, once there is one. An error when another connection took the operation over, or when there will be none.
    pub(crate) async fn answer(&self) -> std::io::Result<Arc<str>> {
        let is_ours = |s: &State| s.link == Some(self.link);
        let mut state = self.state.subscribe();
        let state = state
            .wait_for(|s| s.is_over || !is_ours(s))
            .await
            .map_err(std::io::Error::other)?;
        if !is_ours(&state) {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        let answer = state.answer.as_ref().map(Arc::clone);
        answer.ok_or_else(|| std::io::Error::other("the service gave no answer"))
    }

    /// The client has the answer: it sent another request over the same connection.
    pub(crate) fn forget(self) {
        if let Some(table) = self.table.upgrade() {
            let retention = table.retention;
            let mut table = table.lock();
            if self.state.borrow().link == Some(self.link) {
                table.end(&self.key, retention);
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let Some(table) = self.table.upgrade() else { return };
        let retention = table.retention;
        let mut operations = table.lock();
        let is_kept = (operations.operations.get(&self.key)).is_some_and(|state| Arc::ptr_eq(state, &self.state));
        if !is_kept || self.state.borrow().link != Some(self.link) {
            return;
        }
        let link = self.link;
        self.state.send_modify(|s| {
            s.link = None;
            s.lost = link;
        });
        let lost: Vec<_> = (operations.operations.iter())
            .filter(|(key, _)| key.client == self.key.client)
            .filter(|(_, state)| state.borrow().link.is_none())
            .map(|(key, state)| (state.borrow().lost, key.clone()))
            .collect();
        if lost.len() > MAX_LOST
            && let Some((_, first)) = lost.into_iter().min_by_key(|(lost, _)| *lost)
        {
            operations.operations.remove(&first);
        }
        // Outside of a runtime, everything ends.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            operations.operations.remove(&self.key);
            return;
        };
        drop(operations);
        let (table, key) = (Weak::clone(&self.table), self.key.clone());
        runtime.spawn(async move {
            tokio::time::sleep(retention).await;
            let Some(table) = table.upgrade() else { return };
            let mut table = table.lock();
            // Not one that a client came back for, even if it is lost again.
            let is_same = table.operations.get(&key).is_some_and(|state| {
                let state = state.borrow();
                state.link.is_none() && state.lost == link
            });
            if is_same {
                table.operations.remove(&key);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::{AuthMethod, BoxFuture};

    /// Answers what the test sends.
    struct Told(mpsc::UnboundedReceiver<String>);

    impl Session for Told {
        fn respond<'a>(&'a mut self, _envelope: &'a str) -> BoxFuture<'a, String> {
            Box::pin(async { self.0.recv().await.unwrap() })
        }
    }

    fn client(user: &str) -> ClientIdentity {
        ClientIdentity {
            user: user.to_owned(),
            domain: None,
            method: AuthMethod::Ntlm,
        }
    }

    fn operation(id: &str, is_repeated: bool) -> RobustOperation {
        RobustOperation {
            id: id.to_owned(),
            is_repeated,
        }
    }

    fn start(robust: &RobustConnections, user: &str, id: &str) -> (Link, mpsc::UnboundedSender<String>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let Begun::New(link) = robust.begin(&client(user), &operation(id, false)) else {
            panic!("{id} is known");
        };
        drop(link.run(Box::new(Told(receiver)), String::new()));
        (link, sender)
    }

    fn again(robust: &RobustConnections, user: &str, id: &str) -> Option<Link> {
        match robust.begin(&client(user), &operation(id, true)) {
            Begun::Known(link) => Some(link),
            Begun::New(link) => {
                link.forget();
                None
            }
            Begun::Refused => panic!("refused"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_is_kept_for_its_client() {
        let robust = RobustConnections::new();
        let (link, service) = start(&robust, "alice", "1");
        assert!(matches!(
            robust.begin(&client("alice"), &operation("1", false)),
            Begun::Refused
        ));
        assert!(again(&robust, "bob", "1").is_none(), "of someone else");
        drop(link);
        tokio::time::sleep(Duration::from_secs(190)).await;
        service.send("answer".to_owned()).unwrap();
        // Each time that it is lost, it is kept as long.
        for _ in 0..3 {
            let link = again(&robust, "alice", "1").expect("kept");
            assert_eq!(&*link.answer().await.unwrap(), "answer");
            drop(link);
            tokio::time::sleep(Duration::from_secs(190)).await;
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(again(&robust, "alice", "1").is_none());
        assert!(robust.table.lock().operations.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_connection_has_the_operation() {
        let robust = RobustConnections::new();
        let (first, service) = start(&robust, "alice", "1");
        let second = again(&robust, "alice", "1").unwrap();
        assert!(first.answer().await.is_err());
        drop(first);
        service.send("answer".to_owned()).unwrap();
        assert_eq!(&*second.answer().await.unwrap(), "answer");
        tokio::time::sleep(RETENTION * 2).await;
        assert_eq!(&*second.answer().await.unwrap(), "answer", "not lost");
        second.forget();
        assert!(again(&robust, "alice", "1").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_nobody_comes_back_for_ends() {
        let robust = RobustConnections::new();
        for ends in [0, 1, 2] {
            let robust = RobustConnections::clone(&robust);
            let (link, service) = start(&robust, "alice", &format!("{ends}"));
            tokio::task::yield_now().await;
            match ends {
                0 => link.forget(),
                1 => {
                    drop(link);
                    tokio::time::sleep(Duration::from_secs(194)).await;
                    assert!(!service.is_closed());
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                _ => {
                    // One client cannot keep any number of them.
                    drop(link);
                    let others: Vec<_> = (0..MAX_LOST)
                        .map(|i| start(&robust, "alice", &format!("a{i}")))
                        .collect();
                    assert!(!service.is_closed());
                    drop(start(&robust, "bob", "1"));
                    assert!(!service.is_closed());
                    for (link, _) in others {
                        drop(link);
                    }
                }
            }
            tokio::time::timeout(Duration::from_secs(1), service.closed())
                .await
                .expect("still running");
        }
    }

    // A request that was on its way when its connection was lost may arrive after its repetition was answered.
    #[tokio::test(start_paused = true)]
    async fn a_finished_request_is_not_new() {
        let begin = |robust: &RobustConnections, user, id: &str, is_repeated| {
            robust.begin(&client(user), &operation(id, is_repeated))
        };
        let robust = RobustConnections::new();
        start(&robust, "alice", "1").0.forget();
        assert!(matches!(begin(&robust, "alice", "1", false), Begun::Refused));
        assert!(matches!(begin(&robust, "bob", "1", false), Begun::New(_)));
        tokio::time::sleep(Duration::from_secs(100)).await;
        // Repeated once more, it runs, and counts from then on.
        assert!(again(&robust, "alice", "1").is_none());
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(matches!(begin(&robust, "alice", "1", false), Begun::Refused));
        tokio::time::sleep(RETENTION).await;
        start(&robust, "alice", "1").0.forget();
        assert_eq!(robust.table.lock().ended.len(), 1);

        for i in 0..MAX_ENDED {
            start(&robust, "alice", &format!("a{i}")).0.forget();
        }
        assert_eq!(robust.table.lock().endings.len(), MAX_ENDED);
        assert_eq!(robust.table.lock().ended.len(), MAX_ENDED);
        start(&robust, "alice", "1").0.forget();
    }

    // A service that panics is no reason to wait for ever.
    #[tokio::test]
    async fn a_service_without_an_answer() {
        let robust = RobustConnections::new();
        let (link, service) = start(&robust, "alice", "1");
        drop(service);
        assert!(link.answer().await.is_err());
    }
}
