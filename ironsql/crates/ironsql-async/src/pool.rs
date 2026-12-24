//! Connection pooling, without a runtime: no tasks, no timers.
//!
//! [`Pool`] keeps idle connections and hands them out, up to [`PoolOptions::max_size`] at once; callers beyond
//! that wait in turn. Waiting has no deadline here: wrap [`Pool::get`] in the caller's timeout (it is cancel
//! safe). Expiry (`idle_timeout`, `max_lifetime`) needs a clock, which the caller gives with
//! [`Pool::with_clock`]: `std::time::Instant` is not available everywhere (`wasm32-unknown-unknown`).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::future::LocalBoxFuture;

use ironsql_connector::WindowsUser;

use crate::{Client, Error, Result};

/// A monotonic clock: the time elapsed since any fixed point (`performance.now()` in a page, an `Instant` taken
/// at start elsewhere).
pub type Clock = Rc<dyn Fn() -> Duration>;

/// A clock on `std::time::Instant`, where it exists (not on `wasm32-unknown-unknown`, where it panics).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn instant_clock() -> Clock {
    let start = std::time::Instant::now();
    Rc::new(move || start.elapsed())
}

type ConnectFn = Rc<dyn Fn() -> LocalBoxFuture<'static, Result<Client>>>;

/// Pool settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolOptions {
    /// Most connections open at once, in use or idle (`Max Pool Size`, default 100).
    pub max_size: usize,
    /// Idle connections older than this are closed instead of being reused (default 5 minutes). Needs a clock.
    pub idle_timeout: Option<Duration>,
    /// Connections that were opened longer ago than this are closed when they come back
    /// (`Connection Lifetime`/`Load Balance Timeout`, default none). Needs a clock.
    pub max_lifetime: Option<Duration>,
    /// Runs `SELECT 1` on an idle connection before handing it out (default `false`). Without it, only
    /// connections that the server visibly closed are detected.
    pub test_on_checkout: bool,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_size: 100,
            idle_timeout: Some(Duration::from_secs(300)),
            max_lifetime: None,
            test_on_checkout: false,
        }
    }
}

impl PoolOptions {
    /// Reads the pooling keys of an ADO.NET-style connection string: `Max Pool Size`,
    /// `Connection Lifetime`/`Load Balance Timeout` (seconds, 0 for none). Other keys are ignored.
    pub fn from_connection_string(s: &str) -> Result<Self> {
        let mut options = Self::default();
        for (key, value) in ironsql_connector::connection_string_pairs(s).map_err(Error::Connector)? {
            let normalized = key
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            let number = || {
                value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| Error::Usage(format!("invalid number for `{key}`")))
            };
            match normalized.as_str() {
                "maxpoolsize" => {
                    options.max_size = usize::try_from(number()?)
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| Error::Usage(format!("`{key}` must be at least 1")))?;
                }
                "connectionlifetime" | "loadbalancetimeout" => {
                    options.max_lifetime = Some(number()?).filter(|&secs| secs > 0).map(Duration::from_secs);
                }
                _ => {}
            }
        }
        Ok(options)
    }
}

/// Counts of a pool's connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolStatus {
    /// Connections open (or being opened), in use or idle.
    pub open: usize,
    /// Connections waiting in the pool.
    pub idle: usize,
    /// Callers waiting for a connection.
    pub waiting: usize,
}

struct Idle {
    client: Client,
    created: Option<Duration>,
    since: Option<Duration>,
}

/// A caller waiting for a slot: granted by whoever frees one.
#[derive(Default)]
struct Waiter {
    granted: bool,
    waker: Option<Waker>,
}

struct State {
    idle: Vec<Idle>,
    /// Connections open or being opened.
    open: usize,
    /// Slots taken: connections handed out or being opened for a caller, at most `max_size`.
    taken: usize,
    waiters: VecDeque<Rc<RefCell<Waiter>>>,
}

struct Inner {
    connect: ConnectFn,
    options: PoolOptions,
    clock: Option<Clock>,
    state: RefCell<State>,
}

impl Inner {
    fn now(&self) -> Option<Duration> {
        self.clock.as_ref().map(|clock| clock())
    }

    fn expired(&self, created: Option<Duration>, idle_since: Option<Duration>) -> bool {
        let Some(now) = self.now() else {
            return false;
        };
        let lifetime = self
            .options
            .max_lifetime
            .zip(created)
            .is_some_and(|(lifetime, created)| now.saturating_sub(created) >= lifetime);
        let idle = self
            .options
            .idle_timeout
            .zip(idle_since)
            .is_some_and(|(timeout, since)| now.saturating_sub(since) >= timeout);
        lifetime || idle
    }

    fn closed_one(&self) {
        let mut state = self.state.borrow_mut();
        state.open = state.open.saturating_sub(1);
    }

    /// Frees a slot: the first waiter gets it, or it goes back.
    fn release(&self) {
        let mut state = self.state.borrow_mut();
        if let Some(waiter) = state.waiters.pop_front() {
            let mut waiter = waiter.borrow_mut();
            waiter.granted = true;
            if let Some(waker) = waiter.waker.take() {
                waker.wake();
            }
        } else {
            state.taken = state.taken.saturating_sub(1);
        }
    }
}

/// Waits for a slot. Dropped while waiting, it leaves the queue; dropped once granted, it frees the slot.
struct Acquire<'a> {
    inner: &'a Inner,
    waiter: Option<Rc<RefCell<Waiter>>>,
}

impl Future for Acquire<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        if let Some(waiter) = &this.waiter {
            let mut slot = waiter.borrow_mut();
            if slot.granted {
                drop(slot);
                this.waiter = None;
                return Poll::Ready(());
            }
            slot.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut state = this.inner.state.borrow_mut();
        if state.taken < this.inner.options.max_size.max(1) && state.waiters.is_empty() {
            state.taken += 1;
            return Poll::Ready(());
        }
        let waiter = Rc::new(RefCell::new(Waiter {
            granted: false,
            waker: Some(cx.waker().clone()),
        }));
        state.waiters.push_back(Rc::clone(&waiter));
        this.waiter = Some(waiter);
        Poll::Pending
    }
}

impl Drop for Acquire<'_> {
    fn drop(&mut self) {
        let Some(waiter) = self.waiter.take() else {
            return;
        };
        if waiter.borrow().granted {
            // Granted after the caller gave up: pass it on.
            self.inner.release();
        } else {
            self.inner
                .state
                .borrow_mut()
                .waiters
                .retain(|other| !Rc::ptr_eq(other, &waiter));
        }
    }
}

/// A slot held while a connection is handed out or opened; freed when dropped.
struct Slot {
    inner: Rc<Inner>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inner.release();
    }
}

/// A pool of connections to one server. Cloning gives another handle to the same pool. It is not `Send` (nor
/// are the connections): one pool per thread, or per page.
///
/// A connection goes back to the pool when its [`PooledClient`] is dropped, and its session state is reset
/// (`RESETCONNECTION`) before its next request: temporary tables, `SET` options, open transactions and prepared
/// statements of the previous user are gone, and so is a notification subscription no request took. Broken connections are dropped instead of being returned,
/// and so are those in the middle of a transaction or of a bulk insert, whose locks would last until the next request. A
/// response the previous user did not read to its end is cancelled before the connection is handed out again.
///
/// A connection that logged in as the current Windows user is only handed out to that user, so an application may
/// impersonate its users while it takes connections.
#[derive(Clone)]
pub struct Pool {
    inner: Rc<Inner>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("options", &self.inner.options)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// Creates a pool that opens connections with `connect` (which opens a stream and logs in, for example with
    /// [`Client::connect`]). No connection is opened yet, and without [`Pool::with_clock`] connections do not
    /// expire.
    pub fn new<F, Fut>(options: PoolOptions, connect: F) -> Self
    where
        F: Fn() -> Fut + 'static,
        Fut: Future<Output = Result<Client>> + 'static,
    {
        Self::build(options, None, Rc::new(move || Box::pin(connect())))
    }

    /// A pool whose connections expire as [`PoolOptions::idle_timeout`] and [`PoolOptions::max_lifetime`] say,
    /// measured with `clock`.
    pub fn with_clock<F, Fut>(options: PoolOptions, clock: Clock, connect: F) -> Self
    where
        F: Fn() -> Fut + 'static,
        Fut: Future<Output = Result<Client>> + 'static,
    {
        Self::build(options, Some(clock), Rc::new(move || Box::pin(connect())))
    }

    fn build(options: PoolOptions, clock: Option<Clock>, connect: ConnectFn) -> Self {
        Self {
            inner: Rc::new(Inner {
                connect,
                options,
                clock,
                state: RefCell::new(State {
                    idle: Vec::new(),
                    open: 0,
                    taken: 0,
                    waiters: VecDeque::new(),
                }),
            }),
        }
    }

    /// The pool settings.
    pub fn options(&self) -> &PoolOptions {
        &self.inner.options
    }

    /// The pool's connection counts.
    pub fn status(&self) -> PoolStatus {
        let state = self.inner.state.borrow();
        PoolStatus {
            open: state.open,
            idle: state.idle.len(),
            waiting: state.waiters.len(),
        }
    }

    /// Closes the idle connections. Connections in use are not affected.
    pub fn clear(&self) {
        let idle = {
            let mut state = self.inner.state.borrow_mut();
            let idle = core::mem::take(&mut state.idle);
            state.open -= idle.len();
            idle
        };
        drop(idle);
    }

    /// Takes an idle connection, or opens one. When [`PoolOptions::max_size`] connections are in use, waits
    /// (first come, first served) until one comes back; there is no deadline: wrap the call in a timeout.
    ///
    /// Cancel safe: dropped while waiting, it leaves the queue; dropped while a connection is being opened,
    /// that connection is closed.
    pub async fn get(&self) -> Result<PooledClient> {
        let inner = &self.inner;
        // Before anything is waited for: the task may go on in another thread.
        let user = WindowsUser::current()?;
        Acquire { inner, waiter: None }.await;
        let slot = Slot {
            inner: Rc::clone(inner),
        };

        loop {
            let idle = {
                let mut state = inner.state.borrow_mut();
                let mine = |idle: &Idle| idle.client.connection_info().belongs_to(user.as_ref());
                match state.idle.iter().rposition(mine) {
                    Some(index) => Some(state.idle.remove(index)),
                    None => {
                        if state.open >= inner.options.max_size.max(1) && !state.idle.is_empty() {
                            // The others are of other Windows users: the oldest makes room.
                            drop(state.idle.remove(0));
                            state.open -= 1;
                        }
                        // Reserved under the borrow: with a slot held, open < max_size.
                        state.open += 1;
                        None
                    }
                }
            };
            let Some(Idle {
                mut client,
                created,
                since,
            }) = idle
            else {
                break;
            };
            // The idle connection holds a count: given back if it is closed, or dropped with a cancelled caller.
            let mut reservation = Reservation { inner, kept: false };
            if self.revive(&mut client, created, since).await {
                reservation.kept = true;
                return Ok(PooledClient::new(client, created, slot));
            }
        }

        let mut reservation = Reservation { inner, kept: false };
        let client = match &user {
            Some(user) => user.scope(async { (inner.connect)().await }).await??,
            None => (inner.connect)().await?,
        };
        reservation.kept = true;
        let created = inner.now();
        Ok(PooledClient::new(client, created, slot))
    }

    /// Makes an idle connection ready for a new user; `false` when it must be closed instead.
    async fn revive(&self, client: &mut Client, created: Option<Duration>, since: Option<Duration>) -> bool {
        if self.inner.expired(created, since) || !client.check_alive() {
            return false;
        }
        if client.has_pending_response() && client.settle().await.is_err() {
            return false;
        }
        if self.inner.options.test_on_checkout && client.simple_query("SELECT 1").await.is_err() {
            return false;
        }
        !client.is_broken()
    }
}

/// An `open` count reserved while a connection is opened or an idle one revived, given back if that fails or is
/// cancelled.
struct Reservation<'a> {
    inner: &'a Inner,
    kept: bool,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.inner.closed_one();
        }
    }
}

/// A connection taken from a [`Pool`]. It dereferences to [`Client`], and goes back to the pool when dropped.
pub struct PooledClient {
    client: Option<Client>,
    created: Option<Duration>,
    slot: Slot,
}

impl fmt::Debug for PooledClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledClient")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl PooledClient {
    fn new(client: Client, created: Option<Duration>, slot: Slot) -> Self {
        Self {
            client: Some(client),
            created,
            slot,
        }
    }

    /// Takes the connection out of the pool, which then opens another one when needed.
    pub fn detach(mut self) -> Client {
        self.slot.inner.closed_one();
        self.client.take().expect("the client is present until drop")
    }

    /// Closes the connection instead of returning it to the pool, for example after changing server-level state
    /// that a reset does not undo.
    pub fn discard(mut self) {
        self.slot.inner.closed_one();
        drop(self.client.take());
    }
}

impl Deref for PooledClient {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.client.as_ref().expect("the client is present until drop")
    }
}

impl DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Client {
        self.client.as_mut().expect("the client is present until drop")
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        // The slot is freed after this, when the connection is idle again (or closed).
        let Some(mut client) = self.client.take() else {
            return;
        };
        let inner = &self.slot.inner;
        // The reset only comes with the next request, and the locks would last until then.
        // Another session would go on in the middle of the next user's.
        if client.is_broken() || client.holds_locks() || client.is_shared() || inner.expired(self.created, None) {
            inner.closed_one();
            return;
        }
        client.recycle();
        let since = inner.now();
        inner.state.borrow_mut().idle.push(Idle {
            client,
            created: self.created,
            since,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_from_connection_string() {
        let options =
            PoolOptions::from_connection_string("Server=db;Max Pool Size=5;Load Balance Timeout=60;Pooling=true")
                .unwrap();
        assert_eq!(options.max_size, 5);
        assert_eq!(options.max_lifetime, Some(Duration::from_secs(60)));
        assert_eq!(
            PoolOptions::from_connection_string("Connection Lifetime=0").unwrap(),
            PoolOptions::default()
        );
        assert!(PoolOptions::from_connection_string("Max Pool Size=0").is_err());
        assert!(PoolOptions::from_connection_string("Max Pool Size=many").is_err());
    }

    #[test]
    fn failed_connects_free_their_slot() {
        let pool = Pool::new(
            PoolOptions {
                max_size: 1,
                ..PoolOptions::default()
            },
            || async { Err(Error::Closed) },
        );
        futures_executor_block_on(async {
            for _ in 0..3 {
                assert!(matches!(pool.get().await, Err(Error::Closed)));
                assert_eq!(
                    pool.status(),
                    PoolStatus {
                        open: 0,
                        idle: 0,
                        waiting: 0
                    }
                );
            }
        });
    }

    /// Polls a future that never waits to its end.
    fn futures_executor_block_on<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the future waited"),
        }
    }

    #[test]
    fn errors_do_not_repeat_values() {
        for key in ["Max Pool Size", "Connection Lifetime"] {
            let error = PoolOptions::from_connection_string(&format!("{key}=5 Password=secret")).unwrap_err();
            let text = format!("{error} {error:?}");
            assert!(text.contains(key) && !text.contains("secret"), "{text}");
        }
    }
}
