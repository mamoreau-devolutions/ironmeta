//! The events of WMI, over DCOM or WinRM.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::VecDeque;
use std::time::SystemTime;

use ironwmi_tokio::{Error, Result, Row, RowClient, WinRmClient, WmiClient};
use tokio::time::Duration;

use crate::retry::{LIMIT, Options, Retry, State, limited};

/// The longest that a client of either transport waits for events in one call.
const LONGEST_WAIT: Duration = Duration::from_secs(25);

/// A client for one subscription, which has it alone.
#[derive(Debug)]
pub enum WmiConnection {
    Dcom(Box<WmiClient>),
    WinRm(Box<WinRmClient>),
}

impl From<WmiClient> for WmiConnection {
    fn from(client: WmiClient) -> Self {
        Self::Dcom(Box::new(client))
    }
}

impl From<WinRmClient> for WmiConnection {
    fn from(client: WinRmClient) -> Self {
        Self::WinRm(Box::new(client))
    }
}

/// Both clients have this type.
type Events = <&'static WmiClient as RowClient>::Events;

impl WmiConnection {
    async fn subscribe(&mut self, wql: &str) -> Result<Events> {
        match self {
            Self::Dcom(client) => (&**client).subscribe_rows(wql).await,
            Self::WinRm(client) => (&mut **client).subscribe_rows(wql).await,
        }
    }

    async fn next(&mut self, events: &mut Events, wait: Duration) -> Result<Vec<Row>> {
        match self {
            Self::Dcom(client) => (&**client).next_rows(events, wait).await,
            Self::WinRm(client) => (&mut **client).next_rows(events, wait).await,
        }
    }

    async fn unsubscribe(&mut self, events: Events) -> Result<()> {
        match self {
            Self::Dcom(client) => (&**client).unsubscribe_rows(events).await,
            Self::WinRm(client) => (&mut **client).unsubscribe_rows(events).await,
        }
    }
}

/// A time in which nobody was subscribed: the events of it are lost, if there were any. By the clock of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WmiLoss {
    pub since: SystemTime,
    pub until: SystemTime,
}

/// What a [`WmiSubscription`] gives.
#[derive(Debug, Clone, PartialEq)]
pub enum WmiItem {
    Event(Row),
    Lost(WmiLoss),
}

type Connecting = Pin<Box<dyn Future<Output = Result<WmiConnection>> + Send>>;

/// The events of a WQL event query as they come, with a new connection after a break.
///
/// WMI keeps no events for a client that is not there: after each break, and at the start with
/// [`WmiSubscription::since`], a [`WmiItem::Lost`] says for how long there was no subscription. The caller then reads the
/// present state, if it follows one.
pub struct WmiSubscription {
    connect: Box<dyn FnMut() -> Connecting + Send>,
    wql: String,
    retry: Retry,
    /// When the server last answered.
    last_answer: Option<SystemTime>,
    /// Missing while a call is under way.
    connection: Option<(WmiConnection, Events)>,
    items: VecDeque<WmiItem>,
    is_ended: bool,
}

impl fmt::Debug for WmiSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WmiSubscription")
            .field("wql", &self.wql)
            .field("is_connected", &self.connection.is_some())
            .field("is_ended", &self.is_ended)
            .finish_non_exhaustive()
    }
}

impl WmiSubscription {
    /// `connect` makes each connection, the first one too, to the namespace of the query. It is not called again after an
    /// error that is not [transient](crate::is_transient).
    pub fn new<F, C, S, E>(mut connect: F, wql: impl Into<String>) -> Self
    where
        F: FnMut() -> C + Send + 'static,
        C: Future<Output = core::result::Result<S, E>> + Send + 'static,
        S: Into<WmiConnection>,
        E: Into<Error>,
    {
        Self {
            connect: Box::new(move || {
                let connecting = connect();
                Box::pin(async move { connecting.await.map(Into::into).map_err(Into::into) })
            }),
            wql: wql.into(),
            retry: Retry::new(),
            last_answer: None,
            connection: None,
            items: VecDeque::new(),
            is_ended: false,
        }
    }

    /// A time until which the caller had the events, with another subscription: the first item is then a [`WmiItem::Lost`].
    #[must_use]
    pub fn since(mut self, time: SystemTime) -> Self {
        self.last_answer = Some(time);
        self
    }

    #[must_use]
    pub fn with_options(mut self, options: Options) -> Self {
        self.retry.set_options(options);
        self
    }

    /// Calls `observer` when the subscription is connected, and when it waits to connect again.
    #[must_use]
    pub fn with_observer(mut self, observer: impl FnMut(State<'_>) + Send + 'static) -> Self {
        self.retry.observe(observer);
        self
    }

    /// The next event, or loss, as [`LogSubscription::next`](crate::LogSubscription::next). Dropping the future is a break:
    /// events can be lost, and the next item says so.
    pub async fn next(&mut self) -> Result<Option<WmiItem>> {
        loop {
            if let Some(item) = self.items.pop_front() {
                return Ok(Some(item));
            }
            if self.is_ended {
                return Ok(None);
            }
            self.retry.pause().await;
            let result = match self.connection.take() {
                Some((client, events)) => self.read(client, events).await,
                None => self.open().await,
            };
            match result {
                Ok(connection) => self.connection = Some(connection),
                Err(error) => {
                    if let Err(error) = self.retry.failed(error) {
                        self.is_ended = true;
                        return Err(error);
                    }
                }
            }
        }
    }

    /// Ends the subscription on the server too. Dropping it closes the connection, which does the same.
    pub async fn close(&mut self) {
        self.is_ended = true;
        self.items.clear();
        let Some((mut client, events)) = self.connection.take() else {
            return;
        };
        if let Err(error) = limited(LIMIT, "closing the subscription", client.unsubscribe(events)).await {
            tracing::debug!(%error, "closing the subscription");
        }
    }

    async fn open(&mut self) -> Result<(WmiConnection, Events)> {
        let mut client = limited(LIMIT, "connecting", (self.connect)()).await?;
        let events = limited(LIMIT, "subscribing", client.subscribe(&self.wql)).await?;
        let now = SystemTime::now();
        if let Some(since) = self.last_answer.replace(now) {
            self.items.push_back(WmiItem::Lost(WmiLoss { since, until: now }));
        }
        self.retry.connected();
        Ok((client, events))
    }

    async fn read(&mut self, mut client: WmiConnection, mut events: Events) -> Result<(WmiConnection, Events)> {
        let wait = self.retry.options.wait.min(LONGEST_WAIT);
        let rows = limited(wait + LIMIT, "waiting for events", client.next(&mut events, wait)).await?;
        self.last_answer = Some(SystemTime::now());
        self.retry.answered(!rows.is_empty());
        self.items.extend(rows.into_iter().map(WmiItem::Event));
        Ok((client, events))
    }
}
