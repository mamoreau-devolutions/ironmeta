//! The events of the event logs, by `IEventService` ([MS-EVEN6]).

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::VecDeque;

use ironmsrpc_even6::{
    EventRecord, EventServiceClient, EventSystem, LogQuery, XmlElement, parse_binxml, query_flags, subscribe_flags,
};
use ironmsrpc_tokio::{Error as RpcError, Transport};
use ironwmi_tokio::{Error, Result};
use tokio::time::{Duration, Instant};

use crate::bookmark::{Bookmark, Position};
use crate::retry::{LIMIT, Options, Retry, State, limited};

/// How long a query for one event of a log may take, in milliseconds.
const LOOKUP_MS: u32 = 30_000;
/// After this time without events, the position goes to the end of the logs: else the events that the query does not select
/// would push it out of them.
const QUIET: Duration = Duration::from_secs(300);

/// Which events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSource {
    channel: Option<String>,
    query: String,
}

impl LogSource {
    /// The events of `channel`, such as `System`, that the XPath `query` selects: `*` for all of them, or
    /// `*[System[Level=2]]`.
    pub fn channel(channel: impl Into<String>, query: impl Into<String>) -> Self {
        Self {
            channel: Some(channel.into()),
            query: query.into(),
        }
    }

    /// Those of a structured query (`<QueryList>`), which names its channels.
    pub fn structured(query: impl Into<String>) -> Self {
        Self {
            channel: None,
            query: query.into(),
        }
    }
}

/// Where a [`LogSubscription`] starts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Start {
    /// The events that come once it is connected for the first time.
    #[default]
    Now,
    /// All that the logs have, then those that come.
    Oldest,
    /// Those after the one that the bookmark is of, then those that come.
    After(Bookmark),
}

/// An event of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEvent {
    pub xml: XmlElement,
    /// What the `System` element says.
    pub system: EventSystem,
    /// The position after this event, to store once it is dealt with.
    pub bookmark: Bookmark,
}

/// Events that were, or may have been, in a log and that the subscription does not give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLoss {
    pub channel: String,
    pub reason: LossReason,
    /// The record after the last one that was read.
    pub first: u64,
    /// The last one that is gone; `None` when it cannot be known.
    pub last: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LossReason {
    /// The log deleted its oldest events. Not all of them were ones that the query selects.
    ///
    /// While it is connected, a subscription only knows this for the query `*` of one channel: with another, the numbers of the
    /// events that it does not select are missing too.
    Overwritten,
    /// The log was cleared or made again. The subscription goes on from its oldest event.
    Cleared,
}

/// What a [`LogSubscription`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogItem {
    Event(Box<LogEvent>),
    Lost(LogLoss),
}

type Connecting<T> = Pin<Box<dyn Future<Output = Result<EventServiceClient<T>>> + Send>>;

struct Connection<T: Transport> {
    client: EventServiceClient<T>,
    query: LogQuery,
    /// When the last event came, or the position went to the end.
    quiet_since: Instant,
}

/// The events of the event logs of a server as they come, across breaks of the connection and restarts of either side.
///
/// Every event comes once, in the order of its log. After a break the subscription connects again by itself and goes on after
/// the last event that [`LogSubscription::next`] gave; what the server no longer has is a [`LogItem::Lost`].
///
/// A batch of events is read when the caller asks for the first one of it: for a slow caller the rest stays in the log of the
/// server.
pub struct LogSubscription<T: Transport> {
    connect: Box<dyn FnMut() -> Connecting<T> + Send>,
    source: LogSource,
    start: Start,
    retry: Retry,
    /// After the last event that the caller got. `None` before the first connection.
    position: Option<Bookmark>,
    /// Missing while a call is under way: when the caller drops it, the next one connects again and loses nothing.
    connection: Option<Connection<T>>,
    items: VecDeque<LogItem>,
    is_ended: bool,
}

impl<T: Transport> fmt::Debug for LogSubscription<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogSubscription")
            .field("source", &self.source)
            .field("position", &self.position)
            .field("is_connected", &self.connection.is_some())
            .field("is_ended", &self.is_ended)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> LogSubscription<T> {
    /// `connect` makes each connection, the first one too, such as with [`EventServiceClient::connect_tcp`]. It is not called
    /// again after an error that is not [transient](crate::is_transient).
    pub fn new<F, C, E>(mut connect: F, source: LogSource, start: Start) -> Self
    where
        F: FnMut() -> C + Send + 'static,
        C: Future<Output = core::result::Result<EventServiceClient<T>, E>> + Send + 'static,
        E: Into<Error>,
    {
        Self {
            connect: Box::new(move || {
                let connecting = connect();
                Box::pin(async move { connecting.await.map_err(Into::into) })
            }),
            source,
            start,
            retry: Retry::new(),
            position: None,
            connection: None,
            items: VecDeque::new(),
            is_ended: false,
        }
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

    /// The position after the last event that the caller got; `None` before the first connection. Without events for some
    /// minutes it moves on, so that a caller that rarely gets one may store it now and then.
    pub fn bookmark(&self) -> Option<&Bookmark> {
        self.position.as_ref()
    }

    /// The next event, or loss. It waits for one as long as it takes. `None` after the end: [`LogSubscription::close`], or an
    /// error.
    ///
    /// An error is one that another attempt does not help against, such as a refused login, a query that is wrong, or no
    /// access to the log. It ends the subscription.
    ///
    /// Dropping the future loses no event, but costs a new connection.
    pub async fn next(&mut self) -> Result<Option<LogItem>> {
        loop {
            if let Some(item) = self.items.pop_front() {
                if let LogItem::Event(event) = &item {
                    self.position = Some(event.bookmark.clone());
                }
                return Ok(Some(item));
            }
            if self.is_ended {
                return Ok(None);
            }
            self.retry.pause().await;
            let result = match self.connection.take() {
                Some(connection) => self.read(connection).await,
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
        if let Some(connection) = self.connection.take() {
            let closing = connection.client.close_query(connection.query);
            if let Err(error) = limited(LIMIT, "closing the subscription", closing).await {
                tracing::debug!(%error, "closing the subscription");
            }
        }
    }

    async fn open(&mut self) -> Result<Connection<T>> {
        let client = limited(LIMIT, "connecting", (self.connect)()).await?;
        let mut position = match &self.position {
            Some(position) => position.clone(),
            None => match &self.start {
                Start::After(bookmark) => bookmark.clone(),
                Start::Oldest => Bookmark::default(),
                Start::Now => {
                    let (channel, query) = (self.source.channel.as_deref(), &self.source.query);
                    let query = client.query(channel, query, query_flags::OLDEST_FIRST);
                    let query = limited(LIMIT, "reading the log", query).await?;
                    let end = end_of(&client, &query).await?;
                    limited(LIMIT, "reading the log", client.close_query(query)).await?;
                    end
                }
            },
        };
        // Known from now on: a break before the first event loses none of those that come meanwhile.
        self.position = Some(position.clone());
        let mut query = self.subscribe(&client, &position).await?;
        let (losses, is_renumbered) = losses(&client, &mut position).await?;
        if is_renumbered {
            limited(LIMIT, "closing the subscription", client.close_query(query)).await?;
            query = self.subscribe(&client, &position).await?;
        }
        self.position = Some(position);
        self.items.extend(losses.into_iter().map(LogItem::Lost));
        self.retry.connected();
        Ok(Connection {
            client,
            query,
            quiet_since: Instant::now(),
        })
    }

    /// Without the strict flag, the server starts from the oldest event when the one of the bookmark is gone.
    async fn subscribe(&self, client: &EventServiceClient<T>, position: &Bookmark) -> Result<LogQuery> {
        let bookmark = position.to_xml();
        let flags = match &bookmark {
            Some(_) => subscribe_flags::AFTER_BOOKMARK,
            None => subscribe_flags::OLDEST_RECORD,
        };
        let subscribing = client.subscribe(
            self.source.channel.as_deref(),
            &self.source.query,
            bookmark.as_deref(),
            flags,
        );
        limited(LIMIT, "subscribing", subscribing).await
    }

    async fn read(&mut self, mut connection: Connection<T>) -> Result<Connection<T>> {
        let Connection { client, query, .. } = &connection;
        let end = if connection.quiet_since.elapsed() >= QUIET {
            Some(end_of(client, query).await?)
        } else {
            None
        };
        let Options { batch, wait, .. } = self.retry.options;
        let wait_ms = wait.as_millis().try_into().unwrap_or(u32::MAX);
        let reading = client.next(query, batch.max(1), wait_ms);
        let records = limited(wait.saturating_add(LIMIT), "waiting for events", reading).await?;
        self.retry.answered(!records.is_empty());
        if records.is_empty() {
            if let Some(end) = end {
                // What came before that end would have been there.
                self.position = Some(end);
                connection.quiet_since = Instant::now();
            }
            return Ok(connection);
        }
        connection.quiet_since = Instant::now();
        let mut position = self.position.clone().unwrap_or_default();
        let LogSource { channel, query } = &self.source;
        if channel.is_some() && query.trim() == "*" {
            let (_, system) = decode(&records[0])?;
            let new = position_of(&connection.query, &records[0], &system);
            let loss = skipped(&connection.client, &position, &new).await?;
            self.items.extend(loss.map(LogItem::Lost));
        }
        for record in &records {
            let (xml, system) = decode(record)?;
            position.advance(position_of(&connection.query, record, &system));
            self.items.push_back(LogItem::Event(Box::new(LogEvent {
                xml,
                system,
                bookmark: position.clone(),
            })));
        }
        Ok(connection)
    }
}

fn decode(record: &EventRecord) -> Result<(XmlElement, EventSystem)> {
    let xml = parse_binxml(&record.binxml).map_err(|e| Error::Rpc(RpcError::Decode(e)))?;
    let system = EventSystem::new(&xml)
        .ok_or_else(|| Error::Rpc(RpcError::Protocol("an event without a System element".to_owned())))?;
    Ok((xml, system))
}

/// Where `query` is after an event. An event that another computer sent has the channel and the number of that computer in
/// it, so they come from the record ([MS-EVEN6] 2.2.17).
fn position_of(query: &LogQuery, record: &EventRecord, system: &EventSystem) -> Position {
    let index = usize::try_from(record.channel).unwrap_or(usize::MAX);
    let place = query.channels.get(index).zip(record.record_numbers.get(index));
    let (channel, number) = match place {
        Some((channel, number)) if *number != 0 => (&channel.name, *number),
        _ => (&system.channel, system.record_id.unwrap_or_default()),
    };
    Position {
        channel: channel.clone(),
        record: number,
        time: system.time_created.clone().unwrap_or_default(),
    }
}

/// The first event of `channel` that `query` selects, in the order that `flags` say.
async fn first<T: Transport>(
    client: &EventServiceClient<T>,
    channel: &str,
    query: &str,
    flags: u32,
) -> Result<Option<Position>> {
    let looking = async {
        let query = client.query(Some(channel), query, flags).await?;
        let records = client.next(&query, 1, LOOKUP_MS).await?;
        let position = records.first().map(|record| {
            let (_, system) = decode(record)?;
            Ok(Position {
                channel: channel.to_owned(),
                ..position_of(&query, record, &system)
            })
        });
        client.close_query(query).await?;
        Ok::<_, RpcError>(position)
    };
    limited(LIMIT, "reading a log", looking).await?.transpose()
}

/// What the log deleted before the server read it for the subscription: the records between `position` and `new`, the first
/// event of an answer to a query that selects all of them. [MS-EVEN6] 3.1.4.8 promises an error for these only to a
/// subscription that asks for it.
async fn skipped<T: Transport>(
    client: &EventServiceClient<T>,
    position: &Bookmark,
    new: &Position,
) -> Result<Option<LogLoss>> {
    let at = position.positions.iter().find(|p| p.channel == new.channel);
    let Some(next) = at.filter(|at| at.record != 0).map(|at| at.record + 1) else {
        return Ok(None);
    };
    if new.record <= next {
        return Ok(None);
    }
    let oldest = first(client, &new.channel, "*", query_flags::OLDEST_FIRST).await?;
    let loss = oldest.filter(|oldest| oldest.record > next).map(|oldest| LogLoss {
        channel: new.channel.clone(),
        reason: LossReason::Overwritten,
        first: next,
        last: Some(oldest.record.min(new.record) - 1),
    });
    Ok(loss)
}

/// The position after the newest event of each channel of `query`.
async fn end_of<T: Transport>(client: &EventServiceClient<T>, query: &LogQuery) -> Result<Bookmark> {
    let mut end = Bookmark::default();
    for channel in &query.channels {
        let newest = first(client, &channel.name, "*", query_flags::NEWEST_FIRST).await?;
        end.positions.push(newest.unwrap_or_else(|| Position {
            channel: channel.name.clone(),
            ..Position::default()
        }));
    }
    Ok(end)
}

/// What the logs lost after `position`, and whether it changed so that the subscription has to start again.
async fn losses<T: Transport>(client: &EventServiceClient<T>, position: &mut Bookmark) -> Result<(Vec<LogLoss>, bool)> {
    let mut losses = Vec::new();
    let mut is_renumbered = false;
    for at in position.positions.iter_mut().filter(|p| p.record != 0) {
        let same = format!("*[System[EventRecordID={}]]", at.record);
        let found = first(client, &at.channel, &same, query_flags::OLDEST_FIRST).await?;
        if let Some(found) = found.filter(|found| found.record == at.record) {
            if at.time.is_empty() || found.time == at.time {
                continue;
            }
        } else {
            let oldest = first(client, &at.channel, "*", query_flags::OLDEST_FIRST).await?;
            if let Some(oldest) = oldest.filter(|oldest| oldest.record > at.record) {
                let (read, before) = (at.record, oldest.record - 1);
                if before > read {
                    losses.push(LogLoss {
                        channel: at.channel.clone(),
                        reason: LossReason::Overwritten,
                        first: read + 1,
                        last: Some(before),
                    });
                }
                at.record = before;
                at.time.clear();
                continue;
            }
            // One that another computer sent has another number in it, but its time is the same.
            let same = format!("*[System[TimeCreated[@SystemTime='{}']]]", at.time);
            if !at.time.is_empty()
                && first(client, &at.channel, &same, query_flags::OLDEST_FIRST)
                    .await?
                    .is_some()
            {
                continue;
            }
        }
        losses.push(LogLoss {
            channel: at.channel.clone(),
            reason: LossReason::Cleared,
            first: at.record.saturating_add(1),
            last: None,
        });
        at.record = 0;
        at.time.clear();
        is_renumbered = true;
    }
    Ok((losses, is_renumbered))
}
