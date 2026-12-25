//! Subscriptions to the event logs of a service on the test server of ironmsrpc-server, whose connections break.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::Uuid;
use ironmsrpc_even6::{EVENT_SERVICE, EventServiceClient, QueryChannelInfo, error};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error as RpcError, RpcClient, StreamTransport};
use ironwmi_events::{Bookmark, LogItem, LogLoss, LogSource, LogSubscription, LossReason, Options, Start, State};
use tokio::io::DuplexStream;
use tokio::task::AbortHandle;

const BAD_STUB_DATA: u32 = 1783;
const ACCESS_DENIED: u32 = 5;
const CONTEXT_MISMATCH: u32 = 0x1C00_001A;

/// An event: its number, time and level.
type Event = (u64, u64, u8);

/// An open query: its handles, the events it selects in each channel, and the last record that it gave of each.
struct Open {
    handles: [ContextHandle; 2],
    channels: Vec<(String, String, u64)>,
    newest_first: bool,
    is_subscription: bool,
}

#[derive(Default)]
struct Logs {
    events: BTreeMap<String, Vec<Event>>,
    open: Vec<Open>,
    handles: u32,
    /// The connections, to break.
    connections: Vec<AbortHandle>,
    /// How often a client connected, and how often it asked for events.
    connects: usize,
    reads: Vec<usize>,
    /// How often it asked, also for the end of a log.
    asks: usize,
    /// The next connections that fail so.
    failures: Vec<RpcError>,
    /// The next connections that say nothing more.
    silent: Vec<()>,
}

#[derive(Clone, Default)]
struct EventLog(Arc<Mutex<Logs>>);

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn name(text: &str) -> Vec<u8> {
    let mut bytes = vec![0, 0, u8::try_from(text.len()).unwrap(), 0];
    bytes.extend(utf16(text));
    bytes.extend([0, 0]);
    bytes
}

fn text(value: &str) -> Vec<u8> {
    let mut bytes = vec![5, 1, u8::try_from(value.len()).unwrap(), 0];
    bytes.extend(utf16(value));
    bytes
}

/// `<element attribute='..'>..</element>` in the binary form, without a template.
fn element(tag: &str, attribute: Option<(&str, &str)>, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![if attribute.is_some() { 0x41 } else { 1 }, 0, 0, 0, 0];
    bytes.extend(name(tag));
    if let Some((key, value)) = attribute {
        bytes.extend([0, 0, 0, 0, 6]);
        bytes.extend(name(key));
        bytes.extend(text(value));
    }
    bytes.push(2);
    bytes.extend(content);
    bytes.push(4);
    bytes
}

/// The log of the events that other computers send: in them are the log and the number that they had there.
const FORWARDED: &str = "ForwardedEvents";

/// The channel and the number that are in an event of `channel`.
fn origin(channel: &str, id: u64) -> (&str, u64) {
    if channel == FORWARDED {
        ("Security", id + 1000)
    } else {
        (channel, id)
    }
}

/// An event of the channel at `index`, and the last record of each channel.
fn record(channel: &str, (id, time, level): Event, index: usize, numbers: &[u64]) -> Vec<u8> {
    let (channel, id) = origin(channel, id);
    let system = [
        element("Level", None, &text(&level.to_string())),
        element("TimeCreated", Some(("SystemTime", &format!("T{time}"))), &[]),
        element("EventRecordID", None, &text(&id.to_string())),
        element("Channel", None, &text(channel)),
    ];
    let mut xml = vec![0x0F, 1, 1, 0];
    xml.extend(element("Event", None, &element("System", None, &system.concat())));
    xml.push(0);
    let len = u32::try_from(xml.len()).unwrap();
    let mut bytes = Vec::new();
    let count = u32::try_from(numbers.len()).unwrap();
    for field in [len + 24 + 24 + 8 * count, 16, 16, len + 24, len] {
        bytes.extend(u32::to_le_bytes(field));
    }
    bytes.extend(xml);
    for field in [0, 24 + 8 * count, 24, count, u32::try_from(index).unwrap(), 0, 24] {
        bytes.extend(u32::to_le_bytes(field));
    }
    bytes.extend(numbers.iter().flat_map(|number| number.to_le_bytes()));
    bytes
}

fn selects(channel: &str, query: &str, (id, time, level): Event) -> bool {
    if let Some(wanted) = query.strip_prefix("*[System[TimeCreated[@SystemTime='") {
        return wanted == format!("T{time}']]]");
    }
    let (_, id) = origin(channel, id);
    let number = |prefix: &str| query.strip_prefix(prefix)?.strip_suffix("]]")?.parse::<u64>().ok();
    match (number("*[System[EventRecordID="), number("*[System[Level=")) {
        (Some(wanted), _) => id == wanted,
        (_, Some(wanted)) => u64::from(level) == wanted,
        _ => true,
    }
}

/// The text between `before` and `after`, each time that they come.
fn between<'a>(text: &'a str, before: &str, after: &str) -> Vec<&'a str> {
    text.split(before)
        .skip(1)
        .map(|t| t.split(after).next().unwrap())
        .collect()
}

impl Logs {
    fn open(&mut self, path: Option<&str>, query: &str, bookmark: Option<&str>, flags: u32, subscribe: bool) -> usize {
        let mut channels: Vec<(String, String, u64)> = match path {
            Some(path) => vec![(path.to_owned(), query.to_owned(), 0)],
            None => between(query, "Path='", "'")
                .into_iter()
                .zip(between(query, "'>", "</Select>"))
                .map(|(channel, query)| (channel.to_owned(), query.to_owned(), 0))
                .collect(),
        };
        if let Some(bookmark) = bookmark {
            assert_eq!(flags & 3, 3);
            let places = between(bookmark, "Channel='", "'")
                .into_iter()
                .zip(between(bookmark, "RecordId='", "'"));
            for (channel, record) in places {
                let record: u64 = record.parse().unwrap();
                let place = channels.iter_mut().find(|(c, ..)| c == channel).unwrap();
                let exists = self.events[channel].iter().any(|e| e.0 == record);
                place.2 = if exists { record } else { 0 };
            }
        }
        let mut handle = || {
            self.handles += 1;
            ContextHandle {
                attributes: 0,
                uuid: Uuid::new(self.handles, 0, 0, [0; 8]),
            }
        };
        let handles = [handle(), handle()];
        self.open.push(Open {
            handles,
            channels,
            newest_first: !subscribe && flags & 0x200 != 0,
            is_subscription: subscribe,
        });
        self.open.len() - 1
    }

    fn next(&mut self, handle: ContextHandle, count: usize) -> Option<Vec<Vec<u8>>> {
        let open = self.open.iter_mut().find(|o| o.handles[0] == handle)?;
        self.asks += 1;
        let mut records = Vec::new();
        for index in 0..open.channels.len() {
            let (channel, query, last) = open.channels[index].clone();
            let mut events: Vec<Event> = self.events[&channel].clone();
            events.retain(|e| selects(&channel, &query, *e) && e.0 > last);
            if open.newest_first {
                events.reverse();
            }
            events.truncate(count - records.len());
            for event in events {
                open.channels[index].2 = event.0;
                let numbers: Vec<u64> = open.channels.iter().map(|c| c.2).collect();
                records.push(record(&channel, event, index, &numbers));
            }
        }
        if open.is_subscription && !records.is_empty() {
            self.reads.push(records.len());
        }
        Some(records)
    }
}

impl Service for EventLog {
    fn interface(&self) -> SyntaxId {
        EVENT_SERVICE
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let malformed = |_| BAD_STUB_DATA;
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        match opnum {
            0 | 5 => {
                let path: Option<WideString> = d.read_value().map_err(malformed)?;
                let query: WideString = d.read_value().map_err(malformed)?;
                let bookmark: Option<WideString> = match opnum {
                    0 => d.read_value().map_err(malformed)?,
                    _ => None,
                };
                let flags: u32 = d.read_value().map_err(malformed)?;
                let mut logs = self.0.lock().unwrap();
                let path = path.as_ref().map(|p| p.0.as_str());
                let bookmark = bookmark.as_ref().map(|b| b.0.as_str());
                let is_known = path.is_none_or(|path| logs.events.contains_key(path));
                let (handles, channels) = if is_known {
                    let index = logs.open(path, &query.0, bookmark, flags, opnum == 0);
                    let open = &logs.open[index];
                    (open.handles, open.channels.iter().map(|c| c.0.clone()).collect())
                } else {
                    ([ContextHandle::default(); 2], Vec::new())
                };
                e.write_value(&handles[0]).unwrap();
                e.write_value(&handles[1]).unwrap();
                e.write_value(&u32::try_from(channels.len()).unwrap()).unwrap();
                let channels: Vec<QueryChannelInfo> = channels
                    .into_iter()
                    .map(|name: String| QueryChannelInfo {
                        name: Some(WideString::from(name.as_str())),
                        status: 0,
                    })
                    .collect();
                e.write_value(&Some(channels)).unwrap();
                e.write_value(&[0u32; 3]).unwrap();
                e.write_value(&if is_known { 0 } else { error::CHANNEL_NOT_FOUND })
                    .unwrap();
            }
            2 | 11 => {
                let handle = d.read_value().map_err(malformed)?;
                let count: u32 = d.read_value().map_err(malformed)?;
                let records = self
                    .0
                    .lock()
                    .unwrap()
                    .next(handle, usize::try_from(count).unwrap())
                    .ok_or(CONTEXT_MISMATCH)?;
                if records.is_empty() {
                    // Instead of the wait that the client asks for.
                    std::thread::sleep(Duration::from_millis(2));
                }
                let sizes: Vec<u32> = records.iter().map(|r| u32::try_from(r.len()).unwrap()).collect();
                let offsets: Vec<u32> = (0..sizes.len()).map(|i| sizes[..i].iter().sum()).collect();
                let result = match (records.is_empty(), opnum) {
                    (false, _) => 0,
                    (true, 2) => error::TIMEOUT,
                    _ => error::NO_MORE_ITEMS,
                };
                e.write_value(&u32::try_from(records.len()).unwrap()).unwrap();
                e.write_value(&Some(offsets)).unwrap();
                e.write_value(&Some(sizes)).unwrap();
                e.write_value(&u32::try_from(records.concat().len()).unwrap()).unwrap();
                e.write_value(&Some(records.concat())).unwrap();
                e.write_value(&result).unwrap();
            }
            13 => {
                let handle: ContextHandle = d.read_value().map_err(malformed)?;
                let mut logs = self.0.lock().unwrap();
                logs.open.retain(|o| o.handles[1] != handle);
                e.write_value(&ContextHandle::default()).unwrap();
                e.write_value(&0u32).unwrap();
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

type Transport = StreamTransport<DuplexStream>;

impl EventLog {
    fn new(channels: &[&str]) -> Self {
        let log = Self::default();
        let events = channels.iter().map(|c| ((*c).to_owned(), Vec::new())).collect();
        log.0.lock().unwrap().events = events;
        log
    }

    /// Writes the events `ids` to a channel, at times of the same numbers.
    fn write(&self, channel: &str, ids: core::ops::RangeInclusive<u64>) {
        let mut logs = self.0.lock().unwrap();
        logs.events.get_mut(channel).unwrap().extend(ids.map(|id| (id, id, 4)));
    }

    /// Ends all the connections.
    fn cut(&self) {
        let mut logs = self.0.lock().unwrap();
        logs.connections.drain(..).for_each(|c| c.abort());
        logs.open.clear();
    }

    async fn connect(self) -> Result<EventServiceClient<Transport>, RpcError> {
        let failure = {
            let mut logs = self.0.lock().unwrap();
            logs.connects += 1;
            logs.failures.pop()
        };
        if let Some(failure) = failure {
            return Err(failure);
        }
        let services = Services::new(vec![Arc::new(self.clone()) as Arc<dyn Service>]);
        let server = Server::new(services, ConnectionConfig::new(Vec::new()));
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let is_silent = Arc::new(AtomicBool::new(false));
        let silent = Arc::clone(&is_silent);
        let serving = tokio::spawn(async move {
            let mut serving = Box::pin(server.serve_stream(stream));
            core::future::poll_fn(|context| match silent.load(Ordering::Relaxed) {
                true => Poll::Pending,
                false => serving.as_mut().poll(context).map(drop),
            })
            .await;
        });
        self.0.lock().unwrap().connections.push(serving.abort_handle());
        let binder = Binder::new(BindConfig::new(vec![EVENT_SERVICE]))?;
        let client = RpcClient::bind(StreamTransport::new(client), binder).await?;
        let silent = self.0.lock().unwrap().silent.pop();
        is_silent.store(silent.is_some(), Ordering::Relaxed);
        Ok(EventServiceClient::new(client))
    }

    fn subscribe(&self, source: LogSource, start: Start) -> LogSubscription<Transport> {
        let log = self.clone();
        LogSubscription::new(move || log.clone().connect(), source, start).with_options(options())
    }
}

fn options() -> Options {
    Options {
        batch: 3,
        // The service of these tests answers at once.
        wait: Duration::from_secs(3600),
        first_delay: Duration::from_millis(2),
        longest_delay: Duration::from_millis(10),
    }
}

fn system() -> LogSource {
    LogSource::channel("System", "*")
}

async fn item(events: &mut LogSubscription<Transport>) -> LogItem {
    let next = tokio::time::timeout(Duration::from_secs(20), events.next()).await;
    next.expect("no event").unwrap().unwrap()
}

/// The next events: their numbers.
async fn ids(events: &mut LogSubscription<Transport>, count: usize) -> Vec<u64> {
    let mut ids = Vec::new();
    for _ in 0..count {
        match item(events).await {
            LogItem::Event(event) => ids.push(event.system.record_id.unwrap()),
            LogItem::Lost(loss) => panic!("{loss:?}"),
        }
    }
    ids
}

/// Nothing comes for a while.
async fn silence(events: &mut LogSubscription<Transport>) {
    loop {
        let next = tokio::time::timeout(Duration::from_millis(60), events.next()).await;
        assert!(next.is_err(), "{next:?}");
        // On a busy machine, it may not have been connected yet.
        if events.bookmark().is_some() {
            break;
        }
    }
}

#[tokio::test]
async fn each_event_comes_once_across_breaks() {
    let log = EventLog::new(&["System"]);
    log.write("System", 1..=5);
    let mut events = log.subscribe(system(), Start::Oldest);
    assert_eq!(ids(&mut events, 1).await, [1]);
    // In the middle of a batch.
    log.cut();
    assert_eq!(ids(&mut events, 4).await, [2, 3, 4, 5]);
    // While it waits; events come meanwhile.
    let (next, ()) = tokio::join!(ids(&mut events, 2), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        log.cut();
        log.write("System", 6..=7);
    });
    assert_eq!(next, [6, 7]);
    // A caller that gives up waiting, and comes back.
    silence(&mut events).await;
    log.write("System", 8..=8);
    assert_eq!(ids(&mut events, 1).await, [8]);
    let open = log.0.lock().unwrap().open.len();
    events.close().await;
    assert_eq!(log.0.lock().unwrap().open.len(), open - 1);
    assert_eq!(events.next().await.unwrap(), None);
}

#[tokio::test]
async fn a_stored_bookmark_and_the_start() {
    let log = EventLog::new(&["System"]);
    log.write("System", 1..=5);
    let mut events = log.subscribe(system(), Start::Oldest);
    let LogItem::Event(event) = item(&mut events).await else {
        panic!("no event");
    };
    // The third of the batch is not the caller's yet.
    assert_eq!(ids(&mut events, 1).await, [2]);
    let stored = events.bookmark().unwrap().to_string();
    assert_eq!(
        (event.bookmark.to_string().as_str(), stored.as_str()),
        ("1|System|1|T1", "1|System|2|T2")
    );
    drop(events);
    let start = Start::After(stored.parse::<Bookmark>().unwrap());
    let mut events = log.subscribe(system(), start);
    assert_eq!(ids(&mut events, 3).await, [3, 4, 5]);

    // Only what comes after the first connection, also when that one breaks before any event.
    let mut events = log.subscribe(system(), Start::Now);
    silence(&mut events).await;
    log.cut();
    log.write("System", 6..=6);
    assert_eq!(ids(&mut events, 1).await, [6]);

    // A log without events.
    let log = EventLog::new(&["System"]);
    let mut events = log.subscribe(system(), Start::Now);
    silence(&mut events).await;
    log.cut();
    log.write("System", 1..=1);
    assert_eq!(ids(&mut events, 1).await, [1]);
}

#[tokio::test]
async fn what_the_log_lost() {
    let log = EventLog::new(&["System"]);
    log.write("System", 1..=3);
    let mut events = log.subscribe(system(), Start::Oldest);
    assert_eq!(ids(&mut events, 3).await, [1, 2, 3]);
    let lost = |reason, first, last| {
        LogItem::Lost(LogLoss {
            channel: "System".to_owned(),
            reason,
            first,
            last,
        })
    };
    let replace = |new: Vec<Event>| {
        log.cut();
        log.0.lock().unwrap().events.insert("System".to_owned(), new);
    };

    // The last one that was read is gone, and nothing else.
    replace(vec![(4, 4, 4), (5, 5, 4)]);
    assert_eq!(ids(&mut events, 2).await, [4, 5]);
    // Two more are gone.
    replace(vec![(8, 8, 4), (9, 9, 4)]);
    assert_eq!(item(&mut events).await, lost(LossReason::Overwritten, 6, Some(7)));
    assert_eq!(ids(&mut events, 2).await, [8, 9]);
    // A log that starts its numbers again: with fewer events, with one of the same number, and with none.
    replace(vec![(1, 20, 4), (2, 21, 4)]);
    assert_eq!(item(&mut events).await, lost(LossReason::Cleared, 10, None));
    assert_eq!(ids(&mut events, 2).await, [1, 2]);
    replace(vec![(1, 30, 4), (2, 31, 4), (3, 32, 4)]);
    assert_eq!(item(&mut events).await, lost(LossReason::Cleared, 3, None));
    assert_eq!(ids(&mut events, 3).await, [1, 2, 3]);
    replace(Vec::new());
    assert_eq!(item(&mut events).await, lost(LossReason::Cleared, 4, None));
    log.write("System", 1..=1);
    assert_eq!(ids(&mut events, 1).await, [1]);
}

/// A connected subscription goes on with what the log has: the numbers tell what it does not.
#[tokio::test]
async fn what_the_log_lost_while_connected() {
    // With another query, the others may be ones that it does not select.
    for (query, is_known) in [("*", true), ("*[System[Level=4]]", false)] {
        let log = EventLog::new(&["System"]);
        let replace = |ids| {
            log.0.lock().unwrap().events.insert("System".to_owned(), Vec::new());
            log.write("System", ids);
        };
        replace(1..=2);
        let mut events = log.subscribe(LogSource::channel("System", query), Start::Oldest);
        assert_eq!(ids(&mut events, 2).await, [1, 2]);
        // The next one is there.
        replace(3..=4);
        assert_eq!(ids(&mut events, 2).await, [3, 4]);
        // It is not.
        replace(8..=9);
        if is_known {
            let lost = LogLoss {
                channel: "System".to_owned(),
                reason: LossReason::Overwritten,
                first: 5,
                last: Some(7),
            };
            assert_eq!(item(&mut events).await, LogItem::Lost(lost));
        }
        assert_eq!(ids(&mut events, 2).await, [8, 9]);
        assert_eq!(log.0.lock().unwrap().connects, 1);
    }
}

/// The position is the one in the log that is read, not that of the log that the event comes from.
#[tokio::test]
async fn forwarded_events() {
    let log = EventLog::new(&[FORWARDED]);
    log.write(FORWARDED, 1..=3);
    let mut events = log.subscribe(LogSource::channel(FORWARDED, "*"), Start::Oldest);
    assert_eq!(ids(&mut events, 3).await, [1001, 1002, 1003]);
    assert_eq!(events.bookmark().unwrap().to_string(), "1|ForwardedEvents|3|T3");
    log.cut();
    log.write(FORWARDED, 4..=4);
    assert_eq!(ids(&mut events, 1).await, [1004]);

    let lost = |reason, first, last| {
        LogItem::Lost(LogLoss {
            channel: FORWARDED.to_owned(),
            reason,
            first,
            last,
        })
    };
    let replace = |new: Vec<Event>| {
        log.cut();
        log.0.lock().unwrap().events.insert(FORWARDED.to_owned(), new);
    };
    replace(vec![(8, 8, 4)]);
    assert_eq!(item(&mut events).await, lost(LossReason::Overwritten, 5, Some(7)));
    assert_eq!(ids(&mut events, 1).await, [1008]);
    replace(vec![(1, 20, 4)]);
    assert_eq!(item(&mut events).await, lost(LossReason::Cleared, 9, None));
    assert_eq!(ids(&mut events, 1).await, [1001]);

    let mut events = log.subscribe(LogSource::channel(FORWARDED, "*"), Start::Now);
    silence(&mut events).await;
    assert_eq!(events.bookmark().unwrap().to_string(), "1|ForwardedEvents|1|T20");
}

#[tokio::test]
async fn a_query_of_two_channels() {
    let log = EventLog::new(&["Application", "System"]);
    log.write("Application", 1..=2);
    log.write("System", 11..=12);
    let query = "<QueryList><Query Id='0'><Select Path='Application'>*</Select><Select Path='System'>*</Select>\
                 </Query></QueryList>";
    let mut events = log.subscribe(LogSource::structured(query), Start::Oldest);
    assert_eq!(ids(&mut events, 4).await, [1, 2, 11, 12]);
    assert_eq!(
        events.bookmark().unwrap().to_string(),
        "1|System|12|T12|Application|2|T2"
    );
    log.cut();
    log.write("Application", 3..=3);
    assert_eq!(ids(&mut events, 1).await, [3]);

    let mut events = log.subscribe(LogSource::structured(query), Start::Now);
    silence(&mut events).await;
    log.cut();
    log.write("System", 13..=13);
    assert_eq!(ids(&mut events, 1).await, [13]);
}

/// Events that the query does not select push the last one that it did out of the log.
#[tokio::test]
async fn a_quiet_subscription_is_not_a_loss() {
    let log = EventLog::new(&["System"]);
    log.0
        .lock()
        .unwrap()
        .events
        .insert("System".to_owned(), vec![(1, 1, 2)]);
    let mut events = log.subscribe(LogSource::channel("System", "*[System[Level=2]]"), Start::Oldest);
    assert_eq!(ids(&mut events, 1).await, [1]);
    log.write("System", 2..=9);
    let (next, ()) = tokio::join!(events.next(), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::time::resume();
        // Until the client has asked for the end of the log, and for events since then.
        let asks = || log.0.lock().unwrap().asks;
        let before = asks();
        while asks() < before + 6 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        log.cut();
        let new = vec![(9, 9, 4), (10, 10, 2)];
        log.0.lock().unwrap().events.insert("System".to_owned(), new);
    });
    assert!(matches!(next, Ok(Some(LogItem::Event(_)))), "{next:?}");
    let bookmark = events.bookmark().unwrap().to_string();
    assert_eq!(bookmark, "1|System|10|T10");
}

#[tokio::test]
async fn a_slow_reader_leaves_the_events_on_the_server() {
    let log = EventLog::new(&["System"]);
    log.write("System", 1..=100);
    let mut events = log.subscribe(system(), Start::Oldest);
    assert_eq!(ids(&mut events, 4).await, [1, 2, 3, 4]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(log.0.lock().unwrap().reads, [3, 3]);
}

/// A server that says nothing once it is connected: another attempt after some time.
#[tokio::test(start_paused = true)]
async fn a_silent_server() {
    let log = EventLog::new(&["System"]);
    log.0.lock().unwrap().silent.push(());
    let written = log.clone();
    let mut events = log.subscribe(system(), Start::Now).with_observer(move |state| {
        if matches!(state, State::Connected) {
            written.write("System", 1..=1);
        }
    });
    let next = tokio::time::timeout(Duration::from_secs(600), events.next()).await;
    assert!(matches!(next, Ok(Ok(Some(LogItem::Event(_))))), "{next:?}");
    assert_eq!(log.0.lock().unwrap().connects, 2);
}

#[tokio::test]
async fn only_what_can_pass_is_tried_again() {
    let log = EventLog::new(&["System"]);
    log.write("System", 1..=1);
    let refused = || RpcError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
    // The last one first.
    log.0.lock().unwrap().failures = vec![RpcError::EndpointNotFound, refused(), refused()];
    let states = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&states);
    let mut events = log.subscribe(system(), Start::Oldest).with_observer(move |state| {
        seen.lock().unwrap().push(match state {
            State::Connected => "connected".to_owned(),
            State::Waiting { error, .. } => format!("{:#010x}", error.hresult()),
        });
    });
    assert_eq!(ids(&mut events, 1).await, [1]);
    assert_eq!(
        *states.lock().unwrap(),
        ["0x800706ba", "0x800706ba", "0x800706d9", "connected"]
    );
    assert_eq!(log.0.lock().unwrap().connects, 4);

    // A login that is refused: one attempt, and the end.
    log.cut();
    log.0.lock().unwrap().failures = vec![RpcError::Fault {
        opnum: 0,
        status: ACCESS_DENIED,
    }];
    let error = events.next().await.unwrap_err();
    assert_eq!(error.hresult(), 0x8007_0005);
    assert_eq!(events.next().await.unwrap(), None);
    assert_eq!(log.0.lock().unwrap().connects, 5);

    // A channel that is not there.
    let mut events = log.subscribe(LogSource::channel("Nope", "*"), Start::Oldest);
    let error = events.next().await.unwrap_err();
    assert_eq!(error.hresult(), 0x8007_0000 | error::CHANNEL_NOT_FOUND);
    assert_eq!(log.0.lock().unwrap().connects, 6);
}
