//! The eventlog client against in-memory event logs implemented on the test server of ironmsrpc-server: the
//! request stubs as the server decodes them, `EVENTLOGRECORD` buffers as the client parses them, sequential and seek
//! reads forwards and backwards, the `STATUS_BUFFER_TOO_SMALL` retry, event sources and `ElfrReportEventW`, and
//! NTLM with packet privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_even::{
    EVENTLOG, EventLogClient, EventLogRecord, NewEvent, OPNUM_CLEAR_ELFW, OPNUM_CLOSE_EL,
    OPNUM_DEREGISTER_EVENT_SOURCE, OPNUM_GET_LOG_INFORMATION, OPNUM_NUMBER_OF_RECORDS, OPNUM_OLDEST_RECORD,
    OPNUM_OPEN_ELW, OPNUM_READ_ELW, OPNUM_REGISTER_EVENT_SOURCE_W, OPNUM_REPORT_EVENT_W, encode_record, event_type,
    read_flags, status as even_status,
};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, RpcSid, RpcUnicodeString, ndr_struct};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, sspi_binder};
use tokio::io::DuplexStream;

/// Records per `ElfrReadELW` response at most, so that reading takes several calls.
const BATCH: usize = 3;
/// `STATUS_INVALID_HANDLE`.
const INVALID_HANDLE: u32 = 0xC000_0008;
/// `STATUS_OBJECT_NAME_COLLISION`.
const NAME_COLLISION: u32 = 0xC000_0035;
const TIME_WRITTEN: u32 = 1_766_000_000;

ndr_struct! {
    /// A pointer to an `RPC_UNICODE_STRING`, as `ElfrReportEventW` sends its insertion strings.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct Insertion {
        string: Option<RpcUnicodeString>,
    }
}

/// An open log, or a registered event source writing to one.
struct Handle {
    log: String,
    source: Option<String>,
    /// The next record of a sequential read, and its direction.
    cursor: Option<(usize, bool)>,
}

struct EventLogs {
    /// By lowercase name.
    logs: Mutex<HashMap<String, Vec<EventLogRecord>>>,
    handles: Mutex<HashMap<Uuid, Handle>>,
    next_handle: AtomicU32,
    /// The logs saved in files, by path.
    files: Mutex<HashMap<String, Vec<EventLogRecord>>>,
}

fn sid() -> RpcSid {
    RpcSid {
        revision: 1,
        sub_authority_count: 5,
        identifier_authority: [0, 0, 0, 0, 0, 5],
        sub_authority: vec![21, 1_111_111_111, 2_222_222_222, 3_333_333_333, 1104],
    }
}

fn record(number: u32, source: &str, event_id: u32, strings: &[&str], data: Vec<u8>) -> EventLogRecord {
    EventLogRecord {
        record_number: number,
        time_generated: TIME_WRITTEN - 60 + number,
        time_written: TIME_WRITTEN + number,
        event_id,
        event_type: if number.is_multiple_of(3) {
            event_type::WARNING
        } else {
            event_type::INFORMATION
        },
        event_category: u16::try_from(number % 4).unwrap(),
        source_name: source.to_owned(),
        computer_name: "SERVER01".to_owned(),
        user_sid: number.is_multiple_of(2).then(sid),
        strings: strings.iter().map(|s| (*s).to_owned()).collect(),
        data,
    }
}

impl EventLogs {
    fn new() -> Self {
        // Application starts at record 101, as a log that wrapped; its fifth record is larger than the client's
        // first 64 KiB buffer.
        let application: Vec<EventLogRecord> = (101..=108)
            .map(|n| {
                let data = if n == 105 {
                    vec![0xA5; 70_000]
                } else {
                    vec![u8::try_from(n).unwrap(); 8]
                };
                record(n, "Contoso", 1000 + n, &["first", "second"], data)
            })
            .collect();
        let system = vec![record(
            1,
            "Service Control Manager",
            7036,
            &["Spooler", "running"],
            Vec::new(),
        )];
        Self {
            logs: Mutex::new(HashMap::from([
                ("application".to_owned(), application),
                ("system".to_owned(), system),
            ])),
            handles: Mutex::new(HashMap::new()),
            next_handle: AtomicU32::new(1),
            files: Mutex::default(),
        }
    }

    fn clear(&self, handle: &ContextHandle, backup: Option<String>) -> u32 {
        let handles = self.handles.lock().unwrap();
        let Some(open) = handles.get(&handle.uuid) else {
            return INVALID_HANDLE;
        };
        // This server lets nobody clear the System log.
        if open.log == "system" {
            return even_status::ACCESS_DENIED;
        }
        let mut logs = self.logs.lock().unwrap();
        let records = logs.get_mut(&open.log).unwrap();
        // An empty name is no name.
        if let Some(path) = backup.filter(|p| !p.is_empty()) {
            let mut files = self.files.lock().unwrap();
            if files.contains_key(&path) {
                return NAME_COLLISION;
            }
            files.insert(path, records.clone());
        }
        records.clear();
        even_status::SUCCESS
    }

    fn open(&self, log: &str, source: Option<String>) -> ContextHandle {
        let n = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let uuid = Uuid::new(n, 0x4556, 0x454E, [0x80, 0, 0, 0, 0, 0, 0, 4]);
        let handle = Handle {
            log: log.to_owned(),
            source,
            cursor: None,
        };
        self.handles.lock().unwrap().insert(uuid, handle);
        ContextHandle { attributes: 0, uuid }
    }

    fn read(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let handle: ContextHandle = d.read_value()?;
        let flags: u32 = d.read_value()?;
        let offset: u32 = d.read_value()?;
        let size: u32 = d.read_value()?;
        let forwards = flags & read_flags::FORWARDS != 0;
        assert_ne!(forwards, flags & read_flags::BACKWARDS != 0, "one direction");
        let logs = self.logs.lock().unwrap();
        let mut handles = self.handles.lock().unwrap();
        let (buffer, needed, result) = match handles.get_mut(&handle.uuid) {
            None => (Vec::new(), 0, INVALID_HANDLE),
            Some(h) => {
                let records = &logs[&h.log];
                // The index of the first record to read; past the end (or before the start) is the end.
                let start = if flags & read_flags::SEEK != 0 {
                    records.iter().position(|r| r.record_number == offset)
                } else {
                    match h.cursor {
                        Some((next, direction)) if direction == forwards => Some(next),
                        _ if forwards => Some(0),
                        _ => records.len().checked_sub(1),
                    }
                }
                .filter(|&i| i < records.len());
                let order: Vec<usize> = match start {
                    None => Vec::new(),
                    Some(i) if forwards => (i..records.len()).collect(),
                    Some(i) => (0..=i).rev().collect(),
                };
                let mut buffer = Vec::new();
                let mut taken = 0;
                for &i in order.iter().take(BATCH) {
                    let bytes = encode_record(&records[i]);
                    if buffer.len() + bytes.len() > size as usize {
                        break;
                    }
                    buffer.extend(bytes);
                    taken += 1;
                }
                if order.is_empty() {
                    (Vec::new(), 0, even_status::END_OF_FILE)
                } else if taken == 0 {
                    let needed = u32::try_from(encode_record(&records[order[0]]).len()).unwrap();
                    (Vec::new(), needed, even_status::BUFFER_TOO_SMALL)
                } else {
                    let after = order
                        .get(taken)
                        .copied()
                        .unwrap_or(if forwards { records.len() } else { usize::MAX });
                    h.cursor = Some((after, forwards));
                    (buffer, 0, even_status::SUCCESS)
                }
            }
        };
        // [size_is(NumberOfBytesToRead)]: the whole buffer, the bytes read in front.
        let read = u32::try_from(buffer.len()).unwrap();
        let mut whole = buffer;
        whole.resize(size as usize, 0);
        e.write_value(&whole).unwrap();
        e.write_value(&read).unwrap();
        e.write_value(&needed).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn report(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let handle: ContextHandle = d.read_value()?;
        let time: u32 = d.read_value()?;
        let kind: u16 = d.read_value()?;
        let category: u16 = d.read_value()?;
        let event_id: u32 = d.read_value()?;
        let count: u16 = d.read_value()?;
        let data_size: u32 = d.read_value()?;
        let computer: RpcUnicodeString = d.read_value()?;
        let user: Option<RpcSid> = d.read_value()?;
        let strings: Option<Vec<Insertion>> = d.read_value()?;
        let data: Option<Vec<u8>> = d.read_value()?;
        let flags: u16 = d.read_value()?;
        assert_eq!(flags, 0);
        let _record_number: Option<u32> = d.read_value()?;
        let _time_written: Option<u32> = d.read_value()?;
        let strings: Vec<String> = strings
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.string.and_then(|s| s.0).unwrap_or_default())
            .collect();
        assert_eq!(strings.len(), usize::from(count));
        let data = data.unwrap_or_default();
        assert_eq!(data.len(), data_size as usize);
        let handles = self.handles.lock().unwrap();
        let (number, result) = match handles.get(&handle.uuid) {
            Some(Handle {
                log,
                source: Some(source),
                ..
            }) => {
                let mut logs = self.logs.lock().unwrap();
                let records = logs.get_mut(log).unwrap();
                let number = records.last().map_or(1, |r| r.record_number + 1);
                records.push(EventLogRecord {
                    record_number: number,
                    time_generated: time,
                    time_written: TIME_WRITTEN + number,
                    event_id,
                    event_type: kind,
                    event_category: category,
                    source_name: source.clone(),
                    computer_name: computer.0.unwrap_or_default(),
                    user_sid: user,
                    strings,
                    data,
                });
                (Some(number), even_status::SUCCESS)
            }
            // A log opened for reading is not a source.
            Some(_) => (None, even_status::ACCESS_DENIED),
            None => (None, INVALID_HANDLE),
        };
        e.write_value(&number).unwrap();
        e.write_value(&number.map(|n| TIME_WRITTEN + n)).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        match opnum {
            OPNUM_OPEN_ELW | OPNUM_REGISTER_EVENT_SOURCE_W => {
                let _server: Option<u16> = d.read_value()?;
                let name = d.read_value::<RpcUnicodeString>()?.0.unwrap_or_default();
                let module: RpcUnicodeString = d.read_value()?;
                assert_eq!(module.0, None);
                let (major, minor): (u32, u32) = (d.read_value()?, d.read_value()?);
                assert_eq!((major, minor), (1, 1));
                let (handle, result) = if opnum == OPNUM_REGISTER_EVENT_SOURCE_W {
                    // Sources this server does not know write to Application, as on Windows.
                    (self.open("application", Some(name)), even_status::SUCCESS)
                } else if self.logs.lock().unwrap().contains_key(&name.to_lowercase()) {
                    (self.open(&name.to_lowercase(), None), even_status::SUCCESS)
                } else {
                    (ContextHandle::default(), even_status::ACCESS_DENIED)
                };
                e.write_value(&handle).unwrap();
                e.write_value(&result).unwrap();
            }
            OPNUM_CLOSE_EL | OPNUM_DEREGISTER_EVENT_SOURCE => {
                let handle: ContextHandle = d.read_value()?;
                let closed = self.handles.lock().unwrap().remove(&handle.uuid);
                let result = match closed {
                    Some(h) if h.source.is_some() == (opnum == OPNUM_DEREGISTER_EVENT_SOURCE) => even_status::SUCCESS,
                    _ => INVALID_HANDLE,
                };
                e.write_value(&ContextHandle::default()).unwrap();
                e.write_value(&result).unwrap();
            }
            OPNUM_NUMBER_OF_RECORDS | OPNUM_OLDEST_RECORD => {
                let handle: ContextHandle = d.read_value()?;
                let log = self.handles.lock().unwrap().get(&handle.uuid).map(|h| h.log.clone());
                let (value, result) = match log {
                    None => (0, INVALID_HANDLE),
                    Some(log) => {
                        let logs = self.logs.lock().unwrap();
                        let records = &logs[&log];
                        let value = if opnum == OPNUM_NUMBER_OF_RECORDS {
                            u32::try_from(records.len()).unwrap()
                        } else {
                            records.first().map_or(0, |r| r.record_number)
                        };
                        (value, even_status::SUCCESS)
                    }
                };
                e.write_value(&value).unwrap();
                e.write_value(&result).unwrap();
            }
            OPNUM_CLEAR_ELFW => {
                let handle: ContextHandle = d.read_value()?;
                let backup: Option<RpcUnicodeString> = d.read_value()?;
                let result = self.clear(&handle, backup.and_then(|b| b.0));
                e.write_value(&result).unwrap();
            }
            OPNUM_READ_ELW => self.read(&mut d, &mut e)?,
            OPNUM_REPORT_EVENT_W => self.report(&mut d, &mut e)?,
            OPNUM_GET_LOG_INFORMATION => {
                let handle: ContextHandle = d.read_value()?;
                let level: u32 = d.read_value()?;
                let size: u32 = d.read_value()?;
                assert_eq!((level, size), (0, 4), "EVENTLOG_FULL_INFORMATION");
                let known = self.handles.lock().unwrap().contains_key(&handle.uuid);
                // The System log reports itself full.
                let full = self
                    .handles
                    .lock()
                    .unwrap()
                    .get(&handle.uuid)
                    .is_some_and(|h| h.log == "system");
                e.write_value(&u32::from(full).to_le_bytes().to_vec()).unwrap();
                e.write_value(&4u32).unwrap();
                e.write_value(&if known { even_status::SUCCESS } else { INVALID_HANDLE })
                    .unwrap();
            }
            _ => return Ok(Vec::new()),
        }
        Ok(e.into_inner())
    }
}

impl Service for EventLogs {
    fn interface(&self) -> SyntaxId {
        EVENTLOG
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match self.dispatch(call.syntax, opnum, stub) {
            Ok(response) if response.is_empty() => Err(status::NCA_S_OP_RNG_ERROR),
            Ok(response) => Ok(response),
            Err(_) => Err(status::RPC_X_BAD_STUB_DATA),
        }
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

fn numbers(records: &[EventLogRecord]) -> Vec<u32> {
    records.iter().map(|r| r.record_number).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn eventlog_against_the_test_server() {
    let logs = Arc::new(EventLogs::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&logs) as Arc<dyn Service>]);
    let server = Server::new(services, config);

    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![EVENTLOG])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        assert_eq!(
            rpc.context(&EVENTLOG).unwrap().syntax,
            if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 }
        );
        let even = EventLogClient::new(rpc);

        let app = even.open("Application").await.unwrap();
        let before = even.record_count(&app).await.unwrap();
        assert_eq!(even.oldest_record(&app).await.unwrap(), 101);
        assert!(!even.is_full(&app).await.unwrap());

        // Sequential reads forwards, three records at most per call; record 105 needs a bigger buffer.
        let forwards = read_flags::SEQUENTIAL | read_flags::FORWARDS;
        let mut batches = Vec::new();
        loop {
            let batch = even.read(&app, forwards, 0).await.unwrap();
            if batch.is_empty() {
                break;
            }
            batches.push(numbers(&batch));
        }
        assert_eq!(batches[..3], [vec![101, 102, 103], vec![104], vec![105]]);
        let all: Vec<u32> = batches.concat();
        assert_eq!(all.len(), before as usize);
        assert_eq!(all[..8], [101, 102, 103, 104, 105, 106, 107, 108]);

        // A seek, forwards and backwards, and the record's fields.
        let seek = even
            .read(&app, read_flags::SEEK | read_flags::FORWARDS, 106)
            .await
            .unwrap();
        assert_eq!(numbers(&seek), [106, 107, 108]);
        assert_eq!(
            seek[0],
            record(106, "Contoso", 1106, &["first", "second"], vec![106; 8])
        );
        assert_eq!(seek[0].user_sid, Some(sid()));
        assert_eq!(seek[1].user_sid, None);
        let big = even
            .read(&app, read_flags::SEEK | read_flags::BACKWARDS, 105)
            .await
            .unwrap();
        assert_eq!(numbers(&big), [105]);
        assert_eq!(big[0].data, vec![0xA5; 70_000]);
        let back = even
            .read(&app, read_flags::SEEK | read_flags::BACKWARDS, 104)
            .await
            .unwrap();
        assert_eq!(numbers(&back), [104, 103, 102]);
        assert!(
            even.read(&app, read_flags::SEEK | read_flags::FORWARDS, 99)
                .await
                .unwrap()
                .is_empty()
        );

        // Reporting: through a source, not through a log opened for reading.
        let source = even.register_event_source("IronTest").await.unwrap();
        let event = NewEvent {
            time: TIME_WRITTEN,
            event_type: event_type::ERROR,
            event_category: 7,
            event_id: 0xC000_0BB8,
            computer_name: "CLIENT01",
            strings: &["ironmsrpc", if ndr64 { "NDR64" } else { "NDR20" }],
            data: &[1, 2, 3, 4, 5],
        };
        even.report_event(&source, &event).await.unwrap();
        even.report_event(
            &source,
            &NewEvent {
                strings: &[],
                data: &[],
                ..event.clone()
            },
        )
        .await
        .unwrap();
        let denied = even.report_event(&app, &event).await.unwrap_err();
        assert_eq!(status_of(denied), even_status::ACCESS_DENIED);
        even.deregister_event_source(&source).await.unwrap();
        assert_eq!(even.record_count(&app).await.unwrap(), before + 2);
        // A fresh handle reads backwards from the newest record: the seeks above moved this one's position.
        let fresh = even.open("Application").await.unwrap();
        let newest = even
            .read(&fresh, read_flags::SEQUENTIAL | read_flags::BACKWARDS, 0)
            .await
            .unwrap();
        even.close(&fresh).await.unwrap();
        let (latest, reported) = (&newest[0], &newest[1]);
        assert_eq!(latest.source_name, "IronTest");
        assert!(latest.strings.is_empty() && latest.data.is_empty());
        assert_eq!(reported.event_code(), 0x0BB8);
        assert_eq!(reported.event_type, event_type::ERROR);
        assert_eq!(reported.computer_name, "CLIENT01");
        assert_eq!(reported.strings, ["ironmsrpc", if ndr64 { "NDR64" } else { "NDR20" }]);
        assert_eq!(reported.data, [1, 2, 3, 4, 5]);
        even.close(&app).await.unwrap();
        assert_eq!(status_of(even.record_count(&app).await.unwrap_err()), INVALID_HANDLE);

        let system = even.open("system").await.unwrap();
        assert!(even.is_full(&system).await.unwrap());
        let only = even.read(&system, forwards, 0).await.unwrap();
        assert_eq!(only[0].strings, ["Spooler", "running"]);
        assert!(even.read(&system, forwards, 0).await.unwrap().is_empty());
        even.close(&system).await.unwrap();
        assert_eq!(
            status_of(even.open("Nope").await.unwrap_err()),
            even_status::ACCESS_DENIED
        );
        even.into_rpc().close().await.unwrap();
    }
    assert!(logs.handles.lock().unwrap().is_empty(), "every handle closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn clear_a_log() {
    for ndr64 in [false, true] {
        let logs = Arc::new(EventLogs::new());
        let services = Services::new(vec![Arc::clone(&logs) as Arc<dyn Service>]);
        let server = Server::new(services, ConnectionConfig::new(Vec::new()));
        let binder = Binder::new(BindConfig::new(vec![EVENTLOG]).with_ndr64(ndr64)).unwrap();
        let even = EventLogClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap());
        let app = even.open("Application").await.unwrap();

        // A path that the server would take for none sends nothing.
        even.clear(&app, Some("")).await.unwrap_err();
        assert_eq!(even.record_count(&app).await.unwrap(), 8);
        even.clear(&app, Some(r"C:\Logs\old.evtx")).await.unwrap();
        assert_eq!(even.record_count(&app).await.unwrap(), 0);
        assert_eq!(logs.files.lock().unwrap()[r"\??\C:\Logs\old.evtx"].len(), 8);

        // The file exists: the log keeps its events.
        let source = even.register_event_source("IronTest").await.unwrap();
        let event = NewEvent {
            time: TIME_WRITTEN,
            event_type: event_type::INFORMATION,
            event_category: 0,
            event_id: 1,
            computer_name: "CLIENT01",
            strings: &[],
            data: &[],
        };
        even.report_event(&source, &event).await.unwrap();
        even.deregister_event_source(&source).await.unwrap();
        let exists = even.clear(&app, Some(r"C:\Logs\old.evtx")).await.unwrap_err();
        assert_eq!(status_of(exists), NAME_COLLISION);
        assert_eq!(even.record_count(&app).await.unwrap(), 1);
        even.clear(&app, None).await.unwrap();
        assert_eq!(even.record_count(&app).await.unwrap(), 0);
        assert_eq!(logs.files.lock().unwrap().len(), 1);
        even.close(&app).await.unwrap();

        let system = even.open("System").await.unwrap();
        let denied = even.clear(&system, None).await.unwrap_err();
        assert_eq!(status_of(denied), even_status::ACCESS_DENIED);
        assert_eq!(even.record_count(&system).await.unwrap(), 1);
        even.close(&system).await.unwrap();
    }
}

/// Answers every call with the stub that a function makes of the request, and counts them.
struct Scripted {
    calls: AtomicU32,
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
}

impl Service for Scripted {
    fn interface(&self) -> SyntaxId {
        EVENTLOG
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut e = NdrEncoder::new(call.syntax);
        (self.answer)(&mut NdrDecoder::new(call.syntax, stub), &mut e);
        Ok(e.into_inner())
    }
}

async fn scripted(
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
) -> (EventLogClient<StreamTransport<DuplexStream>>, Arc<Scripted>) {
    let service = Arc::new(Scripted {
        calls: AtomicU32::new(0),
        answer,
    });
    let services = Services::new(vec![Arc::clone(&service) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![EVENTLOG])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    (EventLogClient::new(rpc), service)
}

/// A server that always wants one byte more: the client followed it for thousands of calls, or millions.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_always_wants_more() {
    let (client, service) = scripted(|d, e| {
        let _log: ContextHandle = d.read_value().unwrap();
        let _flags: u32 = d.read_value().unwrap();
        let _record: u32 = d.read_value().unwrap();
        let size: u32 = d.read_value().unwrap();
        e.write_value(&Vec::<u8>::new()).unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&(size + 1)).unwrap();
        e.write_value(&even_status::BUFFER_TOO_SMALL).unwrap();
    })
    .await;
    let handle = ContextHandle::default();
    let asking = client.read(&handle, 0, 0);
    let error = tokio::time::timeout(std::time::Duration::from_secs(20), asking)
        .await
        .expect("the client gives up");
    assert_eq!(status_of(error.unwrap_err()), even_status::BUFFER_TOO_SMALL);
    assert!(service.calls.load(Ordering::Relaxed) < 30);
}
