//! The client against `IEventService` implemented on the test server of ironmsrpc-server.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::Uuid;
use ironmsrpc_even6::{
    EVENT_SERVICE, EventDescriptor, EventServiceClient, MessageRequest, Variant, error, message_flags, parse_binxml,
    publisher_property, query_flags, seek_flags, subscribe_flags,
};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};

/// `RPC_X_BAD_STUB_DATA`.
const BAD_STUB_DATA: u32 = 1783;
const EVENTS: usize = 5;

/// The open handles, with the position of queries.
#[derive(Default)]
struct EventLog {
    open: Mutex<Vec<(ContextHandle, usize)>>,
    /// The channels cleared, and the files made.
    cleared: Mutex<Vec<String>>,
    files: Mutex<Vec<String>>,
    /// Closing a handle fails.
    refuses_to_close: AtomicBool,
}

impl EventLog {
    fn open(&self) -> ContextHandle {
        let mut open = self.open.lock().unwrap();
        let n = open.last().map_or(1, |(h, _)| h.uuid.data1 + 1);
        let handle = ContextHandle {
            attributes: 0,
            uuid: Uuid::new(n, 0, 0, [0; 8]),
        };
        open.push((handle, 0));
        handle
    }

    /// Makes a file, or tells why not.
    fn save(&self, path: &str) -> u32 {
        let mut files = self.files.lock().unwrap();
        if files.iter().any(|f| f == path) {
            return error::FILE_EXISTS;
        }
        files.push(path.to_owned());
        0
    }
}

/// `<E>n</E>`, without a template.
fn event(n: usize) -> Vec<u8> {
    let digit = b'0' + u8::try_from(n).unwrap();
    vec![
        0x0F, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, b'E', 0, 0, 0, 2, 5, 1, 1, 0, digit, 0, 4, 0,
    ]
}

fn record(n: usize) -> Vec<u8> {
    let xml = event(n);
    let len = u32::try_from(xml.len()).unwrap();
    let mut bytes = Vec::new();
    for field in [len + 24 + 32, 16, 16, len + 24, len] {
        bytes.extend(u32::to_le_bytes(field));
    }
    bytes.extend(xml);
    for field in [0, 32, 24, 1, 0, 0, 24] {
        bytes.extend(u32::to_le_bytes(field));
    }
    bytes.extend(u64::try_from(n).unwrap().to_le_bytes());
    bytes
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

impl Service for EventLog {
    fn interface(&self) -> SyntaxId {
        EVENT_SERVICE
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let malformed = |_| BAD_STUB_DATA;
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let no_info = [0u32; 3];
        let find = |handle: ContextHandle| {
            let open = self.open.lock().unwrap();
            open.iter().position(|(h, _)| *h == handle).ok_or(6u32)
        };
        match opnum {
            // A subscription, or a query.
            0 | 5 => {
                let path: Option<WideString> = d.read_value().map_err(malformed)?;
                let query: WideString = d.read_value().map_err(malformed)?;
                if opnum == 0 {
                    let bookmark: Option<WideString> = d.read_value().map_err(malformed)?;
                    assert_eq!(bookmark, None);
                }
                let flags: u32 = d.read_value().map_err(malformed)?;
                assert_eq!(flags, if opnum == 0 { 0x1000_0002 } else { 0x101 });
                let result = if query.0 == "[" { error::INVALID_QUERY } else { 0 };
                let handles = if result == 0 {
                    [self.open(), self.open()]
                } else {
                    [ContextHandle::default(); 2]
                };
                e.write_value(&handles[0]).unwrap();
                e.write_value(&handles[1]).unwrap();
                e.write_value(&1u32).unwrap();
                // An array of one structure: a name and a status.
                e.write_value(&Some(vec![ironmsrpc_even6::QueryChannelInfo { name: path, status: 0 }]))
                    .unwrap();
                e.write_value(&no_info).unwrap();
                e.write_value(&result).unwrap();
            }
            4 => {
                assert_eq!(stub, []);
                e.write_value(&self.open()).unwrap();
                e.write_value(&0u32).unwrap();
            }
            6 | 7 => {
                find(d.read_value().map_err(malformed)?)?;
                let mut info = no_info;
                let result = if opnum == 6 {
                    let channel: WideString = d.read_value().map_err(malformed)?;
                    let backup: Option<WideString> = d.read_value().map_err(malformed)?;
                    let flags: u32 = d.read_value().map_err(malformed)?;
                    assert_eq!(flags, 0);
                    let saved = backup.map_or(0, |path| self.save(&path.0));
                    match (channel.0.as_str(), saved) {
                        ("System", 0) => {
                            self.cleared.lock().unwrap().push(channel.0);
                            0
                        }
                        ("System", refused) => refused,
                        _ => error::CHANNEL_NOT_FOUND,
                    }
                } else {
                    let path: Option<WideString> = d.read_value().map_err(malformed)?;
                    let query: WideString = d.read_value().map_err(malformed)?;
                    let backup: WideString = d.read_value().map_err(malformed)?;
                    let flags: u32 = d.read_value().map_err(malformed)?;
                    assert_eq!((path, flags), (Some(WideString::from("System")), 0x1001));
                    if query.0 == "[" {
                        // Only the structure has the error.
                        info = [error::INVALID_QUERY, 0, 0];
                        0
                    } else {
                        self.save(&backup.0)
                    }
                };
                e.write_value(&info).unwrap();
                e.write_value(&result).unwrap();
            }
            2 | 11 => {
                let index = find(d.read_value().map_err(malformed)?)?;
                let count: u32 = d.read_value().map_err(malformed)?;
                let position = &mut self.open.lock().unwrap()[index].1;
                let end = EVENTS.min(*position + usize::try_from(count).unwrap());
                let records: Vec<Vec<u8>> = (*position..end).map(record).collect();
                *position = end;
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
            12 => {
                let index = find(d.read_value().map_err(malformed)?)?;
                let to: i64 = d.read_value().map_err(malformed)?;
                self.open.lock().unwrap()[index].1 = EVENTS - 1 - usize::try_from(-to).unwrap();
                e.write_value(&no_info).unwrap();
                e.write_value(&0u32).unwrap();
            }
            13 => {
                let index = find(d.read_value().map_err(malformed)?)?;
                self.open.lock().unwrap().remove(index);
                e.write_value(&ContextHandle::default()).unwrap();
                let refuses = self.refuses_to_close.load(Ordering::SeqCst);
                e.write_value(&if refuses { 5u32 } else { 0 }).unwrap();
            }
            17 => {
                e.write_value(&self.open()).unwrap();
                e.write_value(&no_info).unwrap();
                e.write_value(&0u32).unwrap();
            }
            18 => {
                find(d.read_value().map_err(malformed)?)?;
                let property: u32 = d.read_value().map_err(malformed)?;
                let kind = [0x11, 0x11, 0x11, 0x0A, 0x08, 0x0A, 0x0A, 0x0D][usize::try_from(property).unwrap()];
                let mut value = vec![0; 16];
                value[0] = u8::try_from(property + 1).unwrap();
                value[12] = kind;
                e.write_value(&value).unwrap();
                e.write_value(&16u32).unwrap();
                e.write_value(&0u32).unwrap();
            }
            19 => {
                e.write_value(&2u32).unwrap();
                let names = ["Application", "System"].map(|n| Some(WideString::from(n)));
                e.write_value(&Some(names.to_vec())).unwrap();
                e.write_value(&0u32).unwrap();
            }
            9 => {
                find(d.read_value().map_err(malformed)?)?;
                let size: u32 = d.read_value().map_err(malformed)?;
                let descriptor: Vec<u8> = d.read_value().map_err(malformed)?;
                assert_eq!((size, descriptor.len(), descriptor[0]), (16, 16, 7));
                let message_id: u32 = d.read_value().map_err(malformed)?;
                assert_eq!(message_id, u32::MAX);
                // Longer than the client allows at first.
                let max = u32::from_le_bytes(stub[stub.len() - 4..].try_into().unwrap());
                let message = utf16(&"long ".repeat(1000));
                let needed = u32::try_from(message.len()).unwrap();
                let fits = needed <= max;
                e.write_value(&if fits { needed } else { 0 }).unwrap();
                e.write_value(&needed).unwrap();
                e.write_value(&fits.then_some(message)).unwrap();
                e.write_value(&no_info).unwrap();
                e.write_value(&if fits { 0 } else { error::INSUFFICIENT_BUFFER })
                    .unwrap();
            }
            24 => {
                // No property, then the publisher.
                e.write_value(&0u32).unwrap();
                e.write_value(&None::<Vec<u32>>).unwrap();
                e.write_value(&self.open()).unwrap();
                e.write_value(&0u32).unwrap();
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

#[tokio::test]
async fn read_events() {
    for ndr64 in [false, true] {
        let log = Arc::new(EventLog::default());
        let services = Services::new(vec![Arc::clone(&log) as Arc<dyn Service>]);
        let server = Server::new(services, ConnectionConfig::new(Vec::new()));
        let binder = Binder::new(BindConfig::new(vec![EVENT_SERVICE]).with_ndr64(ndr64)).unwrap();
        let client = EventServiceClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap());

        assert_eq!(client.channels().await.unwrap(), ["Application", "System"]);
        let flags = query_flags::OLDEST_FIRST;
        match client.query(Some("System"), "[", flags).await {
            Err(Error::Status { status, .. }) => assert_eq!(status, error::INVALID_QUERY),
            other => panic!("{other:?}"),
        }
        let query = client.query(Some("System"), "*", flags).await.unwrap();
        assert_eq!(
            (query.channels[0].name.as_str(), query.channels[0].status),
            ("System", 0)
        );
        let mut events = Vec::new();
        loop {
            let records = client.next(&query, 2, 1000).await.unwrap();
            if records.is_empty() {
                break;
            }
            events.extend(
                records
                    .iter()
                    .map(|r| (parse_binxml(&r.binxml).unwrap().text(), r.record_numbers[0])),
            );
        }
        let expected: Vec<_> = (0..5u64).map(|n| (n.to_string(), n)).collect();
        assert_eq!(events, expected);
        client.seek(&query, -1, None, seek_flags::LAST).await.unwrap();
        assert_eq!(client.next(&query, 10, 1000).await.unwrap().len(), 2);
        client.close_query(query).await.unwrap();

        // None yet is not an error for a subscription.
        let subscription = client
            .subscribe(Some("System"), "*", None, subscribe_flags::OLDEST_RECORD)
            .await
            .unwrap();
        assert_eq!(client.next(&subscription, 10, 1000).await.unwrap().len(), 5);
        assert_eq!(client.next(&subscription, 10, 1000).await.unwrap(), []);
        client.close_query(subscription).await.unwrap();

        let information = client
            .log_information("System", query_flags::CHANNEL_PATH)
            .await
            .unwrap();
        assert_eq!((information.creation_time, information.file_size), (1, 4));
        assert_eq!(
            (information.record_count, information.oldest_record_number),
            (6, Some(7))
        );
        assert!(information.is_full);
        // What was read is there, whatever closing the log gives.
        log.refuses_to_close.store(true, Ordering::SeqCst);
        let again = client.log_information("System", query_flags::CHANNEL_PATH).await;
        assert_eq!(again.unwrap(), information);
        log.refuses_to_close.store(false, Ordering::SeqCst);

        let publisher = client.open_publisher("Test", 0).await.unwrap();
        assert_eq!(publisher.guid, None);
        let request = MessageRequest {
            event: EventDescriptor {
                id: 7,
                ..EventDescriptor::default()
            },
            message_id: None,
            values: &[Variant::String("a".to_owned())],
            flags: message_flags::EVENT,
        };
        let message = client.message(Some(&publisher), &request).await.unwrap();
        assert_eq!(message.len(), 5000);
        // Not one of the lists.
        let help = client
            .publisher_properties(&publisher, publisher_property::HELP_LINK)
            .await;
        assert!(matches!(help, Err(Error::Protocol(_))));
        client.close_publisher(publisher).await.unwrap();
        assert_eq!(log.open.lock().unwrap().len(), 0, "handles left open");
    }
}

#[tokio::test]
async fn clear_and_export() {
    let status_of = |result: Result<(), Error>| match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("{other:?}"),
    };
    for ndr64 in [false, true] {
        let log = Arc::new(EventLog::default());
        let services = Services::new(vec![Arc::clone(&log) as Arc<dyn Service>]);
        let server = Server::new(services, ConnectionConfig::new(Vec::new()));
        let binder = Binder::new(BindConfig::new(vec![EVENT_SERVICE]).with_ndr64(ndr64)).unwrap();
        let client = EventServiceClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap());

        let flags = query_flags::TOLERATE_QUERY_ERRORS;
        client
            .export_log(Some("System"), "*", r"C:\a.evtx", flags)
            .await
            .unwrap();
        let exists = client.export_log(Some("System"), "*", r"C:\a.evtx", flags).await;
        assert_eq!(status_of(exists), error::FILE_EXISTS);
        // The return value is a success, and the structure beside it has the error.
        let wrong = client.export_log(Some("System"), "[", r"C:\b.evtx", flags).await;
        assert_eq!(status_of(wrong), error::INVALID_QUERY);

        let exists = client.clear_log("System", Some(r"C:\a.evtx")).await;
        assert_eq!(status_of(exists), error::FILE_EXISTS);
        client.clear_log("System", Some("")).await.unwrap_err();
        let unknown = client.clear_log("Nope", None).await;
        assert_eq!(status_of(unknown), error::CHANNEL_NOT_FOUND);
        assert!(log.cleared.lock().unwrap().is_empty());
        client.clear_log("System", Some(r"C:\b.evtx")).await.unwrap();
        client.clear_log("System", None).await.unwrap();
        assert_eq!(*log.cleared.lock().unwrap(), ["System", "System"]);
        assert_eq!(*log.files.lock().unwrap(), [r"C:\a.evtx", r"C:\b.evtx"]);
        assert_eq!(log.open.lock().unwrap().len(), 0, "control handles left open");
    }
}
