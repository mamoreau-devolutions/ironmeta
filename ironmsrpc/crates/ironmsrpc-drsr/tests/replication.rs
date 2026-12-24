//! The state of the replication against a domain controller made up of a few tables, on the test server of
//! ironmsrpc-server, in NDR20 and NDR64: partners, failures, the queue, cursors and link values in pages, stamps, and
//! `IDL_DRSReplicaSync`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_drsr::*;
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString};
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient};

const DOMAIN: &str = "DC=contoso,DC=example";
const GROUP: &str = "CN=Staff,CN=Users,DC=contoso,DC=example";
const DC2: &str = "CN=NTDS Settings,CN=DC2,CN=Servers,CN=Paris,CN=Sites,CN=Configuration,DC=contoso,DC=example";
/// 2026-01-01T00:00:00Z.
const NEW_YEAR: u64 = 1_767_225_600;
/// `ERROR_DS_DRA_BAD_NC` and `ERROR_DS_DRA_NO_REPLICA`.
const BAD_NC: u32 = 8440;
const NO_REPLICA: u32 = 8452;
const PAGE: u32 = 2;

fn guid(n: u32) -> Uuid {
    Uuid::new(n, 0x4452, 0x5352, [0x80, 0, 0, 0, 0, 0, 0, 6])
}

fn time(seconds: u64) -> DrsTime {
    DrsTime::new((11_644_473_600 + NEW_YEAR + seconds) * 10_000_000)
}

fn at(seconds: u64) -> Option<SystemTime> {
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(NEW_YEAR + seconds))
}

fn wide(s: &str) -> Option<WideString> {
    Some(s.into())
}

#[derive(Default)]
struct Drs {
    requests: Mutex<Vec<ReplInfoRequestV2>>,
    synchronized: Mutex<Vec<(String, u32)>>,
    /// Answers every request for cursors with the first page and this context.
    stuck: Option<u32>,
    /// Answers with the notified partners when asked for the partners, and the other way around.
    is_swapped: bool,
}

impl Drs {
    fn neighbor(naming_context: &str) -> Neighbor {
        Neighbor {
            naming_context: wide(naming_context),
            source_dsa: wide(DC2),
            source_address: wide("dc2._msdcs.contoso.example"),
            options: drs_option::WRITABLE | drs_option::SCHEDULED,
            naming_context_guid: guid(1),
            source_dsa_guid: guid(2),
            source_invocation_id: guid(3),
            last_object_change_synced: 5000,
            attribute_filter: 5001,
            last_success: time(0),
            last_attempt: time(60),
            last_result: 1722,
            consecutive_failures: 3,
            ..Neighbor::default()
        }
    }

    fn page<T>(&self, all: Vec<T>, context: u32) -> (Vec<T>, u32) {
        if let Some(next) = self.stuck {
            return (all.into_iter().take(1).collect(), next);
        }
        let count = u32::try_from(all.len()).unwrap();
        let end = (context + PAGE).min(count);
        let next = if end == count { NO_MORE_ENTRIES } else { end };
        let skip = usize::try_from(context).unwrap();
        (all.into_iter().skip(skip).take(PAGE as usize).collect(), next)
    }

    fn information(&self, request: &ReplInfoRequestV2) -> (ReplInfoReply, u32) {
        let object = request.object.as_ref().map(|o| o.0.as_str());
        let reply = match request.info_type {
            repl_info::NEIGHBORS | repl_info::REPS_TO => {
                let items: Vec<Neighbor> = [DOMAIN, "CN=Configuration,DC=contoso,DC=example"]
                    .into_iter()
                    .filter(|nc| object.is_none_or(|object| object == *nc))
                    .map(Self::neighbor)
                    .collect();
                let neighbors = Some(Neighbors {
                    count: u32::try_from(items.len()).unwrap(),
                    reserved: 0,
                    items,
                });
                if (request.info_type == repl_info::NEIGHBORS) != self.is_swapped {
                    ReplInfoReply::Neighbors(neighbors)
                } else {
                    ReplInfoReply::RepsTo(neighbors)
                }
            }
            repl_info::CONNECT_FAILURES => ReplInfoReply::ConnectFailures(Some(DsaFailures {
                count: 1,
                reserved: 0,
                items: vec![DsaFailure {
                    dsa: wide(DC2),
                    dsa_guid: guid(2),
                    first_failure: time(30),
                    count: 4,
                    last_result: 1722,
                }],
            })),
            repl_info::LINK_FAILURES => ReplInfoReply::LinkFailures(None),
            repl_info::PENDING_OPERATIONS => ReplInfoReply::PendingOperations(Some(PendingOperations {
                current_started: time(10),
                count: 2,
                items: [0, 9]
                    .map(|kind| PendingOperation {
                        enqueued: time(5),
                        serial_number: 77,
                        priority: 250,
                        kind: NdrEnum(kind),
                        options: drs_option::ASYNC,
                        naming_context: wide(DOMAIN),
                        dsa: wide(DC2),
                        dsa_address: None,
                        naming_context_guid: guid(1),
                        dsa_guid: guid(2),
                    })
                    .into(),
            })),
            repl_info::CURSORS_3_FOR_NC => {
                if object != Some(DOMAIN) {
                    return (ReplInfoReply::Cursors(None), BAD_NC);
                }
                let all = (1..=5).map(|n| Cursor {
                    invocation_id: guid(n),
                    attribute_filter: i64::from(n) << 33,
                    last_success: time(u64::from(n)),
                    source_dsa: if n == 5 { None } else { wide(DC2) },
                });
                let (items, context) = self.page(all.collect(), request.context);
                ReplInfoReply::Cursors(Some(Cursors {
                    count: u32::try_from(items.len()).unwrap(),
                    context,
                    items,
                }))
            }
            repl_info::METADATA_2_FOR_OBJECT => ReplInfoReply::AttributeStamps(Some(AttributeStamps {
                count: 1,
                reserved: 0,
                items: vec![AttributeStamp {
                    attribute: wide("description"),
                    version: 2,
                    changed: time(100),
                    invocation_id: guid(3),
                    originating_usn: 600,
                    local_usn: 700,
                    dsa: wide(DC2),
                }],
            })),
            repl_info::METADATA_2_FOR_ATTRIBUTE_VALUE => {
                let all = (0..3u32).map(|n| ValueStamp {
                    attribute: request.attribute.clone(),
                    value: wide(&format!("CN=User {n},{DOMAIN}")),
                    data_size: n,
                    data: (n > 0).then(|| vec![7; n as usize]).into(),
                    deleted: if n == 1 { time(200) } else { DrsTime::default() },
                    created: time(1),
                    version: n + 1,
                    changed: time(2),
                    invocation_id: guid(3),
                    originating_usn: 600,
                    local_usn: 700,
                    dsa: None,
                });
                let (items, context) = self.page(all.collect(), request.context);
                ReplInfoReply::ValueStamps(Some(ValueStamps {
                    count: u32::try_from(items.len()).unwrap(),
                    context,
                    items,
                }))
            }
            _ => return (ReplInfoReply::default(), 87),
        };
        (reply, 0)
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        if opnum == OPNUM_BIND {
            e.write_value(&None::<DrsExtensions>).unwrap();
            let uuid = guid(99);
            e.write_value(&ContextHandle { attributes: 0, uuid }).unwrap();
            e.write_value(&0u32).unwrap();
            return Ok(e.into_inner());
        }
        let handle: ContextHandle = d.read_value()?;
        assert_eq!(handle.uuid, guid(99));
        let version: u32 = d.read_value()?;
        if opnum == OPNUM_GET_REPL_INFO {
            assert_eq!(version, 2);
            let ReplInfoRequest::V2(request) = d.read_value()?;
            let (reply, status) = self.information(&request);
            e.write_value(&request.info_type).unwrap();
            e.write_value(&reply).unwrap();
            e.write_value(&status).unwrap();
            self.requests.lock().unwrap().push(request);
        } else {
            assert_eq!(version, 1);
            let ReplicaSync::V1(request) = d.read_value()?;
            let name = request.naming_context.unwrap();
            assert_eq!(name.name.len(), name.name_length as usize + 1);
            assert_eq!(name.size as usize, 56 + 2 * name.name.len());
            assert_eq!(request.source_address, None);
            let name = name.distinguished_name();
            let status = if name != DOMAIN {
                BAD_NC
            } else if request.source_dsa_guid != guid(2) {
                NO_REPLICA
            } else {
                self.synchronized.lock().unwrap().push((name, request.options));
                0
            };
            e.write_value(&status).unwrap();
        }
        Ok(e.into_inner())
    }
}

impl Service for Drs {
    fn interface(&self) -> SyntaxId {
        DRSUAPI
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if ![OPNUM_BIND, OPNUM_GET_REPL_INFO, OPNUM_REPLICA_SYNC].contains(&opnum) {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        self.dispatch(call.syntax, opnum, stub)
            .map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

async fn connect(drs: &Arc<Drs>, ndr64: bool) -> DrsClient<ironmsrpc_tokio::StreamTransport<tokio::io::DuplexStream>> {
    let services = Services::new(vec![Arc::clone(drs) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![DRSUAPI]).with_ndr64(ndr64)).unwrap();
    DrsClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap())
}

fn status_of<T: std::fmt::Debug>(result: Result<T, Error>) -> u32 {
    match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn state_of_the_replication() {
    for ndr64 in [false, true] {
        let drs = Arc::new(Drs::default());
        let client = connect(&drs, ndr64).await;
        let binding = client.bind().await.unwrap();

        let partners = client.replication_partners(&binding, None).await.unwrap();
        assert_eq!(partners.len(), 2);
        let expected = ReplicationPartner {
            naming_context: DOMAIN.into(),
            dsa: Some(DC2.into()),
            dsa_guid: guid(2),
            address: Some("dc2._msdcs.contoso.example".into()),
            invocation_id: guid(3),
            options: drs_option::WRITABLE | drs_option::SCHEDULED,
            last_object_change_synced: 5000,
            attribute_filter: 5001,
            last_success: at(0),
            last_attempt: at(60),
            last_result: 1722,
            consecutive_failures: 3,
        };
        assert_eq!(partners[0], expected);
        assert_eq!(
            client.notified_partners(&binding, Some(DOMAIN)).await.unwrap(),
            [expected]
        );

        let failures = client.replication_failures(&binding).await.unwrap();
        assert_eq!(failures.len(), 1);
        assert!(failures[0].is_connection);
        assert_eq!((failures[0].count, failures[0].first_failure), (4, at(30)));

        let queue = client.replication_queue(&binding).await.unwrap();
        assert_eq!(queue.current_started, at(10));
        let kinds: Vec<_> = queue.operations.iter().map(|o| o.kind).collect();
        assert_eq!(kinds, [OperationKind::Sync, OperationKind::Other(9)]);
        assert_eq!(queue.operations[1].naming_context, DOMAIN);
        assert_eq!(queue.operations[1].dsa_guid, guid(2));

        // Three pages.
        let cursors = client.replication_cursors(&binding, DOMAIN).await.unwrap();
        let usns: Vec<_> = cursors.iter().map(|c| c.usn >> 33).collect();
        assert_eq!(usns, [1, 2, 3, 4, 5]);
        assert_eq!((cursors[4].dsa.as_deref(), cursors[4].last_success), (None, at(5)));
        assert_eq!(
            status_of(client.replication_cursors(&binding, "DC=other").await),
            BAD_NC
        );

        let changes = client.attribute_changes(&binding, GROUP).await.unwrap();
        assert_eq!(
            changes,
            [AttributeChange {
                attribute: "description".into(),
                version: 2,
                changed: at(100),
                dsa: Some(DC2.into()),
                invocation_id: guid(3),
                originating_usn: 600,
                local_usn: 700,
            }]
        );

        let values = client.value_changes(&binding, GROUP, Some("member")).await.unwrap();
        assert_eq!(values.len(), 3);
        assert_eq!(values[1].value, format!("CN=User 1,{DOMAIN}"));
        assert_eq!((values[0].deleted, values[1].deleted), (None, at(200)));
        assert_eq!(values[2].change.attribute, "member");
        assert_eq!(values[2].change.version, 3);

        let requests = drs.requests.lock().unwrap();
        let stamps = requests
            .iter()
            .find(|r| r.info_type == repl_info::METADATA_2_FOR_OBJECT);
        assert_eq!(stamps.unwrap().flags, REPL_INFO_LINKED_ATTRIBUTES);
    }
}

/// The two lists look the same, and mean the opposite.
#[tokio::test(flavor = "multi_thread")]
async fn partners_of_the_other_direction() {
    let drs = Arc::new(Drs {
        is_swapped: true,
        ..Drs::default()
    });
    let client = connect(&drs, false).await;
    let binding = client.bind().await.unwrap();
    for partners in [
        client.replication_partners(&binding, None).await,
        client.notified_partners(&binding, None).await,
    ] {
        assert!(matches!(partners, Err(Error::Protocol(_))), "{partners:?}");
    }
}

/// A server whose pages do not go on must not keep the client.
#[tokio::test(flavor = "multi_thread")]
async fn pages_without_an_end() {
    for stuck in [0, 1] {
        let drs = Arc::new(Drs {
            stuck: Some(stuck),
            ..Drs::default()
        });
        let client = connect(&drs, false).await;
        let binding = client.bind().await.unwrap();
        let cursors = client.replication_cursors(&binding, DOMAIN).await.unwrap();
        assert_eq!(cursors.len(), stuck as usize + 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replicate_now() {
    for ndr64 in [false, true] {
        let drs = Arc::new(Drs::default());
        let client = connect(&drs, ndr64).await;
        let binding = client.bind().await.unwrap();
        client
            .replicate(&binding, DOMAIN, guid(2), drs_option::ASYNC)
            .await
            .unwrap();
        assert_eq!(
            *drs.synchronized.lock().unwrap(),
            [(String::from(DOMAIN), drs_option::ASYNC)]
        );
        assert_eq!(status_of(client.replicate(&binding, GROUP, guid(2), 0).await), BAD_NC);
        assert_eq!(
            status_of(client.replicate(&binding, DOMAIN, guid(8), 0).await),
            NO_REPLICA
        );
    }
}

#[test]
fn times() {
    assert_eq!(DrsTime::default().to_system_time(), None);
    assert_eq!(time(0).to_system_time(), at(0));
    let before_1970 = DrsTime::new(10_000_000).to_system_time().unwrap();
    assert_eq!(
        SystemTime::UNIX_EPOCH.duration_since(before_1970).unwrap(),
        Duration::from_secs(11_644_473_599)
    );
}

/// Neither method may be mixed up by a gateway: one reads, the other replicates.
#[test]
fn read_only_policy() {
    assert!(READ_ONLY_OPNUMS.contains(&OPNUM_GET_REPL_INFO));
    assert!(!READ_ONLY_OPNUMS.contains(&OPNUM_REPLICA_SYNC));
}
