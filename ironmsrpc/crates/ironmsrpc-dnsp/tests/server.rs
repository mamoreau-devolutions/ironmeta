//! The client against a DNS server on the test server of ironmsrpc-server, with its zones and records in memory: the
//! requests as the server decodes them, the responses as the client decodes them, and paging, over NTLM with packet
//! privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::DecodeResult;
use ironmsrpc_dnsp::*;
use ironmsrpc_ndr::{NdrEnum, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, Transport, sspi_binder};

/// Nodes per page.
const PAGE: usize = 3;

struct StoredZone {
    info: ZoneCreateInfo,
    is_paused: bool,
    /// By the name relative to the zone, empty for its root.
    nodes: BTreeMap<String, Vec<DnsRecord>>,
}

/// How the enumeration of records misbehaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Paging {
    /// A page goes on after the start child.
    After,
    /// A page starts with the start child again, and with the node.
    From,
    /// Every page is the first one.
    Stuck,
    /// The pages take turns.
    Cycle,
    /// More data, and none in the page.
    Empty,
    /// The children of a page come twice, but for its last one.
    Repeat,
    /// After the last child comes the first one alone, then all again.
    Back,
    /// Bytes that are no nodes.
    Broken,
}

struct State {
    zones: BTreeMap<String, StoredZone>,
    paging: Paging,
    /// The names of the operations, in order.
    calls: Vec<String>,
}

struct DnsServer {
    state: Arc<Mutex<State>>,
}

fn string(name: Option<&DnsText>) -> String {
    name.map(ToString::to_string).unwrap_or_default().to_ascii_lowercase()
}

impl StoredZone {
    /// The name relative to the zone.
    fn relative(zone: &str, node: &str) -> Option<String> {
        if node == "@" || node.is_empty() {
            return Some(String::new());
        }
        let Some(absolute) = node.strip_suffix('.') else {
            return Some(node.to_owned());
        };
        if absolute == zone {
            return Some(String::new());
        }
        absolute.strip_suffix(&format!(".{zone}")).map(str::to_owned)
    }

    fn children(&self, node: &str) -> BTreeSet<String> {
        self.nodes
            .keys()
            .filter_map(|name| {
                let below = if node.is_empty() {
                    name.as_str()
                } else {
                    name.strip_suffix(node)?.strip_suffix('.')?
                };
                (!below.is_empty()).then(|| below.rsplit('.').next().unwrap().to_owned())
            })
            .collect()
    }

    fn node(&self, node: &str, label: &str, record_type: u16) -> DnsNode {
        let name = match (label, node) {
            ("", node) => node.to_owned(),
            (label, "") => label.to_owned(),
            (label, node) => format!("{label}.{node}"),
        };
        let mut records = self.nodes.get(&name).cloned().unwrap_or_default();
        records.retain(|record| record_type == record_type::ALL || record.record_type == record_type);
        DnsNode {
            name: label.into(),
            flags: 0,
            child_count: u32::try_from(self.children(&name).len()).unwrap(),
            records,
        }
    }
}

impl State {
    fn operation(&mut self, request: &OperationRequest) -> u32 {
        let zone = string(request.header.zone.as_ref());
        let operation = request.operation.as_ref().unwrap().to_string();
        self.calls.push(operation.clone());
        if let ("ZoneCreate", DnsData::ZoneCreate(Some(info))) = (operation.as_str(), &request.data) {
            assert_eq!(zone, "");
            let name = string(info.zone_name.as_ref());
            if self.zones.contains_key(&name) {
                return error::ZONE_ALREADY_EXISTS;
            }
            if info.zone_type != zone_type::PRIMARY && info.masters.is_none() {
                return error::ZONE_REQUIRES_MASTER_IP;
            }
            let zone = StoredZone {
                info: (**info).clone(),
                is_paused: false,
                nodes: BTreeMap::from([(String::new(), vec![DnsRecord::ns(3600, "dns.example.com.")])]),
            };
            self.zones.insert(name, zone);
            return error::SUCCESS;
        }
        let Some(stored) = self.zones.get_mut(&zone) else {
            return error::ZONE_DOES_NOT_EXIST;
        };
        match (operation.as_str(), &request.data) {
            ("DeleteZone", DnsData::Null(None)) => {
                self.zones.remove(&zone);
            }
            ("DeleteZoneFromDs", DnsData::Null(None)) => {
                if stored.info.is_ds_integrated == 0 {
                    return error::INVALID_ZONE_TYPE;
                }
                self.zones.remove(&zone);
            }
            ("PauseZone", DnsData::Null(None)) => stored.is_paused = true,
            ("ResumeZone", DnsData::Null(None)) => stored.is_paused = false,
            ("ReloadZone", DnsData::Null(None)) => {}
            ("DeleteNode", DnsData::NameAndParam(Some(data))) => {
                let Some(node) = StoredZone::relative(&zone, &string(data.name.as_ref())) else {
                    return error::NAME_NOT_IN_ZONE;
                };
                if data.param != 0 {
                    let below = format!(".{node}");
                    stored.nodes.retain(|name, _| *name != node && !name.ends_with(&below));
                } else if stored.children(&node).is_empty() {
                    stored.nodes.remove(&node);
                }
            }
            ("DeleteRecordSet", DnsData::NameAndParam(Some(data))) => {
                let Some(node) = StoredZone::relative(&zone, &string(data.name.as_ref())) else {
                    return error::NAME_NOT_IN_ZONE;
                };
                if let Some(records) = stored.nodes.get_mut(&node) {
                    records.retain(|record| u32::from(record.record_type) != data.param && data.param != 0xFF);
                }
            }
            _ => return error::INVALID_PARAMETER,
        }
        error::SUCCESS
    }

    fn query(&self, request: &QueryRequest) -> (DnsData, u32) {
        let property = request.operation.as_ref().unwrap().to_string();
        let Some(zone) = &request.header.zone else {
            let data = match property.as_str() {
                "ServerInfo" => DnsData::ServerInfo(Some(Box::new(ServerInfo {
                    structure_version: 2,
                    server_name: Some("dns.example.com".into()),
                    log_level: 7,
                    ..ServerInfo::default()
                }))),
                "LogLevel" => DnsData::Dword(7),
                "LogFilePath" => DnsData::WideText(Some(WideString::from("dns.log"))),
                "Forwarders" => DnsData::Addresses(Some(DnsAddressArray::new(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]))),
                _ => return (DnsData::default(), error::INVALID_PROPERTY),
            };
            return (data, error::SUCCESS);
        };
        let Some(stored) = self.zones.get(&string(Some(zone))) else {
            return (DnsData::default(), error::ZONE_DOES_NOT_EXIST);
        };
        let data = match property.as_str() {
            "DsIntegrated" => DnsData::Dword(stored.info.is_ds_integrated),
            "DatabaseFile" => DnsData::Text(stored.info.data_file.clone()),
            "ZoneInfo" => DnsData::ZoneInfo(Some(Box::new(ZoneInfo {
                structure_version: 2,
                zone_name: stored.info.zone_name.clone(),
                zone_type: stored.info.zone_type,
                is_paused: stored.is_paused.into(),
                use_database: stored.info.is_ds_integrated,
                data_file: stored.info.data_file.clone(),
                masters: stored.info.masters.clone(),
                ..ZoneInfo::default()
            }))),
            _ => return (DnsData::default(), error::INVALID_PROPERTY),
        };
        (data, error::SUCCESS)
    }

    fn complex(&self, request: &ComplexOperationRequest) -> (DnsData, u32) {
        let operation = request.operation.as_ref().unwrap().to_string();
        let data = match (operation.as_str(), &request.data) {
            ("EnumZones2", DnsData::ZoneFilter(Some(filter))) => {
                let zones: Vec<_> = self
                    .zones
                    .iter()
                    .filter(|(_, zone)| {
                        let bit = match zone.info.zone_type {
                            zone_type::PRIMARY => zone_filter::PRIMARY,
                            zone_type::SECONDARY => zone_filter::SECONDARY,
                            _ => zone_filter::STUB,
                        };
                        filter.filter & bit != 0
                    })
                    .map(|(name, zone)| {
                        Some(Zone {
                            structure_version: 1,
                            zone_name: Some(WideString::from(name.as_str())),
                            flags: zone.info.is_ds_integrated * zone_flags::DS_INTEGRATED,
                            zone_type: u8::try_from(zone.info.zone_type).unwrap(),
                            version: 0x32,
                            ..Zone::default()
                        })
                    })
                    .collect();
                DnsData::ZoneList(Some(ZoneList {
                    structure_version: 1,
                    count: u32::try_from(zones.len()).unwrap(),
                    zones,
                    ..ZoneList::default()
                }))
            }
            ("EnumerateTrustPoints", DnsData::Text(name)) => {
                let points: Vec<_> = [".", "example.com."]
                    .into_iter()
                    .filter(|point| name.as_ref().is_none_or(|name| *name == DnsText::from(*point)))
                    .map(|point| {
                        Some(TrustPoint {
                            structure_version: 1,
                            trust_point_name: Some(point.into()),
                            state: NdrEnum(trust_point_state::ACTIVE),
                            ..TrustPoint::default()
                        })
                    })
                    .collect();
                DnsData::TrustPoints(Some(TrustPointList {
                    structure_version: 1,
                    count: u32::try_from(points.len()).unwrap(),
                    trust_points: points,
                    ..TrustPointList::default()
                }))
            }
            ("EnumerateTrustAnchors", DnsData::Text(Some(_))) => DnsData::TrustAnchors(Some(TrustAnchorList {
                structure_version: 1,
                count: 1,
                trust_anchors: vec![Some(TrustAnchor {
                    structure_version: 1,
                    anchor_type: record_type::DS,
                    data_length: 5,
                    state: NdrEnum(trust_anchor_state::VALID),
                    data: vec![7, 0, 8, 2, 0xAA],
                    ..TrustAnchor::default()
                })],
                ..TrustAnchorList::default()
            })),
            _ => return (DnsData::default(), error::INVALID_PARAMETER),
        };
        (data, error::SUCCESS)
    }

    fn enum_records(&self, request: &EnumRecordsRequest) -> EnumRecordsResponse {
        let fail = |status| EnumRecordsResponse {
            nodes: Vec::new(),
            status,
        };
        let zone = string(request.header.zone.as_ref());
        let Some(stored) = self.zones.get(&zone) else {
            return fail(error::ZONE_DOES_NOT_EXIST);
        };
        let node = StoredZone::relative(&zone, &string(request.node.as_ref())).unwrap();
        let children = stored.children(&node);
        if !stored.nodes.contains_key(&node) && children.is_empty() {
            return fail(error::NAME_DOES_NOT_EXIST);
        }
        let entry = |label: &str| stored.node(&node, label, request.record_type);
        if self.paging == Paging::Empty {
            return fail(error::MORE_DATA);
        }
        let start = match self.paging {
            Paging::Stuck => None,
            _ => request.start_child.as_ref().map(|start| string(Some(start))),
        };
        let mut nodes = Vec::new();
        let is_first = start.is_none() || self.paging == Paging::From;
        if is_first && request.select & select::ONLY_CHILDREN == 0 {
            nodes.push(entry(""));
        }
        if request.select & select::NO_CHILDREN != 0 {
            return EnumRecordsResponse {
                nodes,
                status: error::SUCCESS,
            };
        }
        let mut left: Vec<&String> = children
            .iter()
            .filter(|label| {
                start
                    .as_ref()
                    .is_none_or(|start| *label > start || (self.paging == Paging::From && *label == start))
            })
            .collect();
        if left.is_empty() && self.paging == Paging::Cycle {
            left = children.iter().collect();
        } else if left.is_empty() && self.paging == Paging::Back {
            left = children.iter().take(1).collect();
        }
        let mut status = error::SUCCESS;
        if left.len() > PAGE || matches!(self.paging, Paging::Stuck | Paging::Cycle | Paging::Back) {
            left.truncate(PAGE);
            status = error::MORE_DATA;
        }
        if self.paging == Paging::Repeat {
            nodes.extend(left.iter().rev().skip(1).map(|label| entry(label)));
        }
        nodes.extend(left.into_iter().map(|label| entry(label)));
        EnumRecordsResponse { nodes, status }
    }

    fn update(&mut self, request: UpdateRecordRequest) -> u32 {
        let zone = string(request.header.zone.as_ref());
        let Some(stored) = self.zones.get_mut(&zone) else {
            return error::ZONE_DOES_NOT_EXIST;
        };
        let Some(node) = StoredZone::relative(&zone, &string(Some(&request.node))) else {
            return error::NAME_NOT_IN_ZONE;
        };
        assert!(request.add.is_some() || request.delete.is_some(), "an empty node");
        if let Some(delete) = request.delete {
            let records = stored.nodes.entry(node.clone()).or_default();
            let Some(at) = records.iter().position(|record| *record == delete) else {
                return error::RECORD_DOES_NOT_EXIST;
            };
            records.remove(at);
            if records.is_empty() {
                stored.nodes.remove(&node);
            }
        }
        if let Some(add) = request.add {
            let records = stored.nodes.entry(node).or_default();
            if records.contains(&add) {
                return error::RECORD_ALREADY_EXISTS;
            }
            records.push(add);
        }
        error::SUCCESS
    }
}

impl DnsServer {
    fn serve(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> DecodeResult<Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        let data = |(data, status)| DataResponse { data, status }.encode(syntax).unwrap();
        let status = |status| StatusResponse { status }.encode(syntax).unwrap();
        Ok(match opnum {
            OPNUM_OPERATION2 => status(state.operation(&OperationRequest::decode(syntax, stub)?)),
            OPNUM_QUERY2 => data(state.query(&QueryRequest::decode(syntax, stub)?)),
            OPNUM_COMPLEX_OPERATION2 => data(state.complex(&ComplexOperationRequest::decode(syntax, stub)?)),
            OPNUM_ENUM_RECORDS2 => {
                let request = EnumRecordsRequest::decode(syntax, stub)?;
                if state.paging == Paging::Broken {
                    let mut e = ironmsrpc_ndr::NdrEncoder::new(syntax);
                    e.write_value(&20u32).unwrap();
                    e.write_value(&Some(vec![0u8; 20])).unwrap();
                    e.write_value(&error::SUCCESS).unwrap();
                    return Ok(e.into_inner());
                }
                state.enum_records(&request).encode(syntax).unwrap()
            }
            _ => status(state.update(UpdateRecordRequest::decode(syntax, stub)?)),
        })
    }
}

impl Service for DnsServer {
    fn interface(&self) -> SyntaxId {
        DNSSERVER
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            // The calls of old clients, that this server does not support.
            OPNUM_OPERATION..=OPNUM_UPDATE_RECORD => Err(status::NCA_S_OP_RNG_ERROR),
            OPNUM_OPERATION2..=OPNUM_UPDATE_RECORD2 => self
                .serve(call.syntax, opnum, stub)
                .map_err(|_| status::RPC_X_BAD_STUB_DATA),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

fn is_status<T>(result: Result<T, Error>, expected: u32) -> bool {
    matches!(result, Err(Error::Status { status, .. }) if status == expected)
}

fn names(nodes: &[ZoneNode]) -> Vec<String> {
    nodes.iter().map(|node| node.name.to_string()).collect()
}

const MASTER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

fn address(last: u8) -> DnsRecord {
    DnsRecord::a(3600, Ipv4Addr::new(192, 0, 2, last))
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_against_the_test_server() {
    for ndr64 in [false, true] {
        let state = Arc::new(Mutex::new(State {
            zones: BTreeMap::new(),
            paging: Paging::After,
            calls: Vec::new(),
        }));
        let service = Arc::new(DnsServer {
            state: Arc::clone(&state),
        });
        let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
        let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
        let server = Server::new(Services::new(vec![service as Arc<dyn Service>]), config);

        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![DNSSERVER])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        assert_eq!(
            rpc.context(&DNSSERVER).unwrap().syntax,
            if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 }
        );
        let dns = DnsClient::new(rpc).with_server_name("dns.example.com");
        zones(&dns, &state).await;
        records(&dns, &state).await;
        refused(&dns).await;
    }
}

async fn zones(dns: &DnsClient<impl Transport>, state: &Mutex<State>) {
    let info = dns.server_info().await.unwrap();
    assert_eq!((info.log_level, info.server_name), (7, Some("dns.example.com".into())));
    assert_eq!(dns.query_dword(None, "LogLevel").await.unwrap(), 7);
    assert_eq!(
        dns.query_text(None, "LogFilePath").await.unwrap(),
        Some("dns.log".into())
    );
    assert_eq!(
        dns.query_addresses(None, "Forwarders").await.unwrap(),
        [IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert!(is_status(
        dns.query_dword(None, "Nothing").await,
        error::INVALID_PROPERTY
    ));
    assert!(matches!(
        dns.query_dword(None, "LogFilePath").await,
        Err(Error::Protocol(_))
    ));

    let file = NewZone::primary("example.com", ZoneStorage::File(None));
    dns.create_zone(&file).await.unwrap();
    assert!(is_status(dns.create_zone(&file).await, error::ZONE_ALREADY_EXISTS));
    let directory = NewZone::primary("ad.example.com", ZoneStorage::Directory(Partition::Domain));
    dns.create_zone(&directory).await.unwrap();
    dns.create_zone(&NewZone::secondary(
        "copy.example",
        vec![MASTER],
        ZoneStorage::File(None),
    ))
    .await
    .unwrap();
    dns.create_zone(&NewZone::stub("stub.example", vec![MASTER], ZoneStorage::File(None)))
        .await
        .unwrap();

    let list = dns.list_zones(ZoneFilter::new(zone_filter::CONFIGURED)).await.unwrap();
    let list: Vec<_> = list
        .iter()
        .map(|zone| (zone.name(), zone.zone_type, zone.is_ds_integrated()))
        .collect();
    assert_eq!(
        list,
        [
            ("ad.example.com", 1, true),
            ("copy.example", 2, false),
            ("example.com", 1, false),
            ("stub.example", 3, false)
        ]
    );
    let primary = dns.list_zones(ZoneFilter::new(zone_filter::PRIMARY)).await.unwrap();
    assert_eq!(primary.len(), 2);

    let info = dns.zone_info("copy.example").await.unwrap();
    assert_eq!(info.masters.unwrap().addresses(), [MASTER]);
    let property = dns.query_text(Some("ad.example.com".into()), "DatabaseFile").await;
    assert_eq!(property.unwrap(), None);
    dns.pause_zone("example.com").await.unwrap();
    assert_eq!(dns.zone_info("example.com").await.unwrap().is_paused, 1);
    dns.resume_zone("example.com").await.unwrap();
    dns.reload_zone("example.com").await.unwrap();

    // Each zone with the operation that also deletes its stored copy.
    state.lock().unwrap().calls.clear();
    dns.delete_zone("ad.example.com").await.unwrap();
    dns.delete_zone("stub.example").await.unwrap();
    assert_eq!(state.lock().unwrap().calls, ["DeleteZoneFromDs", "DeleteZone"]);
    assert!(is_status(
        dns.delete_zone("stub.example").await,
        error::ZONE_DOES_NOT_EXIST
    ));

    let points = dns.trust_points(None).await.unwrap();
    assert_eq!(points.len(), 2);
    let points = dns.trust_points(Some(".".into())).await.unwrap();
    assert_eq!(points[0].state, NdrEnum(trust_point_state::ACTIVE));
    let anchors = dns.trust_anchors(".").await.unwrap();
    assert!(matches!(anchors[0].record(), RecordData::Ds(ds) if ds.key_tag == 7));
}

async fn records(dns: &DnsClient<impl Transport>, state: &Mutex<State>) {
    const ZONE: &str = "example.com";

    // [MS-DNSP] 4.5.
    dns.add_record(ZONE, "host1", &address(1)).await.unwrap();
    assert!(is_status(
        dns.add_record(ZONE, "host1.example.com.", &address(1)).await,
        error::RECORD_ALREADY_EXISTS
    ));
    for (node, last) in [
        ("host2", 2),
        ("host3", 3),
        ("host4", 4),
        ("a.sub", 5),
        ("b.sub", 6),
        ("c.deep.sub", 7),
    ] {
        dns.add_record(ZONE, node, &address(last)).await.unwrap();
    }
    for label in ["d", "e", "f"] {
        dns.add_record(ZONE, format!("{label}.sub"), &DnsRecord::txt(60, [label]))
            .await
            .unwrap();
    }

    let node = RecordQuery::new("host1", RecordScope::Node);
    let found = dns.records(ZONE, node).await.unwrap();
    assert_eq!(names(&found), ["host1"]);
    assert_eq!(found[0].records, [address(1)]);

    let level = RecordQuery::new("", RecordScope::Children);
    let first = ["@", "host1", "host2", "host3", "host4", "sub"];
    let sub = ["a.sub", "b.sub", "d.sub", "deep.sub", "e.sub", "f.sub"];
    let mut all: Vec<&str> = first.iter().chain(&sub).chain(&["c.deep.sub"]).copied().collect();
    all.sort_unstable();
    for paging in [Paging::After, Paging::From] {
        state.lock().unwrap().paging = paging;
        let found = dns.records(ZONE, level.clone()).await.unwrap();
        assert_eq!(names(&found), first);
        // An empty node that leads to others.
        assert_eq!((found[5].child_count, found[5].records.len()), (6, 0));

        let found = dns
            .records(ZONE, RecordQuery::new("@", RecordScope::Subtree))
            .await
            .unwrap();
        // What is below a node may come before the next page of its siblings.
        let mut found = names(&found);
        found.sort_unstable();
        assert_eq!(found, all);
        let below = RecordQuery::new("sub.example.com.", RecordScope::Subtree);
        let found = names(&dns.records(ZONE, below).await.unwrap());
        assert_eq!((found.len(), found[0].as_str()), (8, "sub.example.com."));
        assert!(found.contains(&"c.deep.sub.example.com.".to_owned()));
        // The nodes without such a record are left out, but not what is below them.
        let texts = RecordQuery::new("", RecordScope::Subtree).with_type(record_type::TXT);
        assert_eq!(
            names(&dns.records(ZONE, texts).await.unwrap()),
            ["d.sub", "e.sub", "f.sub"]
        );
    }

    let mut pages = dns.record_pages(ZONE, level.clone());
    let mut sizes = Vec::new();
    while let Some(page) = pages.next().await.unwrap() {
        sizes.push(page.len());
    }
    assert_eq!(sizes, [4, 2]);

    for paging in [Paging::Stuck, Paging::Cycle, Paging::Empty] {
        state.lock().unwrap().paging = paging;
        let mut pages = dns.record_pages(ZONE, level.clone());
        let error = loop {
            match pages.next().await {
                Ok(page) => assert!(page.is_some()),
                Err(error) => break error,
            }
        };
        assert!(matches!(error, Error::Protocol(_)), "{error}");
        assert!(pages.next().await.unwrap().is_none());
    }

    // A name that comes again is not listed again, nor what is below it.
    state.lock().unwrap().paging = Paging::Repeat;
    let subtree = RecordQuery::new("@", RecordScope::Subtree);
    let mut found = names(&dns.records(ZONE, subtree.clone()).await.unwrap());
    found.sort_unstable();
    assert_eq!(found, all);

    // A page without a new name is the end, whatever name it ends with.
    state.lock().unwrap().paging = Paging::Back;
    let mut pages = dns.record_pages(ZONE, level.clone());
    assert!(pages.next().await.unwrap().is_some());
    assert!(pages.next().await.unwrap().is_some());
    assert!(matches!(pages.next().await, Err(Error::Protocol(_))));

    // A large zone comes whole.
    let small = {
        let mut state = state.lock().unwrap();
        state.paging = Paging::After;
        let nodes = &mut state.zones.get_mut(ZONE).unwrap().nodes;
        let small = nodes.clone();
        nodes.extend((0..3000).map(|number| (format!("n{number}.sub"), vec![address(1)])));
        small
    };
    assert_eq!(dns.records(ZONE, subtree).await.unwrap().len(), all.len() + 3000);
    state.lock().unwrap().zones.get_mut(ZONE).unwrap().nodes = small;

    state.lock().unwrap().paging = Paging::Broken;
    assert!(matches!(dns.records(ZONE, level.clone()).await, Err(Error::Decode(_))));
    state.lock().unwrap().paging = Paging::After;

    let absent = RecordQuery::new("absent", RecordScope::Children);
    assert!(is_status(
        dns.records(ZONE, absent.clone()).await,
        error::NAME_DOES_NOT_EXIST
    ));
    assert!(is_status(
        dns.records("absent", absent).await,
        error::ZONE_DOES_NOT_EXIST
    ));

    // A record with everything set, as the server has it.
    let odd = DnsRecord {
        record_type: 65280,
        flags: record_flags::RANK_ZONE | record_flags::AGING_ON,
        serial: 9,
        ttl: 1,
        time_stamp: 3_700_000,
        reserved: 4,
        data: RecordData::Raw(vec![1, 2, 3]),
    };
    let stored = vec![odd.clone(), address(9)];
    {
        let mut state = state.lock().unwrap();
        let nodes = &mut state.zones.get_mut(ZONE).unwrap().nodes;
        nodes.insert("h\u{f4}te".to_owned(), stored);
    }
    let node = RecordQuery::new("h\u{f4}te", RecordScope::Node);
    let found = dns.records(ZONE, node.clone()).await.unwrap().remove(0);
    assert_eq!(found.records[0], odd);
    dns.delete_record(ZONE, &found.name, &found.records[0]).await.unwrap();
    dns.replace_record(ZONE, &found.name, &found.records[1], &address(10))
        .await
        .unwrap();
    assert_eq!(dns.records(ZONE, node).await.unwrap()[0].records, [address(10)]);
    assert!(is_status(
        dns.delete_record(ZONE, &found.name, &odd).await,
        error::RECORD_DOES_NOT_EXIST
    ));

    dns.delete_record_set(ZONE, "d.sub", record_type::TXT).await.unwrap();
    let left = dns
        .records(ZONE, RecordQuery::new("d.sub", RecordScope::Node))
        .await
        .unwrap();
    assert!(left[0].records.is_empty());
    dns.delete_node(ZONE, "sub", false).await.unwrap();
    assert!(
        dns.records(ZONE, RecordQuery::new("sub", RecordScope::Node))
            .await
            .is_ok()
    );
    dns.delete_node(ZONE, "sub", true).await.unwrap();
    let gone = dns.records(ZONE, RecordQuery::new("sub", RecordScope::Node)).await;
    assert!(is_status(gone, error::NAME_DOES_NOT_EXIST));
}

async fn refused(dns: &DnsClient<impl Transport>) {
    for opnum in [
        OPNUM_OPERATION,
        OPNUM_QUERY,
        OPNUM_COMPLEX_OPERATION,
        OPNUM_ENUM_RECORDS,
        OPNUM_UPDATE_RECORD,
    ] {
        let fault = dns.rpc().call(&DNSSERVER, opnum, None, &[0; 16]).await;
        assert!(matches!(fault, Err(Error::Fault { .. })), "{fault:?}");
    }
    let fault = dns.rpc().call(&DNSSERVER, OPNUM_OPERATION2, None, &[0xFF; 16]).await;
    assert!(matches!(fault, Err(Error::Fault { .. })), "{fault:?}");
}
