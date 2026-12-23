#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ironmsrpc_ndr::{DecodeError, NdrEncoder, NdrEnum, NdrSyntax, WideString};

use crate::*;

const SYNTAXES: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn text(s: &str) -> DnsText {
    DnsText::from(s)
}

/// The query of [MS-DNSP] 4.1.
#[test]
fn query_bytes() {
    let request = QueryRequest {
        header: RequestHeader::new(Some("dns"), None),
        operation: Some(text("LogLevel")),
    };
    let ndr20 = hex("00000700 00000000
         00000200 04000000 00000000 04000000 64006E0073000000
         00000000
         04000200 09000000 00000000 09000000 4C6F674C6576656C 00");
    assert_eq!(request.encode(NdrSyntax::Ndr20).unwrap(), ndr20);
    assert_eq!(QueryRequest::decode(NdrSyntax::Ndr20, &ndr20).unwrap(), request);
    let ndr64 = hex("00000700 00000000
         0000020000000000 0400000000000000 0000000000000000 0400000000000000 64006E0073000000
         0000000000000000
         0400020000000000 0900000000000000 0000000000000000 0900000000000000 4C6F674C6576656C 00");
    assert_eq!(request.encode(NdrSyntax::Ndr64).unwrap(), ndr64);
    assert_eq!(QueryRequest::decode(NdrSyntax::Ndr64, &ndr64).unwrap(), request);
}

/// A DWORD is in the union itself.
#[test]
fn dword_response_bytes() {
    let response = DataResponse {
        data: DnsData::Dword(0x0000_F331),
        status: 0,
    };
    let ndr20 = hex("01000000 01000000 31F30000 00000000");
    assert_eq!(response.encode(NdrSyntax::Ndr20).unwrap(), ndr20);
    assert_eq!(DataResponse::decode(NdrSyntax::Ndr20, &ndr20).unwrap(), response);
    // The union has pointers, so it is aligned to 8, also between its discriminant and its arm.
    let ndr64 = hex("01000000 00000000 01000000 00000000 31F30000 00000000");
    let decoded = DataResponse::decode(NdrSyntax::Ndr64, &ndr64).unwrap();
    assert_eq!(decoded, response);
    assert_eq!(response.encode(NdrSyntax::Ndr64).unwrap(), ndr64);
}

/// The record of [MS-DNSP] 4.5: host1 in example.com, 1.2.3.4, one hour.
#[test]
fn update_bytes() {
    let request = UpdateRecordRequest {
        header: RequestHeader::new(None, Some(text("example.com"))),
        node: text("host1"),
        add: Some(DnsRecord::a(3600, Ipv4Addr::new(1, 2, 3, 4))),
        delete: None,
    };
    let ndr20 = hex("00000700 00000000 00000000
         00000200 0C000000 00000000 0C000000 6578616D706C652E636F6D00
         06000000 00000000 06000000 686F73743100 0000
         04000200 04000000 0400 0100 F0000000 00000000 100E0000 00000000 00000000 01020304
         00000000");
    assert_eq!(request.encode(NdrSyntax::Ndr20).unwrap(), ndr20);
    assert_eq!(UpdateRecordRequest::decode(NdrSyntax::Ndr20, &ndr20).unwrap(), request);
    let ndr64 = hex("00000700 00000000 0000000000000000
         0000020000000000 0C00000000000000 0000000000000000 0C00000000000000 6578616D706C652E636F6D00 00000000
         0600000000000000 0000000000000000 0600000000000000 686F73743100 0000
         0400020000000000 0400000000000000
         0400 0100 F0000000 00000000 100E0000 00000000 00000000 01020304 00000000
         0000000000000000");
    assert_eq!(request.encode(NdrSyntax::Ndr64).unwrap(), ndr64);
    assert_eq!(UpdateRecordRequest::decode(NdrSyntax::Ndr64, &ndr64).unwrap(), request);
}

/// A zone list with one zone in the directory.
#[test]
fn zone_list_bytes() {
    let zone = Zone {
        structure_version: 1,
        zone_name: Some(WideString::from("a.b")),
        flags: zone_flags::DS_INTEGRATED | (dynamic_update::SECURE << zone_flags::UPDATE_SHIFT),
        zone_type: 1,
        version: 0x32,
        partition_flags: partition_flags::DOMAIN_DEFAULT | partition_flags::ENLISTED,
        partition: Some(text("d.b")),
        ..Zone::default()
    };
    assert_eq!(zone.name(), "a.b");
    assert!(zone.is_ds_integrated() && !zone.is_paused() && !zone.is_reverse());
    assert_eq!(zone.dynamic_update(), dynamic_update::SECURE);
    let response = DataResponse {
        data: DnsData::ZoneList(Some(ZoneList {
            structure_version: 1,
            count: 1,
            zones: vec![Some(zone)],
            ..ZoneList::default()
        })),
        status: 0,
    };
    let ndr20 = hex("1B000000 1B000000 00000200
         01000000 01000000 00000000 01000000 04000200
         01000000 00000000 08000200 90000000 01 32 0000 14000000 0C000200
         04000000 00000000 04000000 61002E0062000000
         04000000 00000000 04000000 642E6200
         00000000");
    assert_eq!(response.encode(NdrSyntax::Ndr20).unwrap(), ndr20);
    assert_eq!(DataResponse::decode(NdrSyntax::Ndr20, &ndr20).unwrap(), response);
}

fn address_array() -> Option<DnsAddressArray> {
    Some(DnsAddressArray::new(&[
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1)),
    ]))
}

#[test]
fn addresses() {
    let array = address_array().unwrap();
    assert_eq!(array.addresses[0].socket_address[..8], hex("02000000 C0000201"));
    assert_eq!(
        array.addresses[1].socket_address[..24],
        hex("17000000 00000000 20010DB8000000000000000000000001")
    );
    assert_eq!((array.addresses[0].user[0], array.addresses[1].user[0]), (16, 28));
    assert_eq!(
        array.addresses(),
        [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1))
        ]
    );
    assert_eq!(DnsAddress::default().ip(), None);
    let old = Ip4Array {
        count: 1,
        addresses: vec![0x0102_00C0],
    };
    assert_eq!(old.addresses(), [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
}

/// One value for each arm of the union.
fn all_data() -> Vec<DnsData> {
    let anchor = TrustAnchor {
        structure_version: 1,
        anchor_type: record_type::DS,
        key_tag: 20326,
        data_length: 7,
        state: NdrEnum(trust_anchor_state::VALID),
        entered_state: 133_000_000_000_000_000,
        data: vec![0x66, 0x4F, 8, 2, 0xAA, 0xBB, 0xCC],
        ..TrustAnchor::default()
    };
    let point = TrustPoint {
        structure_version: 1,
        trust_point_name: Some(text(".")),
        state: NdrEnum(trust_point_state::ACTIVE),
        next_active_refresh: 133_000_000_000_000_000,
        ..TrustPoint::default()
    };
    vec![
        DnsData::Null(None),
        DnsData::Dword(7),
        DnsData::Text(Some(text("example.com"))),
        DnsData::Text(None),
        DnsData::WideText(Some(WideString::from("C:\\dns.log"))),
        DnsData::Ip4Array(Some(Ip4Array {
            count: 1,
            addresses: vec![0x0100_007F],
        })),
        DnsData::NameAndParam(Some(NameAndParam {
            param: 1,
            name: Some(text("host1.example.com.")),
        })),
        DnsData::Zone(Some(Zone {
            zone_name: Some(WideString::from("example.com")),
            ..Zone::default()
        })),
        DnsData::ZoneList(Some(ZoneList {
            count: 2,
            zones: vec![Some(Zone::default()), Some(Zone::default())],
            ..ZoneList::default()
        })),
        DnsData::ZoneFilter(Some(
            ZoneFilter::new(zone_filter::CONFIGURED).with_partition("DomainDnsZones.example.com"),
        )),
        DnsData::Addresses(address_array()),
        DnsData::ServerInfo(Some(Box::new(ServerInfo {
            structure_version: 2,
            is_ds_available: 1,
            server_name: Some(text("dns.example.com")),
            listen_addresses: address_array(),
            log_file_path: Some(WideString::from("dns.log")),
            extensions: [None, Some(text("x")), None, None, None, None],
            log_level: 5,
            is_read_only_dc: 1,
            reserved_values: [1, 2, 3],
            default_aging_state: 1,
            reserved_flags: [9; 15],
            ..ServerInfo::default()
        }))),
        DnsData::ZoneInfo(Some(Box::new(ZoneInfo {
            structure_version: 2,
            zone_name: Some(text("example.com")),
            masters: address_array(),
            zone_dn: Some(WideString::from("DC=example.com")),
            last_transfer_result: 9,
            ..ZoneInfo::default()
        }))),
        DnsData::ZoneCreate(Some(Box::new(
            NewZone::secondary(
                "example.com",
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                ZoneStorage::File(None),
            )
            .to_create_info(),
        ))),
        DnsData::TextList(Some(TextList {
            count: 2,
            strings: vec![Some(text("a")), None],
        })),
        DnsData::TrustPoints(Some(TrustPointList {
            structure_version: 1,
            count: 1,
            trust_points: vec![Some(point)],
            ..TrustPointList::default()
        })),
        DnsData::TrustAnchors(Some(TrustAnchorList {
            structure_version: 1,
            count: 2,
            trust_anchors: vec![Some(anchor.clone()), Some(anchor)],
            ..TrustAnchorList::default()
        })),
    ]
}

/// Every arm in both directions and both syntaxes, and cut at every length: an error, never a panic.
#[test]
fn data_round_trips_and_truncation() {
    for syntax in SYNTAXES {
        for data in all_data() {
            let response = DataResponse {
                data: data.clone(),
                status: 5,
            };
            let stub = response.encode(syntax).unwrap();
            assert_eq!(DataResponse::decode(syntax, &stub).unwrap(), response);
            for len in 0..stub.len() {
                assert!(
                    DataResponse::decode(syntax, &stub[..len]).is_err(),
                    "{data:?} cut at {len}"
                );
            }
            let request = OperationRequest {
                header: RequestHeader::new(Some("dns"), Some(text("example.com"))),
                context: 3,
                operation: Some(text(operation::ZONE_CREATE)),
                data: data.clone(),
            };
            let stub = request.encode(syntax).unwrap();
            assert_eq!(OperationRequest::decode(syntax, &stub).unwrap(), request);
            let request = ComplexOperationRequest {
                header: RequestHeader::new(Some("dns"), None),
                operation: Some(text(operation::ENUM_ZONES2)),
                data,
            };
            let stub = request.encode(syntax).unwrap();
            assert_eq!(ComplexOperationRequest::decode(syntax, &stub).unwrap(), request);
            assert_eq!(complex_operation_name(syntax, &stub).unwrap(), request.operation);
        }
    }
}

fn has(error: &DecodeError, part: &str) -> bool {
    error.to_string().contains(part)
}

#[test]
fn hostile_unions() {
    for syntax in SYNTAXES {
        // An arm that this crate does not have.
        for id in [5u32, 45, 64, u32::MAX] {
            let mut e = NdrEncoder::new(syntax);
            for value in [id, id, 0, 0] {
                e.write_value(&value).unwrap();
            }
            let error = DataResponse::decode(syntax, &e.into_inner()).unwrap_err();
            assert!(has(&error, &format!("type ID {id}")), "{error}");
        }
        // A type ID that is not the discriminant.
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&type_id::LPSTR).unwrap();
        e.write_value(&DnsData::Dword(0)).unwrap();
        e.write_value(&0u32).unwrap();
        assert!(DataResponse::decode(syntax, &e.into_inner()).is_err());
        // A count that is not that of the array.
        let response = DataResponse {
            data: DnsData::ZoneList(Some(ZoneList {
                count: 500_000,
                ..ZoneList::default()
            })),
            status: 0,
        };
        let stub = response.encode(syntax).unwrap();
        assert!(has(&DataResponse::decode(syntax, &stub).unwrap_err(), "500000"));
    }
}

/// The layouts of every type, by hand from [MS-DNSP] 2.2.2.2.4.
fn layouts() -> Vec<(u16, &'static str, RecordData)> {
    let name = |s: &str| RecordData::Name(text(s));
    vec![
        (record_type::A, "C0000201", RecordData::A(Ipv4Addr::new(192, 0, 2, 1))),
        (
            record_type::AAAA,
            "20010DB8000000000000000000000001",
            RecordData::Aaaa(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1)),
        ),
        (record_type::NS, "02 612E", name("a.")),
        (record_type::CNAME, "02 612E", name("a.")),
        (record_type::PTR, "02 612E", name("a.")),
        (record_type::MB, "02 612E", name("a.")),
        (record_type::MD, "02 612E", name("a.")),
        (record_type::MF, "02 612E", name("a.")),
        (record_type::MG, "02 612E", name("a.")),
        (record_type::MR, "02 612E", name("a.")),
        (record_type::DNAME, "02 612E", name("a.")),
        (
            record_type::SOA,
            "05000000 84030000 58020000 80510100 100E0000 02 612E 03 682E61",
            RecordData::Soa(Soa {
                serial: 5,
                refresh: 900,
                retry: 600,
                expire: 86400,
                minimum_ttl: 3600,
                primary_server: text("a."),
                administrator: text("h.a"),
            }),
        ),
        (
            record_type::MX,
            "0A00 02 612E",
            RecordData::Preference {
                preference: 10,
                name: text("a."),
            },
        ),
        (
            record_type::AFSDB,
            "0100 00",
            RecordData::Preference {
                preference: 1,
                name: text(""),
            },
        ),
        (
            record_type::RT,
            "0100 01 61",
            RecordData::Preference {
                preference: 1,
                name: text("a"),
            },
        ),
        (
            record_type::SRV,
            "0100 0200 8501 02 612E",
            RecordData::Srv(Srv {
                priority: 1,
                weight: 2,
                port: 389,
                target: text("a."),
            }),
        ),
        (
            record_type::TXT,
            "03 613D62 00 01 7A",
            RecordData::Strings(vec![text("a=b"), text(""), text("z")]),
        ),
        (
            record_type::HINFO,
            "01 63 01 6F",
            RecordData::Strings(vec![text("c"), text("o")]),
        ),
        (record_type::ISDN, "01 31", RecordData::Strings(vec![text("1")])),
        (record_type::X25, "01 31", RecordData::Strings(vec![text("1")])),
        (
            record_type::MINFO,
            "01 61 01 62",
            RecordData::Mailboxes {
                mailbox: text("a"),
                second: text("b"),
            },
        ),
        (
            record_type::RP,
            "01 61 00",
            RecordData::Mailboxes {
                mailbox: text("a"),
                second: text(""),
            },
        ),
        (
            record_type::WKS,
            "C0000201 06 05 736D747000",
            RecordData::Wks(Wks {
                address: Ipv4Addr::new(192, 0, 2, 1),
                protocol: 6,
                services: text("smtp\0"),
            }),
        ),
        (
            record_type::DNSKEY,
            "0101 03 08 AABB",
            RecordData::Key(Key {
                flags: 257,
                protocol: 3,
                algorithm: 8,
                key: vec![0xAA, 0xBB],
            }),
        ),
        (record_type::KEY, "0000 00 00", RecordData::Key(Key::default())),
        (
            record_type::RRSIG,
            "0100 08 02 100E0000 02000000 01000000 0700 01 61 AABB",
            RecordData::Signature(Signature {
                type_covered: 1,
                algorithm: 8,
                label_count: 2,
                original_ttl: 3600,
                expiration: 2,
                inception: 1,
                key_tag: 7,
                signer: text("a"),
                signature: vec![0xAA, 0xBB],
            }),
        ),
        (
            record_type::SIG,
            "0000 00 00 00000000 00000000 00000000 0000 00",
            RecordData::Signature(Signature::default()),
        ),
        (
            record_type::DS,
            "0700 08 02 AABB",
            RecordData::Ds(Ds {
                key_tag: 7,
                algorithm: 8,
                digest_type: 2,
                digest: vec![0xAA, 0xBB],
            }),
        ),
        (
            record_type::NSEC,
            "01 61 0001 40",
            RecordData::Nsec {
                next: text("a"),
                type_bitmap: vec![0, 1, 0x40],
            },
        ),
        (
            record_type::NSEC3,
            "01 00 3200 02 03 AABB 010203 000140",
            RecordData::Nsec3(Nsec3 {
                algorithm: 1,
                flags: 0,
                iterations: 50,
                salt: vec![0xAA, 0xBB],
                next_hashed_owner: vec![1, 2, 3],
                type_bitmap: vec![0, 1, 0x40],
            }),
        ),
        (
            record_type::NSEC3PARAM,
            "01 00 3200 02 AABB",
            RecordData::Nsec3Param(Nsec3Param {
                algorithm: 1,
                flags: 0,
                iterations: 50,
                salt: vec![0xAA, 0xBB],
            }),
        ),
        (record_type::DHCID, "000102", RecordData::Dhcid(vec![0, 1, 2])),
        (
            record_type::TLSA,
            "03 01 01 AABB",
            RecordData::Tlsa(Tlsa {
                usage: 3,
                selector: 1,
                matching_type: 1,
                data: vec![0xAA, 0xBB],
            }),
        ),
        (
            record_type::NAPTR,
            "0100 0200 01 55 01 73 00 01 2E",
            RecordData::Naptr(Naptr {
                order: 1,
                preference: 2,
                flags: text("U"),
                service: text("s"),
                substitution: text(""),
                replacement: text("."),
            }),
        ),
        (
            record_type::ATMA,
            "01 3132",
            RecordData::Atma {
                format: 1,
                address: b"12".to_vec(),
            },
        ),
        (
            record_type::NXT,
            "0200 0240 0100 01 61",
            RecordData::Nxt {
                type_words: vec![0x4002, 1],
                next: text("a"),
            },
        ),
        (
            record_type::WINS,
            "00000100 02000000 84030000 02000000 C0000201 C0000202",
            RecordData::Wins(Wins {
                mapping_flags: wins_flags::LOCAL,
                lookup_timeout: 2,
                cache_timeout: 900,
                servers: vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)],
            }),
        ),
        (
            record_type::WINSR,
            "00000080 02000000 84030000 01 61",
            RecordData::WinsR(WinsR {
                mapping_flags: wins_flags::SCOPE,
                lookup_timeout: 2,
                cache_timeout: 900,
                result_domain: text("a"),
            }),
        ),
        (record_type::ZERO, "0100000000000000", RecordData::Tombstone(1)),
        (65280, "DEADBEEF01", RecordData::Raw(hex("DEADBEEF01"))),
    ]
}

/// The data of every type decodes to its fields and encodes to the same bytes; cut or extended anywhere, it still does.
#[test]
fn record_data_layouts() {
    for (record_type, bytes, data) in layouts() {
        let bytes = hex(bytes);
        assert_eq!(RecordData::decode(record_type, 0, &bytes), data, "type {record_type}");
        assert_eq!(data.encode().unwrap(), bytes, "type {record_type}");
        assert!(data.fits(record_type));
        for len in 0..bytes.len() {
            let cut = RecordData::decode(record_type, 0, &bytes[..len]);
            assert_eq!(cut.encode().unwrap(), bytes[..len], "type {record_type} cut at {len}");
        }
        let mut longer = bytes.clone();
        longer.push(9);
        let value = RecordData::decode(record_type, 0, &longer);
        assert_eq!(value.encode().unwrap(), longer);
        assert_eq!(
            RecordData::decode(record_type, record_flags::WIRE_FORMAT, &bytes),
            RecordData::Raw(bytes)
        );
    }
}

#[test]
fn data_that_does_not_fit_its_type() {
    // The name claims more than there is.
    assert_eq!(
        RecordData::decode(record_type::CNAME, 0, &[200, b'a']),
        RecordData::Raw(vec![200, b'a'])
    );
    // Four billion WINS servers.
    let mut wins = vec![0; 12];
    wins.extend([0xFF; 4]);
    assert_eq!(RecordData::decode(record_type::WINS, 0, &wins), RecordData::Raw(wins));
    let mut record = DnsRecord::a(1, Ipv4Addr::LOCALHOST);
    record.record_type = record_type::CNAME;
    let node = DnsNode {
        records: vec![record],
        ..DnsNode::default()
    };
    assert!(DnsNode::encode_all(&[node]).is_err());
    let long = DnsRecord::txt(1, ["x".repeat(256)]);
    assert!(long.data.encode().is_err());
}

fn nodes() -> Vec<DnsNode> {
    let mut aging = DnsRecord::a(1200, Ipv4Addr::new(192, 0, 2, 7));
    aging.time_stamp = 3_700_000;
    aging.serial = 17;
    aging.reserved = 3;
    aging.flags |= record_flags::DEFAULT_TTL;
    vec![
        DnsNode {
            name: text(""),
            flags: record_flags::ZONE_ROOT,
            child_count: 3,
            records: vec![DnsRecord::ns(3600, "ns.example.com."), aging],
        },
        DnsNode {
            name: text("h\u{f4}te"),
            records: vec![DnsRecord::txt(1, ["a", "bc"])],
            ..DnsNode::default()
        },
        // Not UTF-8, and a dot in a label.
        DnsNode {
            name: DnsText::new([0xE9, b'.', 0xFF]),
            records: vec![DnsRecord::cname(1, DnsText::new([0xE9, b'.']))],
            ..DnsNode::default()
        },
        DnsNode {
            name: text("abc"),
            ..DnsNode::default()
        },
    ]
}

/// A node with a record, by hand: the length of the node counts its padding, that of the record does not.
#[test]
fn node_bytes() {
    let node = DnsNode {
        name: text("host"),
        flags: 0,
        child_count: 0,
        records: vec![DnsRecord::cname(60, "a."), DnsRecord::a(60, Ipv4Addr::new(1, 2, 3, 4))],
    };
    let bytes = hex("1400 0200 00000000 00000000 04 686F7374 000000
         0300 0500 F0000000 00000000 3C000000 00000000 00000000 02 612E 00
         0400 0100 F0000000 00000000 3C000000 00000000 00000000 01020304");
    assert_eq!(DnsNode::encode_all(std::slice::from_ref(&node)).unwrap(), bytes);
    assert_eq!(DnsNode::decode_all(&bytes).unwrap(), [node]);
}

#[test]
fn nodes_round_trip_and_truncation() {
    let bytes = DnsNode::encode_all(&nodes()).unwrap();
    assert!(bytes.len().is_multiple_of(4));
    assert_eq!(DnsNode::decode_all(&bytes).unwrap(), nodes());
    let mut whole = 0;
    for len in 0..bytes.len() {
        // Only the end of a node is an end, with or without the padding of its last record.
        if let Ok(some) = DnsNode::decode_all(&bytes[..len]) {
            assert_eq!(some, nodes()[..some.len()]);
            whole += 1;
        }
    }
    assert!((4..=16).contains(&whole), "{whole}");
    for syntax in SYNTAXES {
        let response = EnumRecordsResponse {
            nodes: nodes(),
            status: error::MORE_DATA,
        };
        let stub = response.encode(syntax).unwrap();
        assert_eq!(EnumRecordsResponse::decode(syntax, &stub).unwrap(), response);
        for len in 0..stub.len() {
            assert!(EnumRecordsResponse::decode(syntax, &stub[..len]).is_err());
        }
        let empty = EnumRecordsResponse::default();
        let stub = empty.encode(syntax).unwrap();
        assert_eq!(EnumRecordsResponse::decode(syntax, &stub).unwrap(), empty);
    }
}

#[test]
fn hostile_nodes() {
    let good = DnsNode::encode_all(&nodes()).unwrap();
    // Lengths of nothing, below the header, without alignment and past the end.
    for length in [0u16, 1, 12, 13, 15, 0xFFFC, 0xFFFF] {
        let mut bytes = good.clone();
        bytes[..2].copy_from_slice(&length.to_le_bytes());
        assert!(DnsNode::decode_all(&bytes).is_err(), "{length}");
    }
    // More records than there are bytes.
    let mut bytes = good.clone();
    bytes[2..4].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(DnsNode::decode_all(&bytes).is_err());
    // A name past the end of its node.
    let mut bytes = good.clone();
    bytes[12] = 200;
    assert!(DnsNode::decode_all(&bytes).is_err());
    // A record past the end of the buffer.
    let mut bytes = good;
    bytes[16..18].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(DnsNode::decode_all(&bytes).is_err());
    // Every byte wrong in turn: a result, whatever it is.
    let good = DnsNode::encode_all(&nodes()).unwrap();
    for at in 0..good.len() {
        for value in [0, 1, 0x7F, 0xFF] {
            let mut bytes = good.clone();
            bytes[at] = value;
            drop(DnsNode::decode_all(&bytes));
        }
    }
}

/// The buffer of a call that failed is not looked at, and a wrong length is an error.
#[test]
fn enumeration_status_and_length() {
    for syntax in SYNTAXES {
        let stub = |length: u32, status: u32| {
            let mut e = NdrEncoder::new(syntax);
            e.write_value(&length).unwrap();
            e.write_value(&Some(vec![1u8, 2, 3])).unwrap();
            e.write_value(&status).unwrap();
            e.into_inner()
        };
        let failed = EnumRecordsResponse::decode(syntax, &stub(3, error::NAME_DOES_NOT_EXIST)).unwrap();
        assert_eq!((failed.status, failed.nodes.len()), (error::NAME_DOES_NOT_EXIST, 0));
        assert!(EnumRecordsResponse::decode(syntax, &stub(3, 0)).is_err());
        assert!(EnumRecordsResponse::decode(syntax, &stub(4, 0)).is_err());
    }
}

/// A record that was read goes back to the server with the same bytes.
#[test]
fn deleting_sends_what_was_read() {
    for syntax in SYNTAXES {
        for node in DnsNode::decode_all(&DnsNode::encode_all(&nodes()).unwrap()).unwrap() {
            for record in node.records {
                let request = UpdateRecordRequest {
                    header: RequestHeader::new(None, Some(text("example.com"))),
                    node: node.name.clone(),
                    add: None,
                    delete: Some(record),
                };
                let stub = request.encode(syntax).unwrap();
                assert_eq!(UpdateRecordRequest::decode(syntax, &stub).unwrap(), request);
            }
        }
        let request = EnumRecordsRequest {
            header: RequestHeader::new(None, Some(text("example.com"))),
            node: Some(text("@")),
            start_child: Some(DnsText::new([0xE9, 0xFF])),
            record_type: record_type::ALL,
            select: select::AUTHORITY_DATA,
            filter_start: None,
            filter_stop: None,
        };
        let stub = request.encode(syntax).unwrap();
        assert_eq!(EnumRecordsRequest::decode(syntax, &stub).unwrap(), request);
    }
}

#[test]
fn names() {
    let zone = text("example.com");
    assert_eq!(text("a.b").absolute(&zone), text("a.b.example.com."));
    assert_eq!(text("@").absolute(&zone), text("example.com."));
    assert_eq!(text("").absolute(&text("example.com.")), text("example.com."));
    assert_eq!(text("x.org.").absolute(&zone), text("x.org."));
    // The last dot belongs to the label.
    assert_eq!(text(r"a\.").absolute(&zone), text(r"a\..example.com."));
    assert!(text(r"a\\.").is_absolute());
    assert_eq!(text("a").below(&text("@")), text("a"));
    assert_eq!(text("a").below(&text("b")), text("a.b"));
    assert!(text("HOST").is_same_name(&text("host")));
    let bytes = DnsText::new([b'a', 0xFF]);
    assert_eq!(bytes.to_string(), "a\u{FFFD}");
    assert_eq!(format!("{bytes:?}"), r#""a\xff""#);
    // A zero byte would end the string for the server.
    assert!(ironmsrpc_ndr::encode(NdrSyntax::Ndr20, &text("a\0b")).is_err());
}

#[test]
fn new_zones() {
    let masters = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))];
    let info = NewZone::primary("example.test", ZoneStorage::File(None)).to_create_info();
    assert_eq!(info.data_file, Some(text("example.test.dns")));
    assert_eq!((info.zone_type, info.is_ds_integrated), (zone_type::PRIMARY, 0));
    for (partition, flags, name) in [
        (Partition::Domain, 4, None),
        (Partition::Forest, 8, None),
        (Partition::Legacy, 2, None),
        (
            Partition::Named(text("p.example.test")),
            0,
            Some(text("p.example.test")),
        ),
    ] {
        let zone = NewZone::stub("example.test", masters.clone(), ZoneStorage::Directory(partition));
        let info = zone.to_create_info();
        assert_eq!((info.is_ds_integrated, info.partition_flags), (1, flags));
        assert_eq!((info.partition, info.data_file), (name, None));
        assert_eq!(info.zone_type, zone_type::STUB);
        assert_eq!(info.masters.unwrap().addresses(), masters);
    }
}

#[test]
fn time_stamps_and_errors() {
    let mut record = DnsRecord::a(1, Ipv4Addr::LOCALHOST);
    assert_eq!((record.is_static(), record.time_stamp_unix()), (true, None));
    // 1970-01-01T01:00Z.
    record.time_stamp = 3_234_577;
    assert_eq!(record.time_stamp_unix(), Some(3600));
    assert_eq!(error::name(9601), Some("DNS_ERROR_ZONE_DOES_NOT_EXIST"));
    assert_eq!(
        error::name(error::RECORD_ALREADY_EXISTS),
        Some("DNS_ERROR_RECORD_ALREADY_EXISTS")
    );
    assert_eq!(error::name(1), None);
}

#[test]
fn operations_are_all_listed_once() {
    let mut all = [DNSSERVER_READS, DNSSERVER_ACTIONS, DNSSERVER_COMPLEX].concat();
    all.sort_unstable();
    assert_eq!(all, (0..=18).collect::<Vec<u16>>());
    assert!(is_reading_complex_operation(&text("enumzones2")));
    assert!(!is_reading_complex_operation(&text("ZoneStatistics")));
    assert!(!is_reading_complex_operation(&text("")));
}

#[test]
fn trust_anchor_records() {
    let mut anchor = TrustAnchor {
        anchor_type: record_type::DS,
        data: hex("0700 08 02 AABB"),
        ..TrustAnchor::default()
    };
    assert!(matches!(anchor.record(), RecordData::Ds(ds) if ds.key_tag == 7));
    anchor.anchor_type = 1;
    assert!(matches!(anchor.record(), RecordData::Raw(_)));
}
