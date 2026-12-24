#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};

use ironmsrpc_ndr::{NdrEncoder, NdrEnum, NdrSyntax, WideString};

use crate::*;

const SYNTAXES: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];
const SCOPE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 0);

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn check_request<M: Method + PartialEq + std::fmt::Debug>(request: &M, ndr20: &str, ndr64: &str) {
    for (syntax, bytes) in SYNTAXES.into_iter().zip([hex(ndr20), hex(ndr64)]) {
        assert_eq!(request.encode(syntax, None).unwrap(), bytes, "{syntax:?}");
        assert_eq!(&M::decode(syntax, &bytes).unwrap(), request);
    }
}

fn check_reply<R: Reply + PartialEq + std::fmt::Debug>(reply: &R, ndr20: &str, ndr64: &str) {
    for (syntax, bytes) in SYNTAXES.into_iter().zip([hex(ndr20), hex(ndr64)]) {
        assert_eq!(reply.encode(syntax).unwrap(), bytes, "{syntax:?}");
        assert_eq!(&R::decode(syntax, &bytes).unwrap(), reply);
    }
}

#[test]
fn server_name_comes_first() {
    let bytes = hex("00000200 03000000 00000000 03000000 6400 6300 0000");
    assert_eq!(GetVersion {}.encode(NdrSyntax::Ndr20, Some("dc")).unwrap(), bytes);
    assert_eq!(GetVersion::decode(NdrSyntax::Ndr20, &bytes).unwrap(), GetVersion {});
}

#[test]
fn element_request_bytes() {
    let request = AddSubnetElement {
        subnet: SCOPE.into(),
        element: Reservation::new(Ipv4Addr::new(192, 168, 1, 9), [0, 0x15, 0x5D, 1, 2, 3]).element(),
    };
    check_request(
        &request,
        "00000000 0001A8C0
         0200 0200 00000200
         0901A8C0 04000200 03 000000
         06000000 08000200 06000000 00155D010203",
        "0000000000000000 0001A8C0 00000000
         02000000 00000000 02000000 00000000 0000020000000000
         0901A8C0 00000000 0400020000000000 03 00000000000000
         06000000 00000000 0800020000000000 0600000000000000 00155D010203",
    );
}

/// All kinds of ranges go in the first arm of the union.
#[test]
fn range_request_bytes() {
    let range = AddressRange::new(Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(192, 168, 1, 20));
    assert_eq!(range.count(), 11);
    let request = AddSubnetElement {
        subnet: SCOPE.into(),
        element: SubnetElement::range(range, RangeKind::Both),
    };
    check_request(
        &request,
        "00000000 0001A8C0
         0600 0000 00000200
         0A01A8C0 1401A8C0 00000000 FFFFFFFF",
        "0000000000000000 0001A8C0 00000000
         06000000 00000000 00000000 00000000 0000020000000000
         0A01A8C0 1401A8C0 00000000 FFFFFFFF",
    );
}

#[test]
fn page_bytes() {
    let page = PageResponse {
        resume_handle: 2,
        elements: Some(SizedArray::from(vec![SCOPE.into(), Ipv4Addr::new(10, 0, 0, 0).into()])),
        read: 2,
        total: 1,
        status: error::MORE_DATA,
    };
    check_reply::<<EnumSubnets as Method>::Response>(
        &page,
        "02000000
         00000200 02000000 04000200 02000000 0001A8C0 0000000A
         02000000 01000000 EA000000",
        "02000000 00000000
         0000020000000000 02000000 00000000 0400020000000000 0200000000000000 0001A8C0 0000000A
         02000000 01000000 EA000000",
    );
    let end = <EnumSubnets as Method>::Response::failure(error::NO_MORE_ITEMS);
    check_reply(
        &end,
        "00000000 00000000 00000000 00000000 03010000",
        "00000000 00000000 0000000000000000 00000000 00000000 03010000",
    );
}

/// The parameters are not a structure: the folder is complete before the numbers.
#[test]
fn audit_log_bytes() {
    let log = AuditLog {
        folder: Some("C:".into()),
        disk_check_interval: 50,
        max_size: 70,
        min_space_on_disk: 20,
    };
    check_reply(
        &AuditLogResponse::from(log),
        "00000200 03000000 00000000 03000000 4300 3A00 0000 0000
         32000000 46000000 14000000 00000000",
        "0000020000000000 0300000000000000 0000000000000000 0300000000000000 4300 3A00 0000 0000
         32000000 46000000 14000000 00000000",
    );
}

/// The values of the union have different alignments.
#[test]
fn option_value_bytes() {
    let option = |value| SetOptionValue {
        flags: 0,
        id: 3,
        class_name: None,
        vendor_name: None,
        scope: OptionLevel::Scope(SCOPE).into(),
        value: option::option_data(&[value]),
    };
    check_request(
        &option(OptionItem::Address(Ipv4Addr::new(192, 168, 1, 1))),
        "00000000 00000000 03000000 00000000 00000000
         0200 0200 0001A8C0
         01000000 00000200 01000000 0400 0400 0101A8C0",
        "0000000000000000 00000000 03000000 0000000000000000 0000000000000000
         02000000 00000000 02000000 00000000 0001A8C0 00000000
         01000000 00000000 0000020000000000 0100000000000000
         04000000 00000000 04000000 00000000 0101A8C0 00000000",
    );
}

#[test]
fn statistics_bytes() {
    let reply = ValueResponse::from(Some(MibInfo {
        discovers: 1,
        start_time: DateTime { low: 2, high: 3 },
        scopes: vec![ScopeMibInfo {
            subnet: SCOPE.into(),
            in_use: 4,
            free: 5,
            pending_offers: 6,
        }]
        .into(),
        ..MibInfo::default()
    }));
    let counters = "01000000 000000000000000000000000000000000000000000000000 02000000 03000000
        00000000000000000000000000000000000000000000000000000000 0000000000000000";
    let scope = "0001A8C0 04000000 05000000 06000000 00000000";
    check_reply(
        &reply,
        &format!("00000200 {counters} 01000000 04000200 01000000 {scope}"),
        &format!("0000020000000000 {counters} 01000000 00000000 0400020000000000 0100000000000000 {scope}"),
    );
}

/// The number of elements is a member of the structure: the padding is not in front of it.
#[test]
fn member_array_bytes() {
    let reply = ValueResponse::from(Some(AllOptionValues {
        flags: 1,
        options: vec![ClassOptionValues::default()].into(),
    }));
    check_reply(
        &reply,
        "00000200 01000000 01000000 04000200 01000000 00000000 00000000 00000000 00000000 00000000",
        "0000020000000000 01000000 01000000 0400020000000000 0100000000000000
         0000000000000000 0000000000000000 00000000 00000000 0000000000000000 00000000",
    );
}

#[test]
fn ipv6_request_bytes() {
    let request = GetSubnetInfo6 {
        prefix: "2001:db8:0:1::2".parse::<Ipv6Addr>().unwrap().into(),
    };
    check_request(
        &request,
        "00000000 00000000 01000000B80D0120 0200000000000000",
        "0000000000000000 01000000B80D0120 0200000000000000",
    );
}

fn sample_lease() -> ClientInfoPb {
    ClientInfoPb {
        address: Ipv4Addr::new(192, 168, 1, 10).into(),
        mask: Ipv4Addr::new(255, 255, 255, 0).into(),
        client_id: (&ClientId::from([0, 0x1C, 0x25, 0x80, 0xA0, 0x43]).unique(SCOPE)).into(),
        name: Some("host1".into()),
        comment: Some("".into()),
        expires: DateTime::INFINITE,
        owner: HostInfo {
            address: Ipv4Addr::new(192, 168, 1, 2).into(),
            netbios_name: Some("DHCP".into()),
            host_name: None,
        },
        client_type: client_type::DHCP | client_type::RESERVATION,
        address_state: 0x21,
        policy: Some("phones".into()),
        ..ClientInfoPb::default()
    }
}

/// The example of [MS-DHCPM] 2.2.1.2.5.2 for the unique ID.
#[test]
fn leases_convert() {
    let info = sample_lease();
    assert_eq!(info.client_id.as_slice(), hex("0001a8c0 01 001c2580a043"));
    let lease = Lease::from(info);
    assert_eq!(lease.client.to_string(), "00-1C-25-80-A0-43");
    assert_eq!(lease.client.hardware_address(), Some([0, 0x1C, 0x25, 0x80, 0xA0, 0x43]));
    assert_eq!(lease.client.without_scope(SCOPE), hex("001c2580a043"));
    assert_eq!(lease.client.without_scope(Ipv4Addr::new(10, 0, 0, 0)).len(), 11);
    assert_eq!(lease.scope(), SCOPE);
    assert_eq!(lease.ends, LeaseEnd::Never);
    assert_eq!((lease.state, lease.dns_bits), (AddressState::Active, 0x20));
    assert!(lease.is_reservation());
    assert_eq!((lease.comment, lease.policy.as_deref()), (None, Some("phones")));

    for (bytes, address) in [
        ("", None),
        ("001C2580A0", None),
        ("001C2580A043", Some([0, 0x1C, 0x25, 0x80, 0xA0, 0x43])),
        ("01001C2580A043", Some([0, 0x1C, 0x25, 0x80, 0xA0, 0x43])),
        ("06001C2580A043", None),
        ("0001A8C006001C2580A043", None),
    ] {
        assert_eq!(ClientId(hex(bytes)).hardware_address(), address, "{bytes}");
    }
}

#[test]
fn times_convert() {
    let time = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700);
    let ticks = DateTime::from(time);
    assert_eq!(ticks.ticks(), 133_444_736_001_234_567);
    assert_eq!(LeaseEnd::from(ticks), LeaseEnd::At(time));
    let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(DateTime::from(before).time(), Some(before));
    assert_eq!(LeaseEnd::from(DateTime::default()), LeaseEnd::Inactive);
    assert_eq!(LeaseEnd::from(DateTime::INFINITE), LeaseEnd::Never);
    // Whatever a server gives has a value.
    for ticks in [1, u64::MAX, DateTime::INFINITE.ticks() - 1] {
        let _ = LeaseEnd::from(DateTime::from_ticks(ticks));
    }
}

#[test]
fn options_convert() {
    let items = vec![
        OptionItem::Byte(1),
        OptionItem::Word(2),
        OptionItem::Dword(3),
        OptionItem::DwordDword(0x0000_0004_0000_0005),
        OptionItem::Address(SCOPE),
        OptionItem::Text("text".into()),
        OptionItem::Binary(vec![6]),
        OptionItem::Encapsulated(vec![]),
        OptionItem::Address6(Ipv6Addr::LOCALHOST),
    ];
    for syntax in SYNTAXES {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&option::option_data(&items)).unwrap();
        let bytes = e.into_inner();
        let data = ironmsrpc_ndr::NdrDecoder::new(syntax, &bytes).read_value().unwrap();
        assert_eq!(option::items(data).unwrap(), items);
    }
    // The type outside of the union must be that of the union.
    let wrong = OptionValue {
        id: 1,
        value: vec![OptionElement {
            option_type: NdrEnum(5),
            data: OptionElementData::Byte(1),
        }]
        .into(),
    };
    assert!(OptionSetting::try_from(wrong).is_err());
    let not_an_address = OptionValue {
        id: 23,
        value: vec![OptionElement {
            option_type: NdrEnum(8),
            data: OptionElementData::Ipv6Address(Some("x".into())),
        }]
        .into(),
    };
    assert!(OptionSetting::try_from(not_an_address).is_err());

    assert_eq!(OptionSetting::routers(&[SCOPE]).addresses(), Some(vec![SCOPE]));
    assert_eq!(OptionSetting::lease_time(None).number(), Some(u32::MAX.into()));
    assert_eq!(OptionSetting::boot_file("a").text(), Some("a"));
    assert_eq!(OptionSetting::boot_file("a").addresses(), None);
}

/// The examples of RFC 3442.
#[test]
fn classless_routes() {
    let route = |destination, prefix_length| ClasslessRoute {
        destination,
        prefix_length,
        router: Ipv4Addr::new(10, 0, 0, 1),
    };
    let routes = [
        route(Ipv4Addr::UNSPECIFIED, 0),
        route(Ipv4Addr::new(10, 0, 0, 0), 8),
        route(Ipv4Addr::new(10, 27, 129, 0), 24),
        route(Ipv4Addr::new(10, 229, 0, 128), 25),
        route(Ipv4Addr::new(10, 198, 122, 47), 32),
    ];
    let bytes = hex("00 0A000001 080A 0A000001 180A1B81 0A000001 190AE50080 0A000001 200AC67A2F 0A000001");
    assert_eq!(OptionSetting::classless_routes(&routes).bytes(), Some(bytes.as_slice()));
    assert_eq!(ClasslessRoute::decode(&bytes).unwrap(), routes);
    assert!(ClasslessRoute::decode(&hex("21 0A000001 0A000001")).is_err());
    let ends = [0, 5, 11, 19, 28, bytes.len()];
    for length in 0..=bytes.len() {
        assert_eq!(ClasslessRoute::decode(&bytes[..length]).is_ok(), ends.contains(&length));
    }
}

#[test]
fn superscopes_group() {
    let entry = |subnet: u8, number, name: Option<&str>| SuperScopeEntry {
        subnet: Ipv4Addr::new(10, 0, subnet, 0).into(),
        number,
        next: 0,
        name: name.map(WideString::from),
    };
    let table = vec![
        entry(1, 2, Some("b")),
        entry(2, 0, None),
        entry(3, 1, Some("a")),
        entry(4, 2, Some("b")),
    ];
    let superscopes = Superscope::from_table(table);
    assert_eq!(superscopes.len(), 2);
    assert_eq!(superscopes[0].name, "b");
    assert_eq!(
        superscopes[0].scopes,
        [Ipv4Addr::new(10, 0, 1, 0), Ipv4Addr::new(10, 0, 4, 0)]
    );
}

#[test]
fn patterns_convert() {
    let pattern = HardwarePattern::prefix(&[0, 0x15, 0x5D]);
    assert_eq!(pattern.to_string(), "00-15-5D-*");
    let wire = AddressPattern::try_from(&pattern).unwrap();
    assert_eq!((wire.length, wire.is_wildcard, wire.match_hardware_type), (3, 1, 1));
    assert_eq!(HardwarePattern::from(&wire), pattern);
    let long = HardwarePattern::prefix(&[0; 256]);
    assert!(AddressPattern::try_from(&long).is_err());
}

/// A count that is not that of the array.
#[test]
fn wrong_counts_are_refused() {
    let page = |count: &str| {
        hex(&format!(
            "00000000 00000200 {count} 04000200 02000000 0001A8C0 0000000A 02000000 00000000 00000000"
        ))
    };
    type Page = <EnumSubnets as Method>::Response;
    assert!(Page::decode(NdrSyntax::Ndr20, &page("02000000")).is_ok());
    for count in ["00000000", "01000000", "03000000", "FFFFFFFF"] {
        assert!(Page::decode(NdrSyntax::Ndr20, &page(count)).is_err(), "{count}");
    }
    // A count without an array, and an array that the stub does not have.
    let null = hex("00000000 00000200 01000000 00000000 01000000 00000000 00000000");
    assert!(Page::decode(NdrSyntax::Ndr20, &null).is_err());
    let huge = hex("00000000 00000200 FFFFFFFF 04000200 FFFFFFFF 0001A8C0");
    assert!(Page::decode(NdrSyntax::Ndr20, &huge).is_err());

    let condition = PolicyInfo {
        conditions: Some(
            vec![PolicyConditionInfo {
                value: Some(vec![1, 2]),
                value_length: 3,
                ..PolicyConditionInfo::default()
            }]
            .into(),
        ),
        ..PolicyInfo::default()
    };
    assert!(Policy::try_from(condition).is_err());
}

/// Any part of an answer, and any answer with a byte changed, gives a value or an error.
#[test]
fn damaged_answers_do_not_panic() {
    let leases = PageResponse {
        resume_handle: 1,
        elements: Some(SizedArray::from(vec![Some(sample_lease()), None])),
        read: 2,
        total: 0,
        status: 0,
    };
    let options = ValueResponse::from(Some(AllOptionValues {
        flags: 0,
        options: vec![ClassOptionValues {
            values: Some(
                vec![OptionValue {
                    id: 6,
                    value: option::option_data(&[OptionItem::Address(SCOPE), OptionItem::Text("x".into())]),
                }]
                .into(),
            ),
            ..ClassOptionValues::default()
        }]
        .into(),
    }));
    fn damage<R: Reply + PartialEq + std::fmt::Debug>(reply: &R) {
        for syntax in SYNTAXES {
            let bytes = reply.encode(syntax).unwrap();
            assert_eq!(&R::decode(syntax, &bytes).unwrap(), reply);
            for length in 0..bytes.len() {
                assert!(R::decode(syntax, &bytes[..length]).is_err());
            }
            for i in 0..bytes.len() {
                for value in [0, 1, 0x7F, 0xFF] {
                    let mut damaged = bytes.clone();
                    damaged[i] = value;
                    let _ = R::decode(syntax, &damaged);
                }
            }
        }
    }
    damage::<<EnumClients as Method>::Response>(&leases);
    damage::<<GetAllOptionValues as Method>::Response>(&options);
}

#[test]
fn secrets_are_not_shown() {
    let info = FailoverRelationshipInfo {
        name: Some("pair".into()),
        shared_secret: Some("hunter2".into()),
        ..FailoverRelationshipInfo::default()
    };
    let shown = format!("{info:?}");
    assert!(shown.contains("pair") && !shown.contains("hunter2"), "{shown}");
    let shown = format!("{:?}", FailoverRelationship::from(info));
    assert!(!shown.contains("hunter2"), "{shown}");
}

/// Every operation of the specification is in one list only.
#[test]
fn operations_are_complete() {
    for (count, lists) in [
        (51, vec![DHCPSRV_READS, DHCPSRV_ACTIONS]),
        (133, vec![DHCPSRV2_READS, DHCPSRV2_SECRETS, DHCPSRV2_ACTIONS]),
    ] {
        let all: Vec<u16> = lists.concat();
        assert_eq!(all.len(), usize::from(count));
        assert_eq!(all.into_iter().collect::<BTreeSet<_>>(), (0..count).collect());
    }
}
