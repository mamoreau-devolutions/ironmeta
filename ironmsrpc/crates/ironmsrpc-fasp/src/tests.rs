#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrSyntax, WideString};

use crate::*;

const SYNTAXES: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];
const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(0x0403_0201, 0x0605, 0x0807, [9, 10, 11, 12, 13, 14, 15, 16]),
};
const HANDLE_BYTES: &str = "00000000 0102030405060708090A0B0C0D0E0F10";

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn check_request(opnum: u16, request: &(impl Method + Clone), decoded: &Request, ndr20: &str, ndr64: &str) {
    assert_eq!(request.opnum(), opnum);
    for (syntax, bytes) in SYNTAXES.into_iter().zip([hex(ndr20), hex(ndr64)]) {
        assert_eq!(request.encode(syntax).unwrap(), bytes, "{syntax:?}");
        assert_eq!(Request::decode(opnum, syntax, &bytes).unwrap().as_ref(), Some(decoded));
    }
}

/// A rule with all that a format can hold.
fn full_rule(format: RuleFormat) -> Rule {
    let text = |text: &str| Some(text.to_owned());
    let addresses = Addresses {
        v4_keywords: AddressKeywords::LOCAL_SUBNET,
        v6_keywords: AddressKeywords::DNS | AddressKeywords(0x8000),
        v4_subnets: vec![Ipv4Subnet {
            address: Ipv4Addr::new(10, 1, 0, 0),
            mask: Ipv4Addr::new(255, 255, 0, 0),
        }],
        v4_ranges: vec![Ipv4Range {
            first: Ipv4Addr::new(192, 0, 2, 1),
            last: Ipv4Addr::new(192, 0, 2, 9),
        }],
        v6_subnets: vec![Ipv6Subnet {
            address: "2001:db8::".parse().unwrap(),
            prefix_length: 32,
        }],
        v6_ranges: vec![Ipv6Range {
            first: Ipv6Addr::LOCALHOST,
            last: "2001:db8::1".parse().unwrap(),
        }],
    };
    let mut rule = Rule {
        schema_version: format.version(),
        description: text("what it does"),
        profiles: Profiles::DOMAIN | Profiles::PUBLIC,
        protocol: Protocol::Tcp {
            local: Ports {
                keywords: PortKeywords::DYNAMIC_RPC,
                ranges: vec![
                    80.into(),
                    PortRange {
                        first: 8000,
                        last: 8080,
                    },
                ],
            },
            remote: 1024.into(),
        },
        local_addresses: addresses.clone(),
        remote_addresses: addresses,
        interfaces: vec![HANDLE.uuid],
        interface_types: InterfaceTypes::LAN | InterfaceTypes::WIRELESS,
        application: text(r"%ProgramFiles%\web.exe"),
        service: text("web"),
        flags: RuleFlags::ACTIVE | RuleFlags::AUTHENTICATE | RuleFlags(0x4000),
        remote_machines: text("O:LSD:(A;;CC;;;S-1-5-1)"),
        remote_users: text("O:LSD:(A;;CC;;;S-1-5-2)"),
        group: text("Web"),
        platforms: vec![Platform {
            platform: 0x0A,
            major: 10,
            minor: 0,
            reserved: 0,
        }],
        origin: Origin::GROUP_POLICY,
        gpo_name: text("Servers"),
        ..Rule::new("{1}", "Web server", Direction::INBOUND, Action::ALLOW)
    };
    if format >= RuleFormat::V2_10 {
        rule.reserved = 1;
        rule.metadata = Some(Metadata {
            filter_context: 0x1_0000_0002,
            states: vec![EnforcementState::FULL, EnforcementState(99)],
        });
    }
    if format >= RuleFormat::V2_20 {
        rule.local_users = text("O:LSD:(A;;CC;;;S-1-5-3)");
        rule.package_id = text("S-1-15-2-1");
        rule.local_user_owner = text("S-1-5-21-1");
        rule.trust_tuples = TrustTuples::PROXIMITY;
    }
    if format >= RuleFormat::V2_24 {
        rule.network_names = vec!["corp".into(), "lab".into()];
        rule.security_realm = text("realm");
    }
    if format >= RuleFormat::V2_25 {
        rule.flags2 = RuleFlags2::CALLOUT_AND_AUDIT;
    }
    if format >= RuleFormat::V2_26 {
        rule.remote_server_names = vec!["example.com".into()];
    }
    if format >= RuleFormat::V2_27 {
        rule.binary_name = text("O=EXAMPLE");
        rule.compartment = 2;
    }
    if format >= RuleFormat::V2_31 {
        rule.provider_context = HANDLE.uuid;
        rule.remote_dynamic_keywords = vec![HANDLE.uuid, Uuid::default()];
    }
    if format >= RuleFormat::V2_33 {
        rule.package_family_name = text("Example_1");
    }
    rule
}

fn list(format: RuleFormat) -> ListRules {
    ListRules {
        format,
        handle: HANDLE,
        statuses: RuleStatus::ALL,
        profiles: Profiles::ALL,
        flags: ListFlags::default(),
    }
}

fn answer(format: RuleFormat, rules: Vec<Rule>) -> RulesResponse {
    RulesResponse {
        format,
        rules,
        status: 0,
    }
}

fn read(format: RuleFormat, rule: Rule) -> Rule {
    Rule {
        reading: Some(Reading {
            format,
            flags: ListFlags::default(),
        }),
        ..rule
    }
}

#[test]
fn request_bytes() {
    let open = OpenPolicyStore {
        version: 0x021F,
        store: StoreKind::LOCAL,
        access: Access::READ_WRITE,
        flags: 0,
    };
    check_request(
        0,
        &open,
        &Request::OpenPolicyStore(open),
        "1F02 0200 0200 0000 00000000",
        "1F02 0000 02000000 02000000 00000000",
    );
    let rules = ListRules {
        flags: ListFlags::RESOLVE_NAME,
        ..list(RuleFormat::V2_31)
    };
    let bytes = format!("{HANDLE_BYTES} 0000FFFF FFFFFF7F 0100");
    check_request(88, &rules, &Request::ListRules(rules), &bytes, &bytes);
    let delete = DeleteRule {
        handle: HANDLE,
        id: "ab".into(),
    };
    check_request(
        7,
        &delete,
        &Request::DeleteRule(delete.clone()),
        &format!("{HANDLE_BYTES} 03000000 00000000 03000000 6100 6200 0000"),
        &format!("{HANDLE_BYTES} 00000000 0300000000000000 0000000000000000 0300000000000000 6100 6200 0000"),
    );
    let get = GetProfileSetting {
        with_origin: true,
        handle: HANDLE,
        setting: ProfileSetting::EnableFirewall.id(),
        profile: Profiles::PUBLIC,
        flags: 0,
        size: 8,
    };
    check_request(
        45,
        &get,
        &Request::GetProfileSetting(get),
        &format!(
            "{HANDLE_BYTES} 0100 0000 04000000 00000000
             00000200 08000000 00000000 00000000 08000000 00000000"
        ),
        &format!(
            "{HANDLE_BYTES} 01000000 04000000 00000000
             0000020000000000 0800000000000000 0000000000000000 0000000000000000 08000000 00000000"
        ),
    );
    let set = SetProfileSetting {
        handle: HANDLE,
        setting: ProfileSetting::LogDroppedPackets,
        profile: Profiles::PUBLIC,
        value: Some(SettingValue::Number(1)),
    };
    check_request(
        11,
        &set,
        &Request::SetProfileSetting(set.clone()),
        &format!("{HANDLE_BYTES} 0500 0000 04000000 0500 0000 00000200 01000000 04000000"),
        &format!("{HANDLE_BYTES} 05000000 04000000 00000000 05000000 00000000 0000020000000000 01000000 04000000"),
    );
}

#[test]
fn setting_requests_round_trip() {
    for (setting, value) in [
        (ProfileSetting::LogFilePath, SettingValue::Text(r"C:\fw.log".into())),
        (
            ProfileSetting::DisabledInterfaces,
            SettingValue::Interfaces(vec![HANDLE.uuid]),
        ),
        (ProfileSetting::DefaultInboundAction, SettingValue::Number(1)),
    ] {
        assert_eq!(SettingValue::decode(setting, &value.encode()), Some(value.clone()));
        for value in [None, Some(value)] {
            let request = SetProfileSetting {
                handle: HANDLE,
                setting,
                profile: Profiles::PRIVATE,
                value,
            };
            for syntax in SYNTAXES {
                let bytes = request.encode(syntax).unwrap();
                let decoded = Request::decode(11, syntax, &bytes).unwrap();
                assert_eq!(decoded, Some(Request::SetProfileSetting(request.clone())));
            }
        }
    }
    let wrong = SetProfileSetting {
        handle: HANDLE,
        setting: ProfileSetting::LogFilePath,
        profile: Profiles::PRIVATE,
        value: Some(SettingValue::Number(1)),
    };
    assert!(wrong.encode(NdrSyntax::Ndr20).is_err());
}

#[test]
fn setting_values_must_have_their_layout() {
    let id = HANDLE.uuid.to_le_bytes();
    // As a 32-bit server has it in its memory.
    let small = [&[1, 0, 0, 0, 9, 9, 9, 9], id.as_slice()].concat();
    let interfaces = ProfileSetting::DisabledInterfaces;
    assert_eq!(
        SettingValue::decode(interfaces, &small),
        Some(SettingValue::Interfaces(vec![HANDLE.uuid]))
    );
    for bytes in [
        vec![],
        vec![0; 4],
        vec![2; 24],
        vec![0xFF; 32],
        [&[2, 0, 0, 0], &small[4..]].concat(),
    ] {
        assert_eq!(SettingValue::decode(interfaces, &bytes), None);
    }
    for bytes in [&b"a\0"[..], b"a\0\0", b"", b"\0\xD8\0\0"] {
        assert_eq!(SettingValue::decode(ProfileSetting::LogFilePath, bytes), None);
    }
    assert_eq!(SettingValue::decode(ProfileSetting::EnableFirewall, &[1]), None);
}

/// Two rules: the fields of both, then what the second one points to, then what the first one does.
#[test]
fn rule_list_bytes() {
    let first = Rule {
        schema_version: 0x0200,
        protocol: Protocol::tcp(80),
        ..Rule::new("A", "B", Direction::INBOUND, Action::BLOCK)
    };
    let second = Rule {
        name: None,
        protocol: Protocol::Any,
        ..Rule {
            schema_version: 0x0200,
            ..Rule::new("C", "", Direction::OUTBOUND, Action::ALLOW)
        }
    };
    let no_addresses = "00000000 ".repeat(10);
    // After the protocol: addresses, interfaces, interface types, application, service, action and flags, computers,
    // users, group, platforms, status, origin, GPO name and flags.
    let rest = |action: &str| {
        format!(
            "{no_addresses}{no_addresses} 00000000 00000000 00000000 00000000 00000000 {action}
             00000000 00000000 00000000 00000000 00000000 00000100 0000 0000 00000000 00000000"
        )
    };
    let string = |unit: &str| format!("02000000 00000000 02000000 {unit} 0000");
    let bytes = hex(&format!(
        "02000000 00000200
         04000200 0002 0000 08000200 0C000200 00000000 FFFFFF7F 0100 0600
         0600 0000 0000 0000 01000000 10000200 0000 0000 00000000 00000000 {}
         00000000 0002 0000 14000200 00000000 00000000 FFFFFF7F 0200 0001
         0001 0000 {}
         {} {} {} 01000000 5000 5000
         00000000",
        rest("0200 0000"),
        rest("0300 0000"),
        string("4300"),
        string("4100"),
        string("4200"),
    ));
    let response = answer(RuleFormat::V2_0, vec![first, second]);
    let encoded = response.encode(NdrSyntax::Ndr20).unwrap();
    assert_eq!(encoded, bytes);
    let decoded = list(RuleFormat::V2_0)
        .decode_response(NdrSyntax::Ndr20, &encoded)
        .unwrap();
    let expected: Vec<_> = response
        .rules
        .into_iter()
        .map(|rule| read(RuleFormat::V2_0, rule))
        .collect();
    assert_eq!(decoded.rules, expected);
}

#[test]
fn each_format_holds_all_of_its_rule() {
    for (format, syntax) in RuleFormat::ALL.into_iter().flat_map(|f| SYNTAXES.map(|s| (f, s))) {
        let mut other = full_rule(format);
        other.id = "{2}".into();
        other.protocol = Protocol::IcmpV6(vec![IcmpType {
            kind: 128,
            code: IcmpType::ANY_CODE,
        }]);
        let rules = vec![
            full_rule(format),
            other,
            Rule {
                protocol: Protocol::Other(47),
                ..Rule::new("{3}", "GRE", Direction::OUTBOUND, Action::BLOCK)
            },
        ];
        let bytes = answer(format, rules.clone()).encode(syntax).unwrap();
        let decoded = list(format).decode_response(syntax, &bytes).unwrap();
        let expected: Vec<_> = rules.into_iter().map(|rule| read(format, rule)).collect();
        assert_eq!(decoded.rules, expected, "{format} {syntax:?}");
        assert_eq!(expected[0].format(), format);
        // Cut anywhere, it is an error.
        for end in (0..bytes.len()).step_by(7) {
            assert!(list(format).decode_response(syntax, &bytes[..end]).is_err());
        }
        // An older structure has no room for the rule.
        for older in RuleFormat::ALL.into_iter().filter(|older| *older < format) {
            assert!(answer(older, vec![full_rule(format)]).encode(syntax).is_err());
        }
    }
}

#[test]
fn versions() {
    for (version, format) in [
        (0x01FF, None),
        (0x0200, Some(RuleFormat::V2_0)),
        (0x0201, Some(RuleFormat::V2_0)),
        (0x0216, Some(RuleFormat::V2_20)),
        (0x021E, Some(RuleFormat::V2_27)),
        (0x0220, Some(RuleFormat::V2_31)),
        (0x0230, Some(RuleFormat::V2_33)),
    ] {
        assert_eq!(RuleFormat::for_version(version), format, "{version:#x}");
    }
}

/// A long list neither overflows the stack nor takes more than its count.
#[test]
fn long_lists() {
    let format = RuleFormat::V2_33;
    let rules: Vec<_> = (0..20_000)
        .map(|i| Rule::new(format!("{i}"), "rule", Direction::INBOUND, Action::BLOCK))
        .collect();
    let mut bytes = answer(format, rules).encode(NdrSyntax::Ndr64).unwrap();
    let decode = |bytes: &[u8]| list(format).decode_response(NdrSyntax::Ndr64, bytes);
    assert_eq!(decode(&bytes).unwrap().rules.len(), 20_000);
    for count in [0u32, 1, 19_999, 20_001, 1 << 17, u32::MAX] {
        bytes[..4].copy_from_slice(&count.to_le_bytes());
        assert!(decode(&bytes).is_err(), "{count}");
    }
}

#[test]
fn forged_rules_do_not_decode() {
    let format = RuleFormat::V2_0;
    let rule = Rule {
        protocol: Protocol::tcp(80),
        ..Rule::new("A", "B", Direction::INBOUND, Action::ALLOW)
    };
    let bytes = answer(format, vec![rule]).encode(NdrSyntax::Ndr20).unwrap();
    let forged = |offset: usize, value: &[u8]| {
        let mut bytes = bytes.clone();
        bytes[offset..offset + value.len()].copy_from_slice(value);
        list(format).decode_response(NdrSyntax::Ndr20, &bytes)
    };
    assert!(forged(8, &[0]).is_ok());
    // Another rule, in the place of the texts of this one.
    assert!(forged(8, &[1]).is_err());
    // No list at all.
    assert!(forged(4, &[0; 4]).is_err());
    // No identifier.
    assert!(forged(16, &[0; 4]).is_err());
    // The conditions of UDP, or of a protocol without conditions, for TCP.
    assert!(forged(36, &[17]).is_err());
    assert!(forged(36, &[47]).is_err());
    assert!(forged(34, &[17]).is_err());
    // Ports that are announced and not there, or there and not announced: the rule would look wider.
    assert!(forged(44, &[2]).is_err());
    assert!(forged(44, &[0]).is_err());
    assert!(forged(48, &[0; 4]).is_err());
    assert!(forged(44, &u32::MAX.to_le_bytes()).is_err());
}

/// The server must not get another rule than the caller has.
#[test]
fn what_cannot_be_written() {
    let rule = || Rule::new("{1}", "Web", Direction::INBOUND, Action::ALLOW);
    let written = rule().to_write(0x021F).unwrap();
    assert_eq!((written.schema_version, written.is_enabled()), (0x021F, false));

    // A rule of a group policy, read back.
    let stored = read(RuleFormat::V2_31, full_rule(RuleFormat::V2_31));
    let written = stored.to_write(0x021F).unwrap();
    assert_eq!((written.metadata, written.reserved, written.gpo_name), (None, 0, None));
    assert_eq!(written.flags, stored.flags);
    assert!(stored.to_write(0x021B).is_err());

    // A condition of a later version takes the rule to this version.
    let mut old = rule();
    old.schema_version = 0x0200;
    old.local_users = Some("O:LSD:(A;;CC;;;S-1-5-3)".into());
    assert_eq!(old.to_write(0x021F).unwrap().schema_version, 0x0214);

    let refused = |change: fn(&mut Rule)| {
        let mut rule = read(RuleFormat::V2_20, rule());
        change(&mut rule);
        assert!(rule.to_write(0x021F).is_err(), "{rule:?}");
    };
    refused(|rule| rule.status = RuleStatus::PARTIALLY_IGNORED);
    refused(|rule| rule.schema_version = 0x021F);
    refused(|rule| rule.name = Some("a\u{FFFD}".into()));
    refused(|rule| rule.name = Some("a|Action=Allow".into()));
    refused(|rule| rule.id = String::new());
    refused(|rule| {
        rule.reading = Some(Reading {
            format: RuleFormat::V2_31,
            flags: ListFlags::RESOLVE_KEYWORD,
        });
    });

    for id in ["a\0b".to_owned(), "a".repeat(512)] {
        let mut rule = rule();
        rule.id = id;
        assert!(answer(RuleFormat::V2_31, vec![rule]).encode(NdrSyntax::Ndr20).is_err());
    }
    // TCP without a word about its ports.
    let mut other = rule();
    other.protocol = Protocol::Other(6);
    assert!(answer(RuleFormat::V2_31, vec![other]).encode(NdrSyntax::Ndr20).is_err());
    let delete = DeleteRule {
        handle: HANDLE,
        id: "a\0b".into(),
    };
    assert!(delete.encode(NdrSyntax::Ndr20).is_err());
}

#[test]
fn what_is_not_known_shows() {
    let mut rule = full_rule(RuleFormat::V2_33);
    rule.direction = Direction(7);
    assert_eq!(
        rule.unknown(),
        [
            "flags 0x4000",
            "local address keywords 0x8000",
            "remote address keywords 0x8000",
            "direction 0x7"
        ]
    );
    assert_eq!(rule.flags.to_string(), "ACTIVE | AUTHENTICATE | 0x4000");
    assert_eq!(Profiles::ALL.to_string(), "ALL");
    assert_eq!((Profiles::DOMAIN | Profiles(16)).to_string(), "DOMAIN | 0x10");
    assert_eq!(RuleStatus(0x0010_0021).to_string(), "SEMANTIC_ERROR_PORT_KEYW");
    assert_eq!(RuleStatus(0x0010_0021).class(), RuleStatus::SEMANTIC_ERROR);
}

#[test]
fn list_responses() {
    let response = ArrayResponse {
        items: vec![
            Product {
                flags: 0,
                categories: vec![RuleCategory::FIREWALL, RuleCategory(9)],
                name: "Other firewall".into(),
                path: None,
            },
            Product {
                name: "Nothing".into(),
                ..Product::default()
            },
        ],
        status: 0,
    };
    let request = ListProducts { handle: HANDLE };
    for syntax in SYNTAXES {
        let mut bytes = response.encode(syntax).unwrap();
        assert_eq!(request.decode_response(syntax, &bytes).unwrap(), response);
        bytes[0] = 3;
        assert!(request.decode_response(syntax, &bytes).is_err());
    }
    // One network, whose name is null.
    let bytes = hex("01000000 00000200 01000000 00000000 04000000 00000000");
    let networks = ListNetworks { handle: HANDLE }
        .decode_response(NdrSyntax::Ndr20, &bytes)
        .unwrap();
    let network = Network {
        name: None,
        profile: Profiles::PUBLIC,
    };
    assert_eq!(networks.items, [network]);
}

#[test]
fn setting_responses_must_fit() {
    let request = GetProfileSetting {
        with_origin: true,
        handle: HANDLE,
        setting: 1,
        profile: Profiles::PUBLIC,
        flags: 0,
        size: 4,
    };
    let response = SettingResponse {
        size: 4,
        value: vec![1, 0, 0, 0],
        required: 4,
        origin: Some(Origin::GROUP_POLICY),
        status: 0,
    };
    for syntax in SYNTAXES {
        let bytes = response.encode(syntax).unwrap();
        assert_eq!(request.decode_response(syntax, &bytes).unwrap(), response);
        let smaller = GetProfileSetting { size: 3, ..request };
        assert!(smaller.decode_response(syntax, &bytes).is_err());
    }
    let mut bytes = response.encode(NdrSyntax::Ndr20).unwrap();
    // How much is sent, after the pointer, the counts and the bytes.
    assert_eq!(bytes[20..24], [4, 0, 0, 0]);
    bytes[20] = 3;
    assert!(request.decode_response(NdrSyntax::Ndr20, &bytes).is_err());
}

#[test]
fn unknown_operations_and_garbage() {
    assert_eq!(Request::decode(2, NdrSyntax::Ndr20, &[]).unwrap(), None);
    assert_eq!(Request::decode(500, NdrSyntax::Ndr20, &[]).unwrap(), None);
    let garbage = vec![0xFF; 600];
    for opnum in 0..94 {
        for syntax in SYNTAXES {
            // Whatever comes out, nothing panics.
            let _ = Request::decode(opnum, syntax, &garbage);
            let _ = Request::decode(opnum, syntax, &garbage[..21]);
        }
    }
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&WideString::from("x")).unwrap();
    assert!(Request::decode(90, NdrSyntax::Ndr20, e.as_slice()).is_err());
}

#[test]
fn every_operation_is_in_one_list() {
    let lists = [FASP_READS, FASP_IPSEC_READS, FASP_SECRETS, FASP_ACTIONS];
    let count: usize = lists.iter().map(|list| list.len()).sum();
    let all: BTreeSet<u16> = lists.into_iter().flatten().copied().collect();
    assert_eq!(all, (0..94).collect());
    assert_eq!(count, 94);
    for format in RuleFormat::ALL {
        let operations = format.operations();
        assert!(FASP_READS.contains(&operations.list));
        assert!(FASP_ACTIONS.contains(&operations.add) && FASP_ACTIONS.contains(&operations.set));
    }
}
