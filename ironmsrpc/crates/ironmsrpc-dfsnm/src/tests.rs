#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{NdrEnum, NdrSyntax};

use crate::*;

const SYNTAXES: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn check_request<M: Method + PartialEq + std::fmt::Debug>(request: &M, ndr20: &str, ndr64: &str) {
    for (syntax, bytes) in SYNTAXES.into_iter().zip([hex(ndr20), hex(ndr64)]) {
        assert_eq!(request.encode(syntax).unwrap(), bytes, "{syntax:?}");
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
fn version_bytes() {
    check_request(&ManagerGetVersion, "", "");
    check_reply(&VersionResponse { version: 6 }, "06000000", "06000000");
    check_request(
        &GetSupportedNamespaceVersion {
            origin: NdrEnum(2),
            name: None,
        },
        "0200 0000 00000000",
        "02000000 00000000 0000000000000000",
    );
    let versions = SupportedVersions {
        domain_major: 2,
        domain_capabilities: 1,
        standalone_major: 1,
        ..SupportedVersions::default()
    };
    let bytes = "02000000 00000000 0100000000000000 01000000 00000000 0000000000000000 00000000";
    check_reply(&SupportedVersionsResponse { versions, status: 0 }, bytes, bytes);
}

#[test]
fn info_bytes() {
    check_request(
        &GetInfo {
            entry_path: "\\\\s".into(),
            server_name: None,
            share_name: None,
            level: 50,
        },
        "04000000 00000000 04000000 5C005C0073000000 00000000 00000000 32000000",
        "0400000000000000 0000000000000000 0400000000000000 5C005C0073000000
         0000000000000000 0000000000000000 32000000",
    );
    let info = Info50 {
        major: 2,
        minor: 0,
        capabilities: 1,
    };
    check_reply(
        &InfoResponse {
            info: Info::Level50(Some(info)),
            status: 0,
        },
        "32000000 00000200 02000000 00000000 0100000000000000 00000000",
        "32000000 00000000 0000020000000000 02000000 00000000 0100000000000000 00000000",
    );
    // A target: a class of 32 bits, then a rank of 16.
    let info = Info6 {
        state: 1,
        timeout: 300,
        number_of_storages: 1,
        storage: Some(vec![StorageInfo1 {
            state: 2,
            priority: TargetPriorityInfo {
                class: 4,
                rank: 3,
                reserved: 0,
            },
            ..StorageInfo1::default()
        }]),
        ..Info6::default()
    };
    let response = InfoResponse {
        info: Info::Level6(Some(info)),
        status: 0,
    };
    check_reply(
        &response,
        "06000000 00000200
         00000000 00000000 01000000 2C010000 00000000000000000000000000000000 00000000 00000000 01000000 04000200
         01000000 02000000 00000000 00000000 04000000 0300 0000
         00000000",
        "06000000 00000000 0000020000000000
         0000000000000000 0000000000000000 01000000 2C010000 00000000000000000000000000000000
         00000000 00000000 01000000 00000000 0400020000000000
         0100000000000000 02000000 00000000 0000000000000000 0000000000000000 04000000 0300 0000
         00000000",
    );
}

#[test]
fn enumeration_bytes() {
    check_request(
        &EnumEx {
            entry_path: "s".into(),
            level: 300,
            preferred_length: 0xFFFF_FFFF,
            info: Some(EnumInfo {
                level: 300,
                container: Container::Level300(Some(Container300::default())),
            }),
            resume_handle: Some(0),
        },
        "02000000 00000000 02000000 73000000 2C010000 FFFFFFFF
         00000200 2C010000 2C010000 04000200 00000000 00000000
         08000200 00000000",
        "0200000000000000 0000000000000000 0200000000000000 73000000 2C010000 FFFFFFFF 00000000
         0000020000000000 2C010000 00000000 2C010000 00000000 0400020000000000
         00000000 00000000 0000000000000000
         0800020000000000 00000000",
    );
}

fn full() -> Info9 {
    Info9 {
        entry_path: Some("\\\\a\\b\\c".into()),
        state: 0x201,
        security_descriptor_length: 2,
        security_descriptor: Some(vec![1, 0]),
        number_of_storages: 1,
        storage: Some(vec![StorageInfo1 {
            state: 2,
            server_name: Some("s".into()),
            share_name: Some("t".into()),
            priority: TargetPriorityInfo::default(),
        }]),
        ..Info9::default()
    }
}

#[test]
fn entries_that_do_not_fit_together() {
    let entry = Entry::try_from(full()).unwrap();
    assert_eq!(entry.state, Some(VolumeState::Ok));
    assert_eq!(entry.kind, Some(NamespaceKind::DomainBased));
    assert_eq!(entry.comment.as_deref(), Some(""));
    let normal = PriorityClass::SiteCostNormal;
    assert_eq!(
        entry.targets.unwrap()[0].priority,
        Some(TargetPriority { class: normal, rank: 0 })
    );
    assert!(PriorityClass::GlobalHigh < normal && normal < PriorityClass::GlobalLow);

    type Change = fn(&mut Info9);
    let changes: [(&str, Change); 5] = [
        ("an entry without a path", |i| i.entry_path = None),
        ("a security descriptor of another length", |i| {
            i.security_descriptor_length = 3;
        }),
        ("another number of targets than it says", |i| i.number_of_storages = 2),
        ("another number of targets than it says", |i| i.storage = None),
        ("a target without a server", |i| {
            i.storage.as_mut().unwrap()[0].server_name = None;
        }),
    ];
    for (expected, change) in changes {
        let mut info = full();
        change(&mut info);
        assert_eq!(Entry::try_from(info).unwrap_err(), expected);
    }

    let mut info = full();
    info.storage.as_mut().unwrap()[0].priority.class = u32::MAX;
    info.state = 7;
    let entry = Entry::try_from(info).unwrap();
    assert_eq!((entry.state, entry.kind), (Some(VolumeState::Other(7)), None));
    let other = TargetPriority {
        class: PriorityClass::Other(u32::MAX),
        rank: 0,
    };
    assert_eq!(entry.targets.unwrap()[0].priority, Some(other));
    let Info::Level104(Some(written)) = Info::from(TargetChange::Priority(other)) else {
        panic!();
    };
    assert_eq!(written.priority.class, u32::MAX);
}

/// Any answer cut short, or with another byte somewhere, gives an error or an entry, and no panic.
#[test]
fn hostile_answers() {
    for syntax in SYNTAXES {
        let container = Container9::from(vec![full(), full()]);
        let response = EnumResponse {
            info: Some(EnumInfo {
                level: 9,
                container: Container::Level9(Some(container)),
            }),
            resume_handle: Some(1),
            status: 0,
        };
        let bytes = response.encode(syntax).unwrap();
        assert_eq!(EnumResponse::decode(syntax, &bytes).unwrap(), response);
        for at in 0..bytes.len() {
            EnumResponse::decode(syntax, &bytes[..at]).unwrap_err();
            for value in [0, 1, 0x7F, 0xFF] {
                let mut bytes = bytes.clone();
                bytes[at] = value;
                let _ = EnumResponse::decode(syntax, &bytes);
            }
        }
    }
    let unknown = hex("07000000 07000000 00000000 00000000");
    EnumResponse::decode(NdrSyntax::Ndr20, &unknown).unwrap_err();
}

#[test]
fn change_bytes() {
    check_request(
        &Add {
            entry_path: "p".into(),
            server_name: "s".into(),
            share_name: Some("t".into()),
            comment: None,
            flags: add::NEW_FOLDER,
        },
        "02000000 00000000 02000000 70000000 02000000 00000000 02000000 73000000
         00000200 02000000 00000000 02000000 74000000 00000000 01000000",
        "0200000000000000 0000000000000000 0200000000000000 70000000 00000000
         0200000000000000 0000000000000000 0200000000000000 73000000 00000000
         0000020000000000 0200000000000000 0000000000000000 0200000000000000 74000000 00000000
         0000000000000000 01000000",
    );
    let set = |info: Info| SetInfo {
        entry_path: "p".into(),
        server_name: None,
        share_name: None,
        level: info.discriminant() as u32,
        info,
    };
    let settings = Settings {
        comment: "c".to_owned(),
        state: VolumeState::Offline,
        time_to_live: core::time::Duration::from_millis(300_900),
        properties: PropertyChange::set(property::TARGET_FAILBACK),
    };
    check_request(
        &set(Change::SettingsWithSecurity(settings, vec![1, 0]).into()),
        "02000000 00000000 02000000 70000000 00000000 00000000 6B000000
         6B000000 00000200 04000200 03000000 2C010000 08000000 08000000 02000000 08000200
         02000000 00000000 02000000 63000000 02000000 0100",
        "0200000000000000 0000000000000000 0200000000000000 70000000 00000000
         0000000000000000 0000000000000000 6B000000 00000000
         6B000000 00000000 0000020000000000
         0400020000000000 03000000 2C010000 08000000 08000000 02000000 00000000 0800020000000000
         0200000000000000 0000000000000000 0200000000000000 63000000 00000000 0200000000000000 0100",
    );
    let priority = TargetPriority {
        class: PriorityClass::SiteCostHigh,
        rank: 5,
    };
    check_request(
        &set(TargetChange::OnlineAndPriority(false, priority).into()),
        "02000000 00000000 02000000 70000000 00000000 00000000 6A000000
         6A000000 00000200 01000000 02000000 0500 0000",
        "0200000000000000 0000000000000000 0200000000000000 70000000 00000000
         0000000000000000 0000000000000000 6A000000 00000000
         6A000000 00000000 0000020000000000 01000000 02000000 0500 0000",
    );
    check_request(
        &AddRootTarget {
            dfs_path: None,
            target_path: None,
            major_version: 2,
            comment: None,
            new_namespace: true,
            flags: 0,
        },
        "00000000 00000000 02000000 00000000 01 000000 00000000",
        "0000000000000000 0000000000000000 02000000 00000000 0000000000000000 01 000000 00000000",
    );
    check_reply(&StatusResponse { status: 80 }, "50000000", "50000000");
}

/// A pointer to a pointer to a structure that ends with an array.
#[test]
fn root_list_bytes() {
    let list = RootList {
        count: 1,
        entries: vec![RootListEntry {
            server_share: Some("s".into()),
        }],
    };
    check_reply(
        &RootListResponse {
            root_list: Some(Some(list)),
            status: 0,
        },
        "00000200 04000200 01000000 01000000 08000200 02000000 00000000 02000000 73000000 00000000",
        "0000020000000000 0400020000000000 0100000000000000 01000000 00000000 0800020000000000
         0200000000000000 0000000000000000 0200000000000000 73000000 00000000",
    );
    check_reply(
        &RootListResponse {
            root_list: Some(None),
            status: 5,
        },
        "00000200 00000000 05000000",
        "0000020000000000 0000000000000000 05000000",
    );
}
