#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{NdrEncoder, NdrSyntax, WideString};

use crate::{
    ServerInfo101, ServerInfoUnion, ShareEnumResponse, ShareEnumStruct, ShareEnumUnion, ShareInfo1,
    ShareInfo1Container, ShareInfo2, ShareInfoUnion, TimeOfDay, error, remote_tod_response, server_get_info_response,
    share_enum_stub, share_get_info_response, share_type,
};

#[test]
fn share_enum_request() {
    let stub = share_enum_stub(NdrSyntax::Ndr20, 1, 0x1_0000, Some(0)).unwrap();
    // Server name (null), level, union discriminant, container pointer, container (0 entries, null buffer),
    // preferred length, resume handle pointer and value.
    assert_eq!(
        stub,
        [
            0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 0, 2, 0, 0, 0, 0, 0
        ]
    );
}

#[test]
fn share_responses() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let info = ShareEnumStruct {
            level: 1,
            share_info: ShareEnumUnion::Level1(Some(ShareInfo1Container {
                entries_read: 2,
                buffer: Some(vec![
                    ShareInfo1 {
                        netname: Some(WideString::from("IPC$")),
                        share_type: share_type::IPC | share_type::SPECIAL,
                        remark: Some(WideString::from("Remote IPC")),
                    },
                    ShareInfo1 {
                        netname: Some(WideString::from("data")),
                        share_type: share_type::DISKTREE,
                        remark: None,
                    },
                ]),
            })),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&info).unwrap();
        e.write_value(&2u32).unwrap();
        e.write_value(&Some(0u32)).unwrap();
        e.write_value(&error::SUCCESS).unwrap();
        let response = ShareEnumResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.shares.len(), 2);
        assert!(response.shares[0].is_special());
        assert_eq!(response.shares[1].name, "data");
        assert_eq!(response.shares[1].remark, "");

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ShareInfoUnion::Level2(Some(ShareInfo2 {
            netname: Some(WideString::from("data")),
            path: Some(WideString::from("C:\\data")),
            current_uses: 3,
            max_uses: u32::MAX,
            ..ShareInfo2::default()
        })))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (share, status) = share_get_info_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        let share = share.unwrap();
        assert_eq!(share.path.as_deref(), Some("C:\\data"));
        assert_eq!(share.current_uses, Some(3));
    }
}

#[test]
fn server_info_and_time() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let info = ServerInfo101 {
            platform_id: 500,
            name: Some(WideString::from("SERVER")),
            version_major: 10,
            version_minor: 0,
            server_type: 0x0000_9003,
            comment: Some(WideString::from("")),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ServerInfoUnion::Level101(Some(info.clone()))).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            server_get_info_response(syntax, &e.into_inner()).unwrap(),
            (Some(info), 0)
        );

        let tod = TimeOfDay {
            elapsed: 1_800_000_000,
            timezone: 300,
            year: 2027,
            ..TimeOfDay::default()
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(tod)).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(remote_tod_response(syntax, &e.into_inner()).unwrap(), (Some(tod), 0));
    }
}

#[test]
fn sessions_and_connections() {
    use crate::{
        ConnectEnumStruct, ConnectEnumUnion, ConnectInfo1Container, ConnectionInfo1, SessionEnumStruct,
        SessionEnumUnion, SessionInfo502, SessionInfo502Container, connection_enum_response, session_enum_response,
    };

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&SessionEnumStruct {
            level: 502,
            session_info: SessionEnumUnion::Level502(Some(SessionInfo502Container {
                entries_read: 1,
                buffer: Some(vec![SessionInfo502 {
                    cname: Some(WideString::from("\\\\10.0.0.5")),
                    username: Some(WideString::from("alice")),
                    num_opens: 2,
                    time: 60,
                    transport: Some(WideString::from("\\Device\\NetbiosSmb")),
                    ..SessionInfo502::default()
                }]),
            })),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&None::<u32>).unwrap();
        e.write_value(&0u32).unwrap();
        let response = session_enum_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.entries[0].user, "alice");
        assert_eq!(response.entries[0].num_opens, Some(2));
        assert_eq!(response.total_entries, 1);

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ConnectEnumStruct {
            level: 1,
            connect_info: ConnectEnumUnion::Level1(Some(ConnectInfo1Container {
                entries_read: 1,
                buffer: Some(vec![ConnectionInfo1 {
                    id: 7,
                    username: Some(WideString::from("alice")),
                    netname: Some(WideString::from("10.0.0.5")),
                    ..ConnectionInfo1::default()
                }]),
            })),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&Some(0u32)).unwrap();
        e.write_value(&0u32).unwrap();
        let response = connection_enum_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.entries[0].id, 7);
        assert_eq!(response.resume_handle, Some(0));
    }
}

#[test]
fn file_enum() {
    use crate::{FileEnumStruct, FileEnumUnion, FileInfo3, FileInfo3Container, file_enum_response};

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let file = FileInfo3 {
            id: 7,
            permissions: 3,
            num_locks: 0,
            pathname: Some(WideString::from(r"\PIPE\srvsvc")),
            username: Some(WideString::from("admin")),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&FileEnumStruct {
            level: 3,
            file_info: FileEnumUnion::Level3(Some(FileInfo3Container {
                entries_read: 1,
                buffer: Some(vec![file.clone()]),
            })),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&Some(0u32)).unwrap();
        e.write_value(&0u32).unwrap();
        let response = file_enum_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(
            (response.entries, response.total_entries, response.error),
            (vec![file], 1, 0)
        );
    }
}

#[test]
fn share_add() {
    let stub = crate::share_add_stub(NdrSyntax::Ndr20, "s", r"C:\", "r").unwrap();
    // No server name, level 2, the union's discriminant 2, then the SHARE_INFO_2 pointer.
    assert_eq!(&stub[..16], &[0, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 2, 0]);
    // netname, type, remark, permissions, max uses, current uses, path, password (null).
    assert_eq!(&stub[16..20], &[4, 0, 2, 0]);
    assert_eq!(&stub[20..24], &[0; 4]);
    assert_eq!(&stub[28..40], &[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    assert_eq!(&stub[44..48], &[0; 4]);
    // ParmErr, asked for, ends the stub: a referent and 0.
    assert_eq!(&stub[stub.len() - 4..], &[0; 4]);
    assert_ne!(&stub[stub.len() - 8..stub.len() - 4], &[0; 4]);
}

#[test]
fn share_set_remark() {
    let stub = crate::share_set_remark_stub(NdrSyntax::Ndr20, "s", "r").unwrap();
    // No server name, then "s" (counts 2, 0, 2, two characters), level 1004, the discriminant and the referent.
    assert_eq!(&stub[..4], &[0; 4]);
    assert_eq!(&stub[20..32], &[0xEC, 3, 0, 0, 0xEC, 3, 0, 0, 0, 0, 2, 0]);
}

#[test]
fn share_add_502() {
    let share = crate::NewShare {
        name: "s",
        path: "p",
        remark: "r",
        max_uses: None,
        security_descriptor: Some(&[1, 2, 3]),
    };
    let stub = crate::share_add_502_stub(NdrSyntax::Ndr20, &share).unwrap();
    // No server name, level 502, the discriminant, the referent of SHARE_INFO_502_I.
    assert_eq!(&stub[..16], &[0, 0, 0, 0, 0xF6, 1, 0, 0, 0xF6, 1, 0, 0, 0, 0, 2, 0]);
    // netname, type, remark, permissions, max uses, current uses, path, password (null), length, descriptor.
    assert_eq!(&stub[28..40], &[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    assert_eq!(&stub[44..52], &[0, 0, 0, 0, 3, 0, 0, 0]);
    assert_ne!(&stub[52..56], &[0; 4]);
    // Three strings of 16 bytes, then the descriptor: its count, its bytes and the padding; ParmErr.
    assert_eq!(&stub[104..112], &[3, 0, 0, 0, 1, 2, 3, 0]);
    assert_eq!(stub.len(), 120);

    let stub = crate::share_add_502_stub(NdrSyntax::Ndr64, &share).unwrap();
    // Level, discriminant and referents are aligned to 8.
    assert_eq!(
        &stub[8..32],
        &[
            0xF6, 1, 0, 0, 0, 0, 0, 0, 0xF6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0
        ]
    );
    // The descriptor's length and referent, after 32 + netname, type, remark, three numbers, path, password.
    assert_eq!(&stub[88..104], &[3, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 2, 0, 0, 0, 0, 0]);

    let without = crate::NewShare {
        max_uses: Some(9),
        security_descriptor: None,
        ..share
    };
    let stub = crate::share_add_502_stub(NdrSyntax::Ndr20, &without).unwrap();
    assert_eq!(&stub[32..36], &[9, 0, 0, 0]);
    assert_eq!(&stub[48..56], &[0; 8]);
}

#[test]
fn share_set_limit_and_security() {
    let stub = crate::share_set_max_uses_stub(NdrSyntax::Ndr20, "s", 5).unwrap();
    // After the names: level 1006, the discriminant, the referent, the limit, ParmErr.
    assert_eq!(&stub[20..36], &[0xEE, 3, 0, 0, 0xEE, 3, 0, 0, 0, 0, 2, 0, 5, 0, 0, 0]);
    assert_eq!(stub.len(), 44);
    let stub = crate::share_set_security_stub(NdrSyntax::Ndr20, "s", &[1, 2, 3, 4, 5]).unwrap();
    assert_eq!(
        &stub[20..56],
        &[
            0xDD, 5, 0, 0, 0xDD, 5, 0, 0, 0, 0, 2, 0, 5, 0, 0, 0, 4, 0, 2, 0, 5, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 8, 0,
            2, 0
        ]
    );
    let stub = crate::share_set_security_stub(NdrSyntax::Ndr64, "s", &[1]).unwrap();
    // The name takes 28 bytes from 8, the level is at 36, the discriminant at 40.
    assert_eq!(&stub[36..44], &[0xDD, 5, 0, 0, 0xDD, 5, 0, 0]);
    assert_eq!(&stub[56..64], &[1, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn operations() {
    let mut all = [crate::SRVSVC_READS, crate::SRVSVC_ACTIONS].concat();
    all.sort_unstable();
    // The rest is reserved or only used on the machine itself.
    let expected: Vec<u16> = (8..=57).filter(|n| ![29, 42, 47].contains(n)).collect();
    assert_eq!(all, expected);
}
