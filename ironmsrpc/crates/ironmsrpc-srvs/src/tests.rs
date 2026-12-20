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
