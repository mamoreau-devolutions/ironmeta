#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{NdrEncoder, NdrSyntax, WideString};

use crate::{
    WkstaInfo100, WkstaInfoUnion, WkstaUserEnumResponse, WkstaUserEnumStruct, WkstaUserEnumUnion, WkstaUserInfo1,
    WkstaUserInfo1Container, wksta_get_info_response, wksta_user_enum_stub,
};

#[test]
fn requests() {
    let stub = wksta_user_enum_stub(NdrSyntax::Ndr20, 0x1_0000, Some(0)).unwrap();
    assert_eq!(
        stub,
        [
            0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 0, 2, 0, 0, 0, 0, 0
        ]
    );
}

#[test]
fn responses() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let info = WkstaInfo100 {
            platform_id: 500,
            computer_name: Some(WideString::from("SERVER")),
            lan_group: Some(WideString::from("CONTOSO")),
            ver_major: 10,
            ver_minor: 0,
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&WkstaInfoUnion::Level100(Some(info.clone()))).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            wksta_get_info_response(syntax, &e.into_inner()).unwrap(),
            (Some(info), 0)
        );

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&WkstaUserEnumStruct {
            level: 1,
            user_info: WkstaUserEnumUnion::Level1(Some(WkstaUserInfo1Container {
                entries_read: 1,
                buffer: Some(vec![WkstaUserInfo1 {
                    user_name: Some(WideString::from("alice")),
                    logon_domain: Some(WideString::from("CONTOSO")),
                    other_domains: Some(WideString::from("")),
                    logon_server: Some(WideString::from("DC1")),
                }]),
            })),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&None::<u32>).unwrap();
        e.write_value(&0u32).unwrap();
        let response = WkstaUserEnumResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.users[0].user_name, "alice");
        assert_eq!(response.users[0].logon_server, "DC1");
    }
}
