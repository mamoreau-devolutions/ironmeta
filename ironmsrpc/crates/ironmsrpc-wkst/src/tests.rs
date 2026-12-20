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

#[test]
fn join_and_transports() {
    use ironmsrpc_ndr::{NdrEncoder, NdrEnum, NdrSyntax, WideString};

    use crate::{
        WkstaTransportEnumStruct, WkstaTransportEnumUnion, WkstaTransportInfo0, WkstaTransportInfo0Container,
        get_join_information_response, join_status, wksta_transport_enum_response,
    };

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(WideString::from("CONTOSO"))).unwrap();
        e.write_value(&NdrEnum(join_status::DOMAIN_NAME)).unwrap();
        e.write_value(&0u32).unwrap();
        let (name, status, error) = get_join_information_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(
            (name.as_deref(), status, error),
            (Some("CONTOSO"), join_status::DOMAIN_NAME, 0)
        );

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&WkstaTransportEnumStruct {
            level: 0,
            info: WkstaTransportEnumUnion::Level0(Some(WkstaTransportInfo0Container {
                entries_read: 1,
                buffer: Some(vec![WkstaTransportInfo0 {
                    transport_name: Some(WideString::from("\\Device\\NetBT_Tcpip_{0}")),
                    transport_address: Some(WideString::from("00155D000001")),
                    ..WkstaTransportInfo0::default()
                }]),
            })),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&None::<u32>).unwrap();
        e.write_value(&0u32).unwrap();
        let (transports, resume, error) = wksta_transport_enum_response(syntax, &e.into_inner()).unwrap();
        assert_eq!((transports.len(), resume, error), (1, None, 0));
    }
}

#[test]
fn computer_names() {
    use ironmsrpc_ndr::RpcUnicodeString;

    use crate::{
        ComputerNameArray, computer_name_type, enumerate_computer_names_response, enumerate_computer_names_stub,
    };

    let stub = enumerate_computer_names_stub(NdrSyntax::Ndr20, computer_name_type::ALL).unwrap();
    assert_eq!(stub, [0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    let names = ComputerNameArray {
        entry_count: 1,
        computer_names: Some(vec![RpcUnicodeString::from("pc.example.test")]),
    };
    e.write_value(&Some(names)).unwrap();
    e.write_value(&0u32).unwrap();
    let (names, status) = enumerate_computer_names_response(NdrSyntax::Ndr20, &e.into_inner()).unwrap();
    assert_eq!((names, status), (vec![String::from("pc.example.test")], 0));
}
