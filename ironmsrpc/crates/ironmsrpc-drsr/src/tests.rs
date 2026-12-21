#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrSyntax, WideString};

use crate::{
    CrackReply, CrackReplyV1, DcInfo2, DcInfoReply, DcInfoReplyV2, DrsExtensions, NTDSAPI_CLIENT_GUID, NameResult,
    NameResultItem, bind_response, bind_stub, crack_names_response, domain_controller_info_response, ext, name_error,
};

#[test]
fn bind() {
    let extensions = DrsExtensions::client(ext::BASE | ext::DCINFO_V2);
    let stub = bind_stub(NdrSyntax::Ndr20, &NTDSAPI_CLIENT_GUID, &extensions).unwrap();
    // Referent id, the GUID, referent id, the hoisted conformance (28), cb (28), then dwFlags.
    assert_eq!(&stub[20..32], &[4, 0, 2, 0, 28, 0, 0, 0, 28, 0, 0, 0]);
    assert_eq!(&stub[32..36], &0x801u32.to_le_bytes());
    assert_eq!(stub.len(), 32 + 28);

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(DrsExtensions::client(0x0400_0000 | ext::BASE)))
            .unwrap();
        e.write_value(&ContextHandle::default()).unwrap();
        e.write_value(&0u32).unwrap();
        let (server, _, status) = bind_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert_eq!(server.unwrap().flags(), 0x0400_0001);
    }
}

#[test]
fn crack_names() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&1u32).unwrap();
        e.write_value(&CrackReply::V1(CrackReplyV1 {
            result: Some(NameResult {
                count: 2,
                items: Some(vec![
                    NameResultItem {
                        status: name_error::NO_ERROR,
                        domain: Some(WideString::from("contoso.com")),
                        name: Some(WideString::from("CN=Administrator,CN=Users,DC=contoso,DC=com")),
                    },
                    NameResultItem {
                        status: name_error::NOT_FOUND,
                        ..NameResultItem::default()
                    },
                ]),
            }),
        }))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (names, status) = crack_names_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert_eq!(names[0].domain.as_deref(), Some("contoso.com"));
        assert!(names[0].name.as_deref().unwrap().starts_with("CN=Administrator"));
        assert_eq!(
            (names[1].status, names[1].name.as_deref()),
            (name_error::NOT_FOUND, None)
        );
    }
}

#[test]
fn domain_controller_info() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&2u32).unwrap();
        e.write_value(&DcInfoReply::V2(DcInfoReplyV2 {
            count: 1,
            items: Some(vec![DcInfo2 {
                netbios_name: Some(WideString::from("DC1")),
                dns_host_name: Some(WideString::from("dc1.contoso.com")),
                site_name: Some(WideString::from("Default-First-Site-Name")),
                is_pdc: 1,
                ds_enabled: 1,
                is_gc: 1,
                ..DcInfo2::default()
            }]),
        }))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (dcs, status) = domain_controller_info_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert_eq!(dcs[0].dns_host_name.as_deref(), Some("dc1.contoso.com"));
        assert!(dcs[0].is_pdc && dcs[0].is_gc);
    }
}

#[test]
fn read_only_opnums() {
    use crate::*;
    for opnum in [
        OPNUM_BIND,
        OPNUM_UNBIND,
        OPNUM_CRACK_NAMES,
        OPNUM_DOMAIN_CONTROLLER_INFO,
    ] {
        assert!(READ_ONLY_OPNUMS.contains(&opnum), "{opnum}");
    }
    // Replication, its consistency check, what starts or changes it, and the writes.
    for opnum in [
        OPNUM_GET_NC_CHANGES,
        23,
        2,
        4,
        5,
        6,
        7,
        10,
        13,
        14,
        15,
        17,
        18,
        20,
        22,
        25,
        26,
        27,
        28,
        29,
    ] {
        assert!(!READ_ONLY_OPNUMS.contains(&opnum), "{opnum}");
    }
}
