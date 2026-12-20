#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrEncoder, NdrSyntax, RpcSid, WideString};

use crate::{
    DomainControllerInfoNdr, DsDomainTrusts, TrustedDomainArray, dc_flags, dsr_enumerate_domain_trusts_response,
    dsr_get_dc_name_ex2_response, dsr_get_dc_name_ex2_stub, dsr_get_site_name_response, trust_flags,
};

#[test]
fn get_dc_name() {
    let stub = dsr_get_dc_name_ex2_stub(NdrSyntax::Ndr20, None, None, dc_flags::RETURN_DNS_NAME).unwrap();
    // Five null pointers around the account control bits, then the flags.
    assert_eq!(
        stub,
        [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40
        ]
    );
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(DomainControllerInfoNdr {
            domain_controller_name: Some(WideString::from("\\\\dc1.contoso.com")),
            domain_controller_address: Some(WideString::from("\\\\10.0.0.1")),
            domain_controller_address_type: 1,
            domain_guid: Uuid::new(1, 2, 3, [4; 8]),
            domain_name: Some(WideString::from("contoso.com")),
            dns_forest_name: Some(WideString::from("contoso.com")),
            flags: 0xE000_F3FD,
            dc_site_name: Some(WideString::from("Default-First-Site-Name")),
            client_site_name: None,
        }))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (info, status) = dsr_get_dc_name_ex2_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        let info = info.unwrap();
        assert_eq!(info.address, "\\\\10.0.0.1");
        assert_eq!(info.client_site_name, "");

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(WideString::from("Default-First-Site-Name")))
            .unwrap();
        e.write_value(&0u32).unwrap();
        let (site, _) = dsr_get_site_name_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(site.as_deref(), Some("Default-First-Site-Name"));
    }
}

#[test]
fn trusts() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&TrustedDomainArray {
            domain_count: 1,
            domains: Some(vec![DsDomainTrusts {
                netbios_domain_name: Some(WideString::from("CONTOSO")),
                dns_domain_name: Some(WideString::from("contoso.com")),
                flags: trust_flags::PRIMARY | trust_flags::IN_FOREST | trust_flags::TREE_ROOT,
                parent_index: 0,
                trust_type: 2,
                trust_attributes: 0,
                domain_sid: Some(RpcSid::new(5, vec![21, 1, 2, 3])),
                domain_guid: Uuid::new(1, 2, 3, [4; 8]),
            }]),
        })
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (trusts, status) = dsr_enumerate_domain_trusts_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert_eq!(trusts[0].netbios_name, "CONTOSO");
        assert_eq!(trusts[0].sid.as_ref().unwrap().to_string(), "S-1-5-21-1-2-3");
    }
}
