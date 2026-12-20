#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrEncoder, NdrEnum, NdrSyntax, WideString};

use crate::{
    DomainRole, MachineRole, PrimaryDomainInfoBasic, PrimaryDomainInformation, flags,
    get_primary_domain_information_response, get_primary_domain_information_stub, info_level,
};

#[test]
fn request() {
    assert_eq!(
        get_primary_domain_information_stub(NdrSyntax::Ndr20, info_level::BASIC).unwrap(),
        [1, 0]
    );
    assert_eq!(
        get_primary_domain_information_stub(NdrSyntax::Ndr64, info_level::BASIC).unwrap(),
        [1, 0, 0, 0]
    );
}

#[test]
fn basic() {
    let guid = Uuid::new(1, 2, 3, [4; 8]);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(PrimaryDomainInformation::Basic(PrimaryDomainInfoBasic {
            machine_role: NdrEnum(3),
            flags: flags::PRIMARY_DOMAIN_GUID_PRESENT,
            domain_name_flat: Some(WideString::from("CONTOSO")),
            domain_name_dns: Some(WideString::from("contoso.com")),
            domain_forest_name: Some(WideString::from("contoso.com")),
            domain_guid: guid,
        })))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (info, status) = get_primary_domain_information_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        let PrimaryDomainInformation::Basic(basic) = info.unwrap() else {
            panic!("arm")
        };
        let role = DomainRole::from(basic);
        assert_eq!(role.machine_role, MachineRole::MemberServer);
        assert_eq!(role.domain_name_dns.as_deref(), Some("contoso.com"));
        assert_eq!(role.domain_guid, Some(guid));
    }
}
