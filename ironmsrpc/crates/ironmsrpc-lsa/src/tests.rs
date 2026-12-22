#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrEnum, NdrSyntax, RpcSid, RpcUnicodeString};

use crate::{
    DnsDomainInfo, PolicyInformation, ReferencedDomainList, TranslatedName, TranslatedNames, TranslatedSid,
    TranslatedSids, TrustInformation, get_user_name_response, lookup_names_response, lookup_sids_response,
    open_policy2_stub, query_information_policy_response, sid_type, status,
};

fn domain_list() -> Option<ReferencedDomainList> {
    Some(ReferencedDomainList {
        entries: 1,
        domains: Some(vec![TrustInformation {
            name: RpcUnicodeString::from("CONTOSO"),
            sid: Some(RpcSid::new(5, vec![21, 1, 2, 3])),
        }]),
        max_entries: 32,
    })
}

#[test]
fn open_policy() {
    // System name (null), then the object attributes (24 bytes, null pointers), then the access.
    let stub = open_policy2_stub(NdrSyntax::Ndr20, 0x801).unwrap();
    assert_eq!(stub.len(), 4 + 24 + 4);
    assert_eq!(&stub[28..], &0x801u32.to_le_bytes());
}

#[test]
fn lookups() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&domain_list()).unwrap();
        let sids = TranslatedSids {
            entries: 3,
            sids: Some(vec![
                TranslatedSid {
                    sid_type: NdrEnum(sid_type::USER),
                    relative_id: 500,
                    domain_index: 0,
                },
                TranslatedSid {
                    sid_type: NdrEnum(sid_type::UNKNOWN),
                    relative_id: 0,
                    domain_index: -1,
                },
                // Its domain is known, the name is not.
                TranslatedSid {
                    sid_type: NdrEnum(sid_type::UNKNOWN),
                    relative_id: 0,
                    domain_index: 0,
                },
            ]),
        };
        e.write_value(&sids).unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&status::SOME_NOT_MAPPED).unwrap();
        let names = ["CONTOSO\\Administrator", "nobody", "CONTOSO\\nobody"];
        let (translations, st) = lookup_names_response(syntax, &e.into_inner(), &names).unwrap();
        assert_eq!(st, status::SOME_NOT_MAPPED);
        assert_eq!(translations[0].name, "Administrator");
        assert_eq!(translations[0].domain.as_deref(), Some("CONTOSO"));
        assert_eq!(translations[0].sid.as_ref().unwrap().to_string(), "S-1-5-21-1-2-3-500");
        assert!(!translations[1].is_mapped());
        assert_eq!(translations[1].sid, None);
        assert_eq!(translations[2].domain.as_deref(), Some("CONTOSO"));
        assert_eq!(translations[2].sid, None);

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&domain_list()).unwrap();
        e.write_value(&TranslatedNames {
            entries: 1,
            names: Some(vec![TranslatedName {
                sid_type: NdrEnum(sid_type::USER),
                name: RpcUnicodeString::from("Administrator"),
                domain_index: 0,
            }]),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&0u32).unwrap();
        let sid = RpcSid::new(5, vec![21, 1, 2, 3, 500]);
        let (translations, _) = lookup_sids_response(syntax, &e.into_inner(), &[sid]).unwrap();
        assert_eq!(translations[0].name, "Administrator");
        assert_eq!(translations[0].domain.as_deref(), Some("CONTOSO"));
    }
}

#[test]
fn policy_information_and_user_name() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let info = PolicyInformation::DnsDomain(DnsDomainInfo {
            name: RpcUnicodeString::from("CONTOSO"),
            dns_domain_name: RpcUnicodeString::from("contoso.com"),
            dns_forest_name: RpcUnicodeString::from("contoso.com"),
            domain_guid: Uuid::new(1, 2, 3, [4; 8]),
            sid: Some(RpcSid::new(5, vec![21, 1, 2, 3])),
        });
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(info.clone())).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            query_information_policy_response(syntax, &e.into_inner()).unwrap(),
            (Some(info), 0)
        );

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(RpcUnicodeString::from("alice"))).unwrap();
        e.write_value(&Some(Some(RpcUnicodeString::from("CONTOSO")))).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            get_user_name_response(syntax, &e.into_inner()).unwrap(),
            (String::from("alice"), Some(String::from("CONTOSO")), 0)
        );
    }
    let _ = ContextHandle::default();
}

#[test]
fn lookups_ex() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&domain_list()).unwrap();
        e.write_value(&crate::TranslatedSidsEx2 {
            entries: 1,
            sids: Some(vec![crate::TranslatedSidEx2 {
                sid_type: NdrEnum(sid_type::WELL_KNOWN_GROUP),
                sid: Some(RpcSid::new(1, vec![0])),
                domain_index: 0,
                flags: 0,
            }]),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&0u32).unwrap();
        let (t, _) = crate::lookup_names3_response(syntax, &e.into_inner(), &["Everyone"]).unwrap();
        assert_eq!(t[0].sid.as_ref().unwrap().to_string(), "S-1-1-0");

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&domain_list()).unwrap();
        e.write_value(&crate::TranslatedNamesEx {
            entries: 1,
            names: Some(vec![crate::TranslatedNameEx {
                sid_type: NdrEnum(sid_type::USER),
                name: RpcUnicodeString::from("Administrator"),
                domain_index: 0,
                flags: 0,
            }]),
        })
        .unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&0u32).unwrap();
        let sid = RpcSid::new(5, vec![21, 1, 2, 3, 500]);
        let (t, _) = crate::lookup_sids2_response(syntax, &e.into_inner(), &[sid]).unwrap();
        assert_eq!(t[0].name, "Administrator");
    }
}

#[test]
fn account_rights() {
    use ironmsrpc_ndr::{NdrEncoder, RpcUnicodeString};

    use crate::{
        AccountEnumBuffer, AccountInformation, UserRightSet, enumerate_account_rights_response,
        enumerate_accounts_with_user_right_response,
    };

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let administrators = RpcSid::new(5, vec![32, 544]);
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&AccountEnumBuffer {
            entries_read: 1,
            information: Some(vec![AccountInformation {
                sid: Some(administrators.clone()),
            }]),
        })
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (sids, status) = enumerate_accounts_with_user_right_response(syntax, &e.into_inner()).unwrap();
        assert_eq!((sids, status), (vec![administrators], 0));

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&UserRightSet {
            entries: 2,
            user_rights: Some(vec![
                RpcUnicodeString::from("SeBackupPrivilege"),
                RpcUnicodeString::from("SeInteractiveLogonRight"),
            ]),
        })
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (rights, _) = enumerate_account_rights_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(rights, ["SeBackupPrivilege", "SeInteractiveLogonRight"]);
    }
}

#[test]
fn trusted_domains() {
    use ironmsrpc_ndr::{NdrEncoder, RpcUnicodeString};

    use crate::{TrustedDomainInformationEx, TrustedEnumBufferEx, enumerate_trusted_domains_ex_response, status};

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let trust = TrustedDomainInformationEx {
            name: RpcUnicodeString::from("fabrikam.com"),
            flat_name: RpcUnicodeString::from("FABRIKAM"),
            sid: Some(RpcSid::new(5, vec![21, 1, 2, 3])),
            trust_direction: 3,
            trust_type: 2,
            trust_attributes: 8,
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&1u32).unwrap();
        e.write_value(&TrustedEnumBufferEx {
            entries_read: 1,
            enumeration_buffer: Some(vec![trust.clone()]),
        })
        .unwrap();
        e.write_value(&status::NO_MORE_ENTRIES).unwrap();
        let (context, trusts, s) = enumerate_trusted_domains_ex_response(syntax, &e.into_inner()).unwrap();
        assert_eq!((context, trusts, s), (1, vec![trust], status::NO_MORE_ENTRIES));
    }
}

#[test]
fn privileges_of_an_account() {
    use crate::{Luid, LuidAndAttributes, PrivilegeSet, enumerate_privileges_account_response};

    #[rustfmt::skip]
    let stub = [
        0x00, 0x00, 0x02, 0x00, // referent ID
        1, 0, 0, 0, // the array's maximum count, ahead of the conformant structure
        1, 0, 0, 0, // PrivilegeCount
        0, 0, 0, 0, // Control
        0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // SeShutdownPrivilege (19), attributes 0
        0, 0, 0, 0, // STATUS_SUCCESS
    ];
    let (set, status) = enumerate_privileges_account_response(NdrSyntax::Ndr20, &stub).unwrap();
    assert_eq!(status, 0);
    let expected = PrivilegeSet {
        privilege_count: 1,
        control: 0,
        privileges: vec![LuidAndAttributes {
            luid: Luid {
                low_part: 19,
                high_part: 0,
            },
            attributes: 0,
        }],
    };
    assert_eq!(set, Some(expected));
}

/// One result for each name or SID, also when the server leaves them out.
#[test]
fn lookups_that_find_nothing() {
    use crate::{TranslatedNamesEx, TranslatedSidsEx2};

    fn stub<T: ironmsrpc_ndr::NdrEncode>(syntax: NdrSyntax, found: &T) -> Vec<u8> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&None::<ReferencedDomainList>).unwrap();
        e.write_value(found).unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&status::NONE_MAPPED).unwrap();
        e.into_inner()
    }

    let names = ["a", r"D\b"];
    let sids: Vec<RpcSid> = vec![RpcSid::new(5, vec![18]), RpcSid::new(5, vec![19])];
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        for (found, _) in [
            lookup_names_response(syntax, &stub(syntax, &TranslatedSids::default()), &names).unwrap(),
            crate::lookup_names3_response(syntax, &stub(syntax, &TranslatedSidsEx2::default()), &names).unwrap(),
        ] {
            assert_eq!(found.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
            assert!(found.iter().all(|f| f.sid_type == sid_type::UNKNOWN && f.sid.is_none()));
        }
        for (found, _) in [
            lookup_sids_response(syntax, &stub(syntax, &TranslatedNames::default()), &sids).unwrap(),
            crate::lookup_sids2_response(syntax, &stub(syntax, &TranslatedNamesEx::default()), &sids).unwrap(),
        ] {
            assert_eq!(found.iter().filter_map(|f| f.sid.clone()).collect::<Vec<_>>(), sids);
            assert!(found.iter().all(|f| f.sid_type == sid_type::UNKNOWN));
        }
    }
}
