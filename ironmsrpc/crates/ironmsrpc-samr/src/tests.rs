#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrSyntax, RpcUnicodeString};

use crate::{
    EncryptedPassword, EnumerationBuffer, EnumerationResponse, GetGroupsBuffer, GroupMembership, ReturnedUstringArray,
    RidEnumeration, RpcSid, UlongArray, UserInfoUpdate, UserPassword, connect_stub, get_groups_for_user_response,
    lookup_domain_response, lookup_ids_response, lookup_names_stub, open_domain_stub, set_information_user2_stub,
    sid_type, status,
};

const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(1, 2, 3, [4; 8]),
};

#[test]
fn sid() {
    let sid = RpcSid::new(5, vec![21, 1, 2, 3]);
    assert_eq!(sid.to_string(), "S-1-5-21-1-2-3");
    assert_eq!(sid.with_rid(500).to_string(), "S-1-5-21-1-2-3-500");

    // A conformant structure: the maximum count comes first.
    let stub = open_domain_stub(NdrSyntax::Ndr20, &HANDLE, 0x300, &sid).unwrap();
    assert_eq!(&stub[20..24], &0x300u32.to_le_bytes());
    assert_eq!(&stub[24..28], &4u32.to_le_bytes());
    assert_eq!(&stub[28..36], &[1, 4, 0, 0, 0, 0, 0, 5]);
    assert_eq!(&stub[36..40], &21u32.to_le_bytes());

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(sid.clone())).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            lookup_domain_response(syntax, &e.into_inner()).unwrap(),
            (Some(sid.clone()), 0)
        );
    }
}

#[test]
fn enumeration() {
    assert_eq!(
        connect_stub(NdrSyntax::Ndr20, 0x31).unwrap(),
        [0, 0, 0, 0, 0x31, 0, 0, 0]
    );
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let buffer = EnumerationBuffer {
            entries_read: 2,
            buffer: Some(vec![
                RidEnumeration {
                    relative_id: 500,
                    name: RpcUnicodeString::from("Administrator"),
                },
                RidEnumeration {
                    relative_id: 501,
                    name: RpcUnicodeString::from("Guest"),
                },
            ]),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&7u32).unwrap();
        e.write_value(&Some(buffer)).unwrap();
        e.write_value(&2u32).unwrap();
        e.write_value(&status::MORE_ENTRIES).unwrap();
        let response = EnumerationResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.context, 7);
        assert_eq!(response.status, status::MORE_ENTRIES);
        assert_eq!(response.entries[0].rid, 500);
        assert_eq!(response.entries[1].name, "Guest");
    }
}

#[test]
fn lookups_and_groups() {
    // Count, then the conformant varying array: maximum count 1000, offset 0, actual count 2, the strings.
    let stub = lookup_names_stub(NdrSyntax::Ndr20, &HANDLE, &["a", "b"]).unwrap();
    assert_eq!(&stub[20..36], &[2, 0, 0, 0, 0xE8, 3, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ReturnedUstringArray {
            count: 2,
            element: Some(vec![RpcUnicodeString::from("Administrator"), RpcUnicodeString(None)]),
        })
        .unwrap();
        e.write_value(&UlongArray {
            count: 2,
            element: Some(vec![sid_type::USER, sid_type::UNKNOWN]),
        })
        .unwrap();
        e.write_value(&status::SOME_NOT_MAPPED).unwrap();
        let (found, st) = lookup_ids_response(syntax, &e.into_inner(), &[500, 12345]).unwrap();
        assert_eq!(st, status::SOME_NOT_MAPPED);
        assert_eq!((found[0].rid, found[0].name.as_str()), (500, "Administrator"));
        assert_eq!(found[1].sid_type, sid_type::UNKNOWN);

        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(GetGroupsBuffer {
            membership_count: 1,
            groups: Some(vec![GroupMembership {
                relative_id: 513,
                attributes: 7,
            }]),
        }))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (groups, _) = get_groups_for_user_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(groups[0].relative_id, 513);
    }
}

#[test]
fn members() {
    use ironmsrpc_ndr::{NdrEncoder, RpcSid};

    use crate::{GetMembersBuffer, SidArray, get_members_in_alias_response, get_members_in_group_response};

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(GetMembersBuffer {
            member_count: 2,
            members: Some(vec![500, 1104]),
            attributes: Some(vec![7, 7]),
        }))
        .unwrap();
        e.write_value(&0u32).unwrap();
        let (members, status) = get_members_in_group_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert_eq!((members[1].relative_id, members[1].attributes), (1104, 7));

        let sids = [RpcSid::new(5, vec![21, 1, 2, 3, 500]), RpcSid::new(5, vec![11])];
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&SidArray::new(&sids)).unwrap();
        e.write_value(&0u32).unwrap();
        let (members, _) = get_members_in_alias_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(members, sids);
    }
}

#[test]
fn user_all_information() {
    use crate::{
        OldLargeInteger, UserAllInformation, UserInfoBuffer, query_information_user2_response, user_account_control,
    };

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let information = UserAllInformation {
            password_last_set: OldLargeInteger {
                low_part: 0x8000_0000,
                high_part: 0x01DA_0000,
            },
            user_name: RpcUnicodeString(Some(String::from("Administrator"))),
            user_id: 500,
            primary_group_id: 513,
            user_account_control: user_account_control::NORMAL_ACCOUNT,
            logon_count: 42,
            nt_password_present: 1,
            ..UserAllInformation::default()
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(UserInfoBuffer::All(information.clone()))).unwrap();
        e.write_value(&0u32).unwrap();
        let (decoded, status) = query_information_user2_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        let decoded = decoded.unwrap();
        assert_eq!(decoded, information);
        assert_eq!(decoded.password_last_set.get(), 0x01DA_0000_8000_0000);
    }
}

#[test]
fn domain_information() {
    use crate::{
        DomainInfoBuffer, DomainLockoutInformation, DomainPasswordInformation, OldLargeInteger,
        query_information_domain2_response,
    };

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        for info in [
            DomainInfoBuffer::Password(DomainPasswordInformation {
                min_password_length: 7,
                password_history_length: 24,
                password_properties: 1,
                max_password_age: OldLargeInteger {
                    low_part: 0,
                    high_part: -1,
                },
                ..DomainPasswordInformation::default()
            }),
            DomainInfoBuffer::Lockout(DomainLockoutInformation {
                lockout_duration: -18_000_000_000,
                lockout_observation_window: -18_000_000_000,
                lockout_threshold: 5,
            }),
        ] {
            let mut e = NdrEncoder::new(syntax);
            e.write_value(&Some(info.clone())).unwrap();
            e.write_value(&0u32).unwrap();
            let (decoded, status) = query_information_domain2_response(syntax, &e.into_inner()).unwrap();
            assert_eq!((decoded, status), (Some(info), 0));
        }
    }
}

#[test]
fn group_and_alias_information() {
    use ironmsrpc_ndr::RpcUnicodeString;

    use crate::{
        AliasGeneralInformation, AliasInfoBuffer, GroupGeneralInformation, GroupInfoBuffer,
        query_information_alias_response, query_information_group_response,
    };

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let group = GroupInfoBuffer::General(GroupGeneralInformation {
            name: RpcUnicodeString::from("Domain Users"),
            attributes: 7,
            member_count: 12,
            admin_comment: RpcUnicodeString::from("All domain users"),
        });
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(group.clone())).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            query_information_group_response(syntax, &e.into_inner()).unwrap(),
            (Some(group), 0)
        );

        let alias = AliasInfoBuffer::General(AliasGeneralInformation {
            name: RpcUnicodeString::from("Administrators"),
            member_count: 3,
            admin_comment: RpcUnicodeString(None),
        });
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(alias.clone())).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            query_information_alias_response(syntax, &e.into_inner()).unwrap(),
            (Some(alias), 0)
        );
    }
}

#[test]
fn set_user_information() {
    use crate::{UserInfoUpdate, set_information_user2_stub};

    let user = ContextHandle::default();
    // The class, then the union's discriminant (both 16-bit enums), then the bits, aligned to 4.
    let stub = set_information_user2_stub(NdrSyntax::Ndr20, &user, &UserInfoUpdate::Control(0x211)).unwrap();
    assert_eq!(&stub[20..], &[16, 0, 16, 0, 0x11, 2, 0, 0]);
    let stub = set_information_user2_stub(NdrSyntax::Ndr20, &user, &UserInfoUpdate::AdminComment("x".into())).unwrap();
    assert_eq!(&stub[20..24], &[13, 0, 13, 0]);
}

#[test]
fn set_alias_information() {
    use crate::{AliasInfoUpdate, set_information_alias_stub};

    let alias = ContextHandle::default();
    let stub =
        set_information_alias_stub(NdrSyntax::Ndr20, &alias, &AliasInfoUpdate::AdminComment("x".into())).unwrap();
    // The class, then the union's discriminant: AliasAdminCommentInformation (3).
    assert_eq!(&stub[20..24], &[3, 0, 3, 0]);
    let stub = set_information_alias_stub(NdrSyntax::Ndr20, &alias, &AliasInfoUpdate::Name("x".into())).unwrap();
    assert_eq!(&stub[20..24], &[2, 0, 2, 0]);
}

#[test]
fn group_member_requests() {
    use crate::{add_member_to_group_stub, remove_member_from_group_stub, se_group};

    let group = ContextHandle::default();
    let stub =
        add_member_to_group_stub(NdrSyntax::Ndr20, &group, 1105, se_group::MANDATORY | se_group::ENABLED).unwrap();
    assert_eq!(&stub[20..], &[0x51, 4, 0, 0, 5, 0, 0, 0]);
    let stub = remove_member_from_group_stub(NdrSyntax::Ndr20, &group, 1105).unwrap();
    assert_eq!(&stub[20..], &[0x51, 4, 0, 0]);
}

#[test]
fn read_only_opnums() {
    use crate::*;
    // What this crate's reading methods call is allowed; what its writing methods call is not.
    for opnum in [
        OPNUM_CONNECT,
        OPNUM_CLOSE_HANDLE,
        OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER,
        OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER,
        OPNUM_OPEN_DOMAIN,
        OPNUM_ENUMERATE_GROUPS_IN_DOMAIN,
        OPNUM_ENUMERATE_USERS_IN_DOMAIN,
        OPNUM_ENUMERATE_ALIASES_IN_DOMAIN,
        OPNUM_LOOKUP_NAMES_IN_DOMAIN,
        OPNUM_LOOKUP_IDS_IN_DOMAIN,
        OPNUM_OPEN_USER,
        OPNUM_GET_GROUPS_FOR_USER,
        OPNUM_GET_ALIAS_MEMBERSHIP,
        OPNUM_OPEN_GROUP,
        OPNUM_GET_MEMBERS_IN_GROUP,
        OPNUM_OPEN_ALIAS,
        OPNUM_GET_MEMBERS_IN_ALIAS,
        OPNUM_QUERY_INFORMATION_USER2,
        OPNUM_QUERY_INFORMATION_DOMAIN2,
        OPNUM_QUERY_INFORMATION_GROUP,
        OPNUM_QUERY_INFORMATION_ALIAS,
        OPNUM_QUERY_DISPLAY_INFORMATION3,
        OPNUM_GET_DOMAIN_PASSWORD_INFORMATION,
    ] {
        assert!(READ_ONLY_OPNUMS.contains(&opnum), "{opnum}");
    }
    for opnum in [
        OPNUM_CREATE_USER2_IN_DOMAIN,
        OPNUM_DELETE_USER,
        OPNUM_CREATE_ALIAS_IN_DOMAIN,
        OPNUM_DELETE_ALIAS,
        OPNUM_ADD_MEMBER_TO_ALIAS,
        OPNUM_REMOVE_MEMBER_FROM_ALIAS,
        OPNUM_SET_INFORMATION_USER2,
        OPNUM_SET_INFORMATION_ALIAS,
        OPNUM_CREATE_GROUP_IN_DOMAIN,
        OPNUM_ADD_MEMBER_TO_GROUP,
        OPNUM_DELETE_GROUP,
        OPNUM_REMOVE_MEMBER_FROM_GROUP,
        // The password changes, SamrSetSecurityObject, SamrValidatePassword.
        38,
        54,
        55,
        73,
        66,
        2,
        67,
    ] {
        assert!(!READ_ONLY_OPNUMS.contains(&opnum), "{opnum}");
    }
}

#[test]
fn encrypted_passwords() {
    const KEY: [u8; 16] = [7; 16];
    for password in ["", "p", "P\u{e9}\u{1f600}!", &"x".repeat(256)] {
        let encrypted = EncryptedPassword::encrypt(password, &KEY).unwrap();
        // 514 bytes and their padding, whatever the password.
        assert_eq!(encrypted.cipher_size, 528);
        assert_eq!(encrypted.cipher.as_ref().unwrap().len(), 528);
        assert_eq!(encrypted.decrypt(&KEY).as_deref(), Some(password));
        assert_eq!(encrypted.decrypt(&[8; 16]), None);
        let mut altered = encrypted.clone();
        altered.salt[0] ^= 1;
        assert_eq!(altered.decrypt(&KEY), None);
        assert_ne!(encrypted, EncryptedPassword::encrypt(password, &KEY).unwrap());
    }
    EncryptedPassword::encrypt(&"x".repeat(257), &KEY).unwrap_err();
}

#[test]
fn password_layout() {
    let update = UserInfoUpdate::Password(UserPassword {
        password: EncryptedPassword {
            auth_data: [0xAA; 64],
            salt: [0xBB; 16],
            cipher_size: 4,
            cipher: Some(vec![1, 2, 3, 4]),
            pbkdf2_iterations: 0,
        },
        password_expired: true,
    });
    let stub = set_information_user2_stub(NdrSyntax::Ndr20, &HANDLE, &update).unwrap();
    // The class twice, as the parameter and as the discriminant, then the structure at a multiple of 8.
    assert_eq!(&stub[20..24], &[31, 0, 31, 0]);
    assert_eq!(&stub[24..88], &[0xAA; 64]);
    assert_eq!(&stub[88..104], &[0xBB; 16]);
    assert_eq!(&stub[104..108], &[4, 0, 0, 0]);
    assert_ne!(&stub[108..112], &[0; 4]);
    assert_eq!(&stub[112..121], &[0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(&stub[124..], &[4, 0, 0, 0, 1, 2, 3, 4]);
}

/// The bytes are worked out from the IDL of [MS-SAMR] 6.
#[test]
fn display_requests() {
    use crate::{OPNUM_QUERY_DISPLAY_INFORMATION3, display_information_class, query_display_information3_stub};

    assert_eq!(OPNUM_QUERY_DISPLAY_INFORMATION3, 51);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let class = display_information_class::GROUP;
        let stub = query_display_information3_stub(syntax, &HANDLE, class, 7, 1000, 0x1_0000).unwrap();
        // The handle, then the class: 2 bytes and padding in NDR20, 4 bytes in NDR64.
        #[rustfmt::skip]
        assert_eq!(stub, [
            0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 4, 4, 4, 4, 4, 4, 4,
            3, 0, 0, 0, 7, 0, 0, 0, 0xE8, 3, 0, 0, 0, 0, 1, 0,
        ]);
    }
}

#[test]
fn display_responses() {
    use crate::{
        DisplayGroup, DisplayGroupBuffer, DisplayInfoBuffer, DisplayInformationResponse, DisplayUser,
        DisplayUserBuffer, user_account_control,
    };

    fn check(syntax: NdrSyntax, buffer: &DisplayInfoBuffer, expected: &[u8]) {
        let response = DisplayInformationResponse {
            total_available: 9,
            total_returned: 8,
            buffer: buffer.clone(),
            status: status::MORE_ENTRIES,
        };
        assert_eq!(response.to_stub(syntax).unwrap(), expected);
        assert_eq!(
            DisplayInformationResponse::from_stub(syntax, expected).unwrap(),
            response
        );
        // Cut short, it is malformed; with a wrong byte, it is something else or malformed.
        for i in 0..expected.len() {
            assert!(DisplayInformationResponse::from_stub(syntax, &expected[..i]).is_err());
            for value in [0, 1, 0x7F, 0x80, 0xFF] {
                let mut changed = expected.to_vec();
                changed[i] = value;
                let _ = DisplayInformationResponse::from_stub(syntax, &changed);
            }
        }
    }

    // Both totals, the class, the count, a referent, the maximum count, then the structures: the index, the RID, the
    // account control or the attributes, and the strings (Length, MaximumLength, referent), whose characters follow.
    let users = DisplayInfoBuffer::Users(DisplayUserBuffer {
        entries_read: 1,
        buffer: Some(vec![DisplayUser {
            index: 1,
            rid: 500,
            account_control: user_account_control::NORMAL_ACCOUNT | user_account_control::ACCOUNT_DISABLED,
            name: RpcUnicodeString::from("a"),
            admin_comment: RpcUnicodeString::from("bc"),
            full_name: RpcUnicodeString(None),
        }]),
    });
    #[rustfmt::skip]
    check(NdrSyntax::Ndr20, &users, &[
        9, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0,
        1, 0, 0, 0, 0xF4, 1, 0, 0, 0x11, 0, 0, 0,
        2, 0, 2, 0, 4, 0, 2, 0, 4, 0, 4, 0, 8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, b'a', 0, 0, 0,
        2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'b', 0, b'c', 0,
        5, 1, 0, 0,
    ]);
    #[rustfmt::skip]
    check(NdrSyntax::Ndr64, &users, &[
        9, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0xF4, 1, 0, 0, 0x11, 0, 0, 0, 0, 0, 0, 0,
        2, 0, 2, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0,
        4, 0, 4, 0, 0, 0, 0, 0, 8, 0, 2, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, b'a', 0,
        0, 0, 0, 0, 0, 0,
        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, b'b', 0, b'c', 0,
        5, 1, 0, 0,
    ]);

    let groups = DisplayInfoBuffer::Groups(DisplayGroupBuffer {
        entries_read: 1,
        buffer: Some(vec![DisplayGroup {
            index: 2,
            rid: 513,
            attributes: 7,
            name: RpcUnicodeString::from("a"),
            admin_comment: RpcUnicodeString(None),
        }]),
    });
    #[rustfmt::skip]
    check(NdrSyntax::Ndr20, &groups, &[
        9, 0, 0, 0, 8, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0,
        2, 0, 0, 0, 1, 2, 0, 0, 7, 0, 0, 0, 2, 0, 2, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, b'a', 0, 0, 0,
        5, 1, 0, 0,
    ]);

    // The other classes are not described.
    let mut other = [0; 24];
    other[8] = 2;
    assert!(DisplayInformationResponse::from_stub(NdrSyntax::Ndr20, &other).is_err());
}

#[cfg(feature = "tokio")]
#[test]
fn sids_in_text() {
    for (text, expected) in [
        ("S-1-5-32-544", Some("S-1-5-32-544")),
        ("s-1-0x5-18", Some("S-1-5-18")),
        ("S-1-5", None),
        ("S-2-5-18", None),
        ("S-1-5-4294967296", None),
        ("S-1-281474976710656-1", None),
        ("S-1-5--1", None),
        ("S-1-5- 18", None),
        ("S-1-5-+18", None),
        ("S-1-0x+5-18", None),
        ("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", None),
        ("alice", None),
        ("", None),
    ] {
        let sid = crate::search::parse_sid(text).map(|sid| sid.to_string());
        assert_eq!(sid.as_deref(), expected, "{text}");
    }
}
