//! The stubs of the samr methods this crate implements ([MS-SAMR] 3.1.5).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, RpcSid, RpcUnicodeString,
    WideString, ndr_struct, ndr_union,
};
use ironmsrpc_pdu::SyntaxId;

use crate::old_password::LegacyEncryptedPassword;
use crate::password::{EncryptedPassword, UserPassword};

/// `samr` v1.0.
pub const SAMR: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1234_5778,
        0x1234,
        0xABCD,
        [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAC],
    ),
    1,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "samr";

pub const OPNUM_CONNECT: u16 = 0;
pub const OPNUM_CLOSE_HANDLE: u16 = 1;
pub const OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER: u16 = 5;
pub const OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER: u16 = 6;
pub const OPNUM_OPEN_DOMAIN: u16 = 7;
pub const OPNUM_ENUMERATE_GROUPS_IN_DOMAIN: u16 = 11;
pub const OPNUM_ENUMERATE_USERS_IN_DOMAIN: u16 = 13;
pub const OPNUM_ENUMERATE_ALIASES_IN_DOMAIN: u16 = 15;
pub const OPNUM_LOOKUP_NAMES_IN_DOMAIN: u16 = 17;
pub const OPNUM_LOOKUP_IDS_IN_DOMAIN: u16 = 18;
pub const OPNUM_OPEN_USER: u16 = 34;
pub const OPNUM_GET_GROUPS_FOR_USER: u16 = 39;
pub const OPNUM_GET_ALIAS_MEMBERSHIP: u16 = 16;
pub const OPNUM_OPEN_GROUP: u16 = 19;
pub const OPNUM_GET_MEMBERS_IN_GROUP: u16 = 25;
pub const OPNUM_OPEN_ALIAS: u16 = 27;
pub const OPNUM_GET_MEMBERS_IN_ALIAS: u16 = 33;
pub const OPNUM_QUERY_INFORMATION_USER2: u16 = 47;
pub const OPNUM_QUERY_INFORMATION_DOMAIN2: u16 = 46;
pub const OPNUM_QUERY_INFORMATION_GROUP: u16 = 20;
pub const OPNUM_QUERY_INFORMATION_ALIAS: u16 = 28;
pub const OPNUM_CREATE_USER2_IN_DOMAIN: u16 = 50;
pub const OPNUM_DELETE_USER: u16 = 35;
pub const OPNUM_CREATE_ALIAS_IN_DOMAIN: u16 = 14;
pub const OPNUM_DELETE_ALIAS: u16 = 30;
pub const OPNUM_ADD_MEMBER_TO_ALIAS: u16 = 31;
pub const OPNUM_REMOVE_MEMBER_FROM_ALIAS: u16 = 32;
pub const OPNUM_SET_INFORMATION_USER2: u16 = 58;
pub const OPNUM_SET_INFORMATION_ALIAS: u16 = 29;
pub const OPNUM_CREATE_GROUP_IN_DOMAIN: u16 = 10;
pub const OPNUM_ADD_MEMBER_TO_GROUP: u16 = 22;
pub const OPNUM_DELETE_GROUP: u16 = 23;
pub const OPNUM_REMOVE_MEMBER_FROM_GROUP: u16 = 24;
pub const OPNUM_QUERY_DISPLAY_INFORMATION3: u16 = 51;

/// The `samr` methods that only read ([MS-SAMR] 3.1.5): the connects, opens and `SamrCloseHandle`, the
/// enumerations, lookups, queries (`SamrQuerySecurityObject` included) and membership reads, the display
/// information, the password policy reads, `SamrRidToSid`, `SamrValidateComputerAccountReuseAttempt` and
/// `SamrAccountIsDelegatedManagedServiceAccount`. For a gateway's policy (ironmsrpc-proxy's
/// `Policy::allow_operations(SAMR, READ_ONLY_OPNUMS)`).
///
/// Left out: what creates, sets, adds, removes or deletes, every password change (`SamrChangePasswordUser`,
/// `SamrOemChangePasswordUser2`, `SamrUnicodeChangePasswordUser2`, `SamrUnicodeChangePasswordUser4`,
/// `SamrSetDSRMPassword`), and `SamrValidatePassword`, which would let a client test passwords against the
/// policy.
pub const READ_ONLY_OPNUMS: &[u16] = &[
    0,  // SamrConnect
    1,  // SamrCloseHandle
    3,  // SamrQuerySecurityObject
    5,  // SamrLookupDomainInSamServer
    6,  // SamrEnumerateDomainsInSamServer
    7,  // SamrOpenDomain
    8,  // SamrQueryInformationDomain
    11, // SamrEnumerateGroupsInDomain
    13, // SamrEnumerateUsersInDomain
    15, // SamrEnumerateAliasesInDomain
    16, // SamrGetAliasMembership
    17, // SamrLookupNamesInDomain
    18, // SamrLookupIdsInDomain
    19, // SamrOpenGroup
    20, // SamrQueryInformationGroup
    25, // SamrGetMembersInGroup
    27, // SamrOpenAlias
    28, // SamrQueryInformationAlias
    33, // SamrGetMembersInAlias
    34, // SamrOpenUser
    36, // SamrQueryInformationUser
    39, // SamrGetGroupsForUser
    40, // SamrQueryDisplayInformation
    41, // SamrGetDisplayEnumerationIndex
    44, // SamrGetUserDomainPasswordInformation
    46, // SamrQueryInformationDomain2
    47, // SamrQueryInformationUser2
    48, // SamrQueryDisplayInformation2
    49, // SamrGetDisplayEnumerationIndex2
    51, // SamrQueryDisplayInformation3
    56, // SamrGetDomainPasswordInformation
    57, // SamrConnect2
    62, // SamrConnect4
    64, // SamrConnect5
    65, // SamrRidToSid
    74, // SamrValidateComputerAccountReuseAttempt
    77, // SamrAccountIsDelegatedManagedServiceAccount
];

/// Access rights ([MS-SAMR] 2.2.1).
pub mod access {
    pub const SAM_SERVER_CONNECT: u32 = 0x0001;
    pub const SAM_SERVER_ENUMERATE_DOMAINS: u32 = 0x0010;
    pub const SAM_SERVER_LOOKUP_DOMAIN: u32 = 0x0020;
    pub const DOMAIN_READ_OTHER_PARAMETERS: u32 = 0x0004;
    pub const DOMAIN_READ_PASSWORD_PARAMETERS: u32 = 0x0001;
    pub const DOMAIN_LIST_ACCOUNTS: u32 = 0x0100;
    pub const DOMAIN_LOOKUP: u32 = 0x0200;
    pub const USER_READ_GENERAL: u32 = 0x0001;
    pub const USER_LIST_GROUPS: u32 = 0x0100;
    pub const USER_READ_PREFERENCES: u32 = 0x0002;
    pub const USER_READ_LOGON: u32 = 0x0008;
    pub const USER_READ_ACCOUNT: u32 = 0x0010;
    pub const DOMAIN_GET_ALIAS_MEMBERSHIP: u32 = 0x0080;
    pub const GROUP_LIST_MEMBERS: u32 = 0x0010;
    pub const GROUP_READ_INFORMATION: u32 = 0x0001;
    pub const ALIAS_READ_INFORMATION: u32 = 0x0008;
    pub const ALIAS_WRITE_ACCOUNT: u32 = 0x0010;
    pub const DOMAIN_CREATE_GROUP: u32 = 0x0020;
    pub const GROUP_ADD_MEMBER: u32 = 0x0004;
    pub const GROUP_REMOVE_MEMBER: u32 = 0x0008;
    pub const ALIAS_LIST_MEMBERS: u32 = 0x0004;
    pub const DOMAIN_CREATE_USER: u32 = 0x0010;
    pub const DOMAIN_CREATE_ALIAS: u32 = 0x0040;
    pub const ALIAS_ADD_MEMBER: u32 = 0x0001;
    pub const ALIAS_REMOVE_MEMBER: u32 = 0x0002;
    pub const USER_WRITE_PREFERENCES: u32 = 0x0004;
    pub const USER_WRITE_ACCOUNT: u32 = 0x0020;
    pub const USER_FORCE_PASSWORD_CHANGE: u32 = 0x0080;
    pub const DELETE: u32 = 0x0001_0000;
}

/// Well-known RIDs: groups of an account domain, and aliases of the `Builtin` domain (S-1-5-32).
pub mod rid {
    pub const DOMAIN_ADMINS: u32 = 512;
    pub const DOMAIN_USERS: u32 = 513;
    pub const DOMAIN_COMPUTERS: u32 = 515;
    pub const DOMAIN_CONTROLLERS: u32 = 516;
    pub const ALIAS_ADMINS: u32 = 544;
    pub const ALIAS_USERS: u32 = 545;
    pub const ALIAS_GUESTS: u32 = 546;
    pub const ALIAS_REMOTE_DESKTOP_USERS: u32 = 555;
    pub const ALIAS_REMOTE_MANAGEMENT_USERS: u32 = 580;
}

/// `UserAccountControl` filters of `SamrEnumerateUsersInDomain` ([MS-SAMR] 2.2.1.12).
pub mod account {
    /// Every account.
    pub const ALL: u32 = 0;
    pub const NORMAL_ACCOUNT: u32 = 0x0010;
    pub const WORKSTATION_TRUST_ACCOUNT: u32 = 0x0080;
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x0100;
}

/// NTSTATUS values the methods return.
pub mod status {
    pub const SUCCESS: u32 = 0;
    /// More entries follow from the enumeration context.
    pub const MORE_ENTRIES: u32 = 0x0000_0105;
    /// Nothing follows the last account that was read.
    pub const NO_MORE_ENTRIES: u32 = 0x8000_001A;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const NO_SUCH_DOMAIN: u32 = 0xC000_00DF;
    /// Some names or RIDs were not found.
    pub const SOME_NOT_MAPPED: u32 = 0x0000_0107;
    /// None of the names or RIDs were found.
    pub const NONE_MAPPED: u32 = 0xC000_0073;
    pub const USER_EXISTS: u32 = 0xC000_0063;
    /// The old password is another one, or there is no such user.
    pub const WRONG_PASSWORD: u32 = 0xC000_006A;
    /// The new password has characters that it may not have.
    pub const ILL_FORMED_PASSWORD: u32 = 0xC000_006B;
    /// The policy refuses the new password: its length, its characters, one of the last ones, or too soon.
    pub const PASSWORD_RESTRICTION: u32 = 0xC000_006C;
    /// The user may not change the password.
    pub const ACCOUNT_RESTRICTION: u32 = 0xC000_006E;
    pub const ACCOUNT_DISABLED: u32 = 0xC000_0072;
    pub const ACCOUNT_LOCKED_OUT: u32 = 0xC000_0234;
    pub const PWD_TOO_SHORT: u32 = 0xC000_025A;
    pub const PWD_TOO_RECENT: u32 = 0xC000_025B;
    pub const PWD_HISTORY_CONFLICT: u32 = 0xC000_025C;
}

/// `RID_ADMINISTRATOR`: the built-in administrator.
pub const RID_ADMINISTRATOR: u32 = 500;

ndr_struct! {
    /// `SAMPR_RID_ENUMERATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RidEnumeration {
        pub relative_id: u32,
        pub name: RpcUnicodeString,
    }
}

ndr_struct! {
    /// `SAMPR_ENUMERATION_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct EnumerationBuffer {
        pub entries_read: u32,
        pub buffer: Option<Vec<RidEnumeration>>,
    }
}

/// An entry of an enumeration: a RID (users) or 0 (domains), and a name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    pub rid: u32,
    pub name: String,
}

/// `SamrConnect` request.
pub fn connect_stub(syntax: NdrSyntax, desired_access: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// A request whose only parameter is a handle (`SamrCloseHandle`).
pub fn handle_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// The response of a method that returns a handle and an NTSTATUS (`SamrConnect`, `SamrOpenDomain`,
/// `SamrCloseHandle`).
pub fn handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `SamrEnumerateDomainsInSamServer` request.
pub fn enumerate_domains_stub(
    syntax: NdrSyntax,
    server: &ContextHandle,
    context: u32,
    max_length: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(server)?;
    e.write_value(&context)?;
    e.write_value(&max_length)?;
    Ok(e.into_inner())
}

/// `SamrEnumerateUsersInDomain` request.
pub fn enumerate_users_stub(
    syntax: NdrSyntax,
    domain: &ContextHandle,
    context: u32,
    user_account_control: u32,
    max_length: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&context)?;
    e.write_value(&user_account_control)?;
    e.write_value(&max_length)?;
    Ok(e.into_inner())
}

/// The response of an enumeration: the next enumeration context, the entries and the NTSTATUS
/// ([`status::MORE_ENTRIES`] when more follow).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumerationResponse {
    pub context: u32,
    pub entries: Vec<Entry>,
    pub status: u32,
}

impl EnumerationResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let context = d.read_value()?;
        let buffer: Option<EnumerationBuffer> = d.read_value()?;
        let _count: u32 = d.read_value()?;
        let status = d.read_value()?;
        let entries = buffer
            .and_then(|b| b.buffer)
            .unwrap_or_default()
            .into_iter()
            .map(|e| Entry {
                rid: e.relative_id,
                name: e.name.0.unwrap_or_default(),
            })
            .collect();
        Ok(Self {
            context,
            entries,
            status,
        })
    }
}

/// `SamrLookupDomainInSamServer` request.
pub fn lookup_domain_stub(syntax: NdrSyntax, server: &ContextHandle, name: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(server)?;
    e.write_value(&RpcUnicodeString::from(name))?;
    Ok(e.into_inner())
}

/// `SamrLookupDomainInSamServer` response.
pub fn lookup_domain_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<RpcSid>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `SamrOpenDomain` request.
pub fn open_domain_stub(
    syntax: NdrSyntax,
    server: &ContextHandle,
    desired_access: u32,
    domain: &RpcSid,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(server)?;
    e.write_value(&desired_access)?;
    e.write_value(domain)?;
    Ok(e.into_inner())
}

/// `RID_DOMAIN_USERS`: every user's primary group.
pub const RID_DOMAIN_USERS: u32 = 513;

/// `SID_NAME_USE` values of the lookups.
pub mod sid_type {
    pub const USER: u32 = 1;
    pub const GROUP: u32 = 2;
    pub const DOMAIN: u32 = 3;
    pub const ALIAS: u32 = 4;
    pub const WELL_KNOWN_GROUP: u32 = 5;
    pub const UNKNOWN: u32 = 8;
}

/// The most names or RIDs one lookup takes.
pub const MAX_LOOKUP: usize = 1000;

ndr_struct! {
    /// `SAMPR_ULONG_ARRAY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct UlongArray {
        pub count: u32,
        pub element: Option<Vec<u32>>,
    }
}

ndr_struct! {
    /// `SAMPR_RETURNED_USTRING_ARRAY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReturnedUstringArray {
        pub count: u32,
        pub element: Option<Vec<RpcUnicodeString>>,
    }
}

ndr_struct! {
    /// `GROUP_MEMBERSHIP`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct GroupMembership {
        pub relative_id: u32,
        pub attributes: u32,
    }
}

ndr_struct! {
    /// `SAMPR_GET_GROUPS_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct GetGroupsBuffer {
        pub membership_count: u32,
        pub groups: Option<Vec<GroupMembership>>,
    }
}

/// An account found by a lookup: its RID or name, and a [`sid_type`] ([`sid_type::UNKNOWN`] if not found).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LookedUp {
    pub rid: u32,
    pub name: String,
    pub sid_type: u32,
}

/// The request of an enumeration of a domain's groups or aliases: the same parameters as
/// [`enumerate_domains_stub`].
pub fn enumerate_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    context: u32,
    max_length: u32,
) -> EncodeResult<Vec<u8>> {
    enumerate_domains_stub(syntax, handle, context, max_length)
}

fn lookup_count(n: usize) -> u32 {
    u32::try_from(n.min(MAX_LOOKUP)).unwrap_or(0)
}

/// `SamrLookupNamesInDomain` request (at most [`MAX_LOOKUP`] names).
pub fn lookup_names_stub(syntax: NdrSyntax, domain: &ContextHandle, names: &[&str]) -> EncodeResult<Vec<u8>> {
    let names: Vec<RpcUnicodeString> = names
        .iter()
        .take(MAX_LOOKUP)
        .map(|&n| RpcUnicodeString::from(n))
        .collect();
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&lookup_count(names.len()))?;
    e.write_value(&ConformantVaryingArray {
        max_count: MAX_LOOKUP,
        offset: 0,
        items: names,
    })?;
    Ok(e.into_inner())
}

/// `SamrLookupNamesInDomain` response: a RID and type for each name, in order, and the NTSTATUS.
pub fn lookup_names_response(syntax: NdrSyntax, stub: &[u8], names: &[&str]) -> DecodeResult<(Vec<LookedUp>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let rids: UlongArray = d.read_value()?;
    let uses: UlongArray = d.read_value()?;
    let status = d.read_value()?;
    // A server that finds none may return empty arrays.
    let found = rids.element.unwrap_or_default().into_iter();
    let mut found = found.zip(uses.element.unwrap_or_default());
    let found = names
        .iter()
        .map(|&name| {
            let (rid, sid_type) = found.next().unwrap_or((0, sid_type::UNKNOWN));
            LookedUp {
                rid,
                name: name.to_owned(),
                sid_type,
            }
        })
        .collect();
    Ok((found, status))
}

/// `SamrLookupIdsInDomain` request (at most [`MAX_LOOKUP`] RIDs).
pub fn lookup_ids_stub(syntax: NdrSyntax, domain: &ContextHandle, rids: &[u32]) -> EncodeResult<Vec<u8>> {
    let rids: Vec<u32> = rids.iter().take(MAX_LOOKUP).copied().collect();
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&lookup_count(rids.len()))?;
    e.write_value(&ConformantVaryingArray {
        max_count: MAX_LOOKUP,
        offset: 0,
        items: rids,
    })?;
    Ok(e.into_inner())
}

/// `SamrLookupIdsInDomain` response: a name and type for each RID, in order, and the NTSTATUS.
pub fn lookup_ids_response(syntax: NdrSyntax, stub: &[u8], rids: &[u32]) -> DecodeResult<(Vec<LookedUp>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let names: ReturnedUstringArray = d.read_value()?;
    let uses: UlongArray = d.read_value()?;
    let status = d.read_value()?;
    let found = names.element.unwrap_or_default().into_iter();
    let mut found = found.zip(uses.element.unwrap_or_default());
    let found = rids
        .iter()
        .map(|&rid| {
            let (name, sid_type) = found.next().unwrap_or_default();
            LookedUp {
                rid,
                sid_type: if name.0.is_none() && sid_type == 0 {
                    sid_type::UNKNOWN
                } else {
                    sid_type
                },
                name: name.0.unwrap_or_default(),
            }
        })
        .collect();
    Ok((found, status))
}

/// `SamrOpenUser` request.
pub fn open_user_stub(
    syntax: NdrSyntax,
    domain: &ContextHandle,
    desired_access: u32,
    rid: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&desired_access)?;
    e.write_value(&rid)?;
    Ok(e.into_inner())
}

/// `SamrGetGroupsForUser` response: the user's (global) group memberships and the NTSTATUS.
pub fn get_groups_for_user_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<GroupMembership>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Option<GetGroupsBuffer> = d.read_value()?;
    let status = d.read_value()?;
    Ok((buffer.and_then(|b| b.groups).unwrap_or_default(), status))
}

/// `SamrOpenGroup`, `SamrOpenAlias` and `SamrOpenUser` request: the account `rid` of `domain`.
pub fn open_account_stub(
    syntax: NdrSyntax,
    domain: &ContextHandle,
    desired_access: u32,
    rid: u32,
) -> EncodeResult<Vec<u8>> {
    open_user_stub(syntax, domain, desired_access, rid)
}

ndr_struct! {
    /// `SAMPR_GET_MEMBERS_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct GetMembersBuffer {
        pub member_count: u32,
        pub members: Option<Vec<u32>>,
        pub attributes: Option<Vec<u32>>,
    }
}

/// `SamrGetMembersInGroup` response: the members' RIDs with their attributes, and the NTSTATUS.
pub fn get_members_in_group_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<GroupMembership>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Option<GetMembersBuffer> = d.read_value()?;
    let status = d.read_value()?;
    let members = buffer
        .map(|b| {
            let attributes = b.attributes.unwrap_or_default();
            b.members
                .unwrap_or_default()
                .into_iter()
                .enumerate()
                .map(|(i, relative_id)| GroupMembership {
                    relative_id,
                    attributes: attributes.get(i).copied().unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok((members, status))
}

ndr_struct! {
    /// `SAMPR_SID_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SidInformation {
        pub sid: Option<RpcSid>,
    }
}

ndr_struct! {
    /// `SAMPR_PSID_ARRAY` and `SAMPR_PSID_ARRAY_OUT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SidArray {
        pub count: u32,
        pub sids: Option<Vec<SidInformation>>,
    }
}

impl SidArray {
    pub fn new(sids: &[RpcSid]) -> Self {
        Self {
            count: u32::try_from(sids.len()).unwrap_or(u32::MAX),
            sids: Some(sids.iter().map(|s| SidInformation { sid: Some(s.clone()) }).collect()),
        }
    }

    pub fn into_sids(self) -> Vec<RpcSid> {
        self.sids
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| s.sid)
            .collect()
    }
}

/// `SamrGetMembersInAlias` response: the members' SIDs (from any domain) and the NTSTATUS.
pub fn get_members_in_alias_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<RpcSid>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let members: SidArray = d.read_value()?;
    Ok((members.into_sids(), d.read_value()?))
}

/// `SamrGetAliasMembership` request: the aliases of `domain` that hold any of `sids`, directly.
pub fn get_alias_membership_stub(syntax: NdrSyntax, domain: &ContextHandle, sids: &[RpcSid]) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&SidArray::new(sids))?;
    Ok(e.into_inner())
}

/// `SamrGetAliasMembership` response: the RIDs of the aliases and the NTSTATUS.
pub fn get_alias_membership_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<u32>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let membership: UlongArray = d.read_value()?;
    Ok((membership.element.unwrap_or_default(), d.read_value()?))
}

/// `USER_ACCOUNT_CONTROL` bits of `UserAccountControl` in SAM ([MS-SAMR] 2.2.1.12), not the LDAP ones.
pub mod user_account_control {
    pub const ACCOUNT_DISABLED: u32 = 0x0000_0001;
    pub const HOME_DIRECTORY_REQUIRED: u32 = 0x0000_0002;
    pub const PASSWORD_NOT_REQUIRED: u32 = 0x0000_0004;
    pub const TEMP_DUPLICATE_ACCOUNT: u32 = 0x0000_0008;
    pub const NORMAL_ACCOUNT: u32 = 0x0000_0010;
    pub const MNS_LOGON_ACCOUNT: u32 = 0x0000_0020;
    pub const INTERDOMAIN_TRUST_ACCOUNT: u32 = 0x0000_0040;
    pub const WORKSTATION_TRUST_ACCOUNT: u32 = 0x0000_0080;
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x0000_0100;
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x0000_0200;
    pub const ACCOUNT_AUTO_LOCKED: u32 = 0x0000_0400;
    pub const ENCRYPTED_TEXT_PASSWORD_ALLOWED: u32 = 0x0000_0800;
    pub const SMARTCARD_REQUIRED: u32 = 0x0000_1000;
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x0000_2000;
    pub const NOT_DELEGATED: u32 = 0x0000_4000;
    pub const USE_DES_KEY_ONLY: u32 = 0x0000_8000;
    pub const DONT_REQUIRE_PREAUTH: u32 = 0x0001_0000;
    pub const PASSWORD_EXPIRED: u32 = 0x0002_0000;
    pub const TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION: u32 = 0x0004_0000;
}

/// `USER_INFORMATION_CLASS` values.
pub mod user_information_class {
    pub const ALL: u16 = 21;
}

ndr_struct! {
    /// `OLD_LARGE_INTEGER`: a FILETIME split in two 32-bit halves (so aligned to 4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct OldLargeInteger {
        pub low_part: u32,
        pub high_part: i32,
    }
}

impl OldLargeInteger {
    /// The value: 100 ns since 1601-01-01 UTC for times, 0 for never, `i64::MAX` for never expires.
    pub fn get(self) -> i64 {
        (i64::from(self.high_part) << 32) | i64::from(self.low_part)
    }
}

ndr_struct! {
    /// `RPC_SHORT_BLOB`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RpcShortBlob {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: Option<ConformantVaryingArray<u16>>,
    }
}

ndr_struct! {
    /// `SAMPR_SR_SECURITY_DESCRIPTOR`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SrSecurityDescriptor {
        pub length: u32,
        pub security_descriptor: Option<Vec<u8>>,
    }
}

ndr_struct! {
    /// `SAMPR_LOGON_HOURS`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct LogonHours {
        pub units_per_week: u16,
        pub logon_hours: Option<ConformantVaryingArray<u8>>,
    }
}

ndr_struct! {
    /// `SAMPR_USER_ALL_INFORMATION`. Fields the caller may not read are zero; `which_fields` says which are set.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct UserAllInformation {
        pub last_logon: OldLargeInteger,
        pub last_logoff: OldLargeInteger,
        pub password_last_set: OldLargeInteger,
        pub account_expires: OldLargeInteger,
        pub password_can_change: OldLargeInteger,
        pub password_must_change: OldLargeInteger,
        pub user_name: RpcUnicodeString,
        pub full_name: RpcUnicodeString,
        pub home_directory: RpcUnicodeString,
        pub home_directory_drive: RpcUnicodeString,
        pub script_path: RpcUnicodeString,
        pub profile_path: RpcUnicodeString,
        pub admin_comment: RpcUnicodeString,
        pub work_stations: RpcUnicodeString,
        pub user_comment: RpcUnicodeString,
        pub parameters: RpcUnicodeString,
        pub lm_owf_password: RpcShortBlob,
        pub nt_owf_password: RpcShortBlob,
        pub private_data: RpcUnicodeString,
        pub security_descriptor: SrSecurityDescriptor,
        pub user_id: u32,
        pub primary_group_id: u32,
        /// [`user_account_control`] bits.
        pub user_account_control: u32,
        pub which_fields: u32,
        pub logon_hours: LogonHours,
        pub bad_password_count: u16,
        pub logon_count: u16,
        pub country_code: u16,
        pub code_page: u16,
        pub lm_password_present: u8,
        pub nt_password_present: u8,
        pub password_expired: u8,
        pub private_data_sensitive: u8,
    }
}

ndr_union! {
    /// The arm of `SAMPR_USER_INFO_BUFFER` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum UserInfoBuffer: NdrEnum {
        21 => All(UserAllInformation),
    }
}

impl Default for UserInfoBuffer {
    fn default() -> Self {
        Self::All(UserAllInformation::default())
    }
}

/// `SamrQueryInformationUser2` request at `UserAllInformation`.
pub fn query_information_user2_stub(syntax: NdrSyntax, user: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(user)?;
    e.write_value(&NdrEnum(user_information_class::ALL))?;
    Ok(e.into_inner())
}

/// `SamrQueryInformationUser2` response: the information and the NTSTATUS.
pub fn query_information_user2_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<UserAllInformation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: Option<UserInfoBuffer> = d.read_value()?;
    let status = d.read_value()?;
    Ok((buffer.map(|UserInfoBuffer::All(all)| all), status))
}

/// `DOMAIN_INFORMATION_CLASS` values this crate decodes.
pub mod domain_information_class {
    pub const PASSWORD: u16 = 1;
    pub const GENERAL: u16 = 2;
    pub const LOCKOUT: u16 = 12;
}

/// `PasswordProperties` bits.
pub mod password_properties {
    pub const COMPLEX: u32 = 0x0000_0001;
    pub const NO_ANON_CHANGE: u32 = 0x0000_0002;
    pub const NO_CLEAR_CHANGE: u32 = 0x0000_0004;
    pub const LOCKOUT_ADMINS: u32 = 0x0000_0008;
    pub const STORE_CLEARTEXT: u32 = 0x0000_0010;
    pub const REFUSE_PASSWORD_CHANGE: u32 = 0x0000_0020;
}

ndr_struct! {
    /// `DOMAIN_PASSWORD_INFORMATION`. Ages are negative intervals in 100 ns units (`i64::MIN` for never).
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DomainPasswordInformation {
        pub min_password_length: u16,
        pub password_history_length: u16,
        /// [`password_properties`] bits.
        pub password_properties: u32,
        pub max_password_age: OldLargeInteger,
        pub min_password_age: OldLargeInteger,
    }
}

ndr_struct! {
    /// `SAMPR_DOMAIN_GENERAL_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DomainGeneralInformation {
        pub force_logoff: OldLargeInteger,
        pub oem_information: RpcUnicodeString,
        pub domain_name: RpcUnicodeString,
        pub replica_source_node_name: RpcUnicodeString,
        pub domain_modified_count: OldLargeInteger,
        pub domain_server_state: u32,
        pub domain_server_role: u32,
        pub uas_compatibility_required: u8,
        pub user_count: u32,
        pub group_count: u32,
        pub alias_count: u32,
    }
}

ndr_struct! {
    /// `SAMPR_DOMAIN_LOCKOUT_INFORMATION`. Times are negative intervals in 100 ns units.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DomainLockoutInformation {
        pub lockout_duration: i64,
        pub lockout_observation_window: i64,
        /// 0: accounts never lock out.
        pub lockout_threshold: u16,
    }
}

ndr_union! {
    /// The arms of `SAMPR_DOMAIN_INFO_BUFFER` this crate decodes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DomainInfoBuffer: NdrEnum {
        1 => Password(DomainPasswordInformation),
        2 => General(DomainGeneralInformation),
        12 => Lockout(DomainLockoutInformation),
    }
}

impl Default for DomainInfoBuffer {
    fn default() -> Self {
        Self::Password(DomainPasswordInformation::default())
    }
}

/// `SamrQueryInformationDomain2` request for a [`domain_information_class`].
pub fn query_information_domain2_stub(syntax: NdrSyntax, domain: &ContextHandle, class: u16) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&NdrEnum(class))?;
    Ok(e.into_inner())
}

/// `SamrQueryInformationDomain2` response: the information and the NTSTATUS.
pub fn query_information_domain2_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<DomainInfoBuffer>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `SAMPR_GROUP_GENERAL_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct GroupGeneralInformation {
        pub name: RpcUnicodeString,
        /// `SE_GROUP_*` attributes.
        pub attributes: u32,
        pub member_count: u32,
        pub admin_comment: RpcUnicodeString,
    }
}

ndr_union! {
    /// The arm of `SAMPR_GROUP_INFO_BUFFER` this crate decodes (`GroupGeneralInformation`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GroupInfoBuffer: NdrEnum {
        1 => General(GroupGeneralInformation),
    }
}

impl Default for GroupInfoBuffer {
    fn default() -> Self {
        Self::General(GroupGeneralInformation::default())
    }
}

ndr_struct! {
    /// `SAMPR_ALIAS_GENERAL_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AliasGeneralInformation {
        pub name: RpcUnicodeString,
        pub member_count: u32,
        pub admin_comment: RpcUnicodeString,
    }
}

ndr_union! {
    /// The arm of `SAMPR_ALIAS_INFO_BUFFER` this crate decodes (`AliasGeneralInformation`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AliasInfoBuffer: NdrEnum {
        1 => General(AliasGeneralInformation),
    }
}

impl Default for AliasInfoBuffer {
    fn default() -> Self {
        Self::General(AliasGeneralInformation::default())
    }
}

/// `SamrQueryInformationGroup` and `SamrQueryInformationAlias` request at the general information class.
pub fn query_general_information_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&NdrEnum(1))?;
    Ok(e.into_inner())
}

/// `SamrQueryInformationGroup` response: the information and the NTSTATUS.
pub fn query_information_group_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<GroupInfoBuffer>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `SamrQueryInformationAlias` response: the information and the NTSTATUS.
pub fn query_information_alias_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<AliasInfoBuffer>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `SamrCreateUser2InDomain` request: `account_type` is one of the [`user_account_control`] account types
/// (`NORMAL_ACCOUNT`, `WORKSTATION_TRUST_ACCOUNT`, ...).
pub fn create_user2_stub(
    syntax: NdrSyntax,
    domain: &ContextHandle,
    name: &str,
    account_type: u32,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&RpcUnicodeString::from(name))?;
    e.write_value(&account_type)?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// `SamrCreateUser2InDomain` response: the user's handle, the access granted, its RID and the NTSTATUS.
pub fn create_user2_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?, d.read_value()?))
}

/// `SamrCreateAliasInDomain` and `SamrCreateGroupInDomain` request.
pub fn create_alias_stub(
    syntax: NdrSyntax,
    domain: &ContextHandle,
    name: &str,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&RpcUnicodeString::from(name))?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// `SamrCreateAliasInDomain` and `SamrCreateGroupInDomain` response: the new handle, the RID and the NTSTATUS.
pub fn create_alias_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// `SamrAddMemberToGroup` request: the member's RID and its [`se_group`] attributes.
pub fn add_member_to_group_stub(
    syntax: NdrSyntax,
    group: &ContextHandle,
    member: u32,
    attributes: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(group)?;
    e.write_value(&member)?;
    e.write_value(&attributes)?;
    Ok(e.into_inner())
}

/// `SamrRemoveMemberFromGroup` request.
pub fn remove_member_from_group_stub(syntax: NdrSyntax, group: &ContextHandle, member: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(group)?;
    e.write_value(&member)?;
    Ok(e.into_inner())
}

/// `SE_GROUP_*` attributes of a group membership.
pub mod se_group {
    pub const MANDATORY: u32 = 0x0000_0001;
    pub const ENABLED_BY_DEFAULT: u32 = 0x0000_0002;
    pub const ENABLED: u32 = 0x0000_0004;
}

/// `SamrAddMemberToAlias` and `SamrRemoveMemberFromAlias` request.
pub fn alias_member_stub(syntax: NdrSyntax, alias: &ContextHandle, member: &RpcSid) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(alias)?;
    e.write_value(member)?;
    Ok(e.into_inner())
}

/// The response of a method that returns only an NTSTATUS.
pub fn status_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

ndr_union! {
    /// The arms of `SAMPR_USER_INFO_BUFFER` this crate writes with `SamrSetInformationUser2`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum UserInfoUpdate: NdrEnum {
        /// `UserFullNameInformation`.
        8 => FullName(RpcUnicodeString),
        /// `UserAdminCommentInformation`: the description.
        13 => AdminComment(RpcUnicodeString),
        /// `UserControlInformation`: the [`user_account_control`] bits.
        16 => Control(u32),
        /// `UserInternal7Information`: the password.
        31 => Password(UserPassword),
    }
}

impl Default for UserInfoUpdate {
    fn default() -> Self {
        Self::Control(0)
    }
}

/// `SamrSetInformationUser2` request.
pub fn set_information_user2_stub(
    syntax: NdrSyntax,
    user: &ContextHandle,
    update: &UserInfoUpdate,
) -> EncodeResult<Vec<u8>> {
    let class = match update {
        UserInfoUpdate::FullName(_) => 8,
        UserInfoUpdate::AdminComment(_) => 13,
        UserInfoUpdate::Control(_) => 16,
        UserInfoUpdate::Password(_) => 31,
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(user)?;
    e.write_value(&NdrEnum(class))?;
    e.write_value(update)?;
    Ok(e.into_inner())
}

ndr_union! {
    /// The arms of `SAMPR_ALIAS_INFO_BUFFER` this crate writes with `SamrSetInformationAlias`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AliasInfoUpdate: NdrEnum {
        /// `AliasNameInformation`: renames the alias.
        2 => Name(RpcUnicodeString),
        /// `AliasAdminCommentInformation`: the description.
        3 => AdminComment(RpcUnicodeString),
    }
}

impl Default for AliasInfoUpdate {
    fn default() -> Self {
        Self::AdminComment(RpcUnicodeString::default())
    }
}

/// `SamrSetInformationAlias` request.
pub fn set_information_alias_stub(
    syntax: NdrSyntax,
    alias: &ContextHandle,
    update: &AliasInfoUpdate,
) -> EncodeResult<Vec<u8>> {
    let class = match update {
        AliasInfoUpdate::Name(_) => 2,
        AliasInfoUpdate::AdminComment(_) => 3,
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(alias)?;
    e.write_value(&NdrEnum(class))?;
    e.write_value(update)?;
    Ok(e.into_inner())
}

/// `DOMAIN_DISPLAY_INFORMATION` values this crate decodes.
pub mod display_information_class {
    pub const USER: u16 = 1;
    pub const GROUP: u16 = 3;
}

ndr_struct! {
    /// `SAMPR_DOMAIN_DISPLAY_USER`: what a list of user accounts shows of one.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DisplayUser {
        /// Where the enumeration goes on after this account.
        pub index: u32,
        pub rid: u32,
        /// [`user_account_control`] bits.
        pub account_control: u32,
        pub name: RpcUnicodeString,
        /// The description.
        pub admin_comment: RpcUnicodeString,
        pub full_name: RpcUnicodeString,
    }
}

ndr_struct! {
    /// `SAMPR_DOMAIN_DISPLAY_GROUP`: what a list of (global) groups shows of one.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DisplayGroup {
        /// Where the enumeration goes on after this group.
        pub index: u32,
        pub rid: u32,
        /// [`se_group`] attributes.
        pub attributes: u32,
        pub name: RpcUnicodeString,
        /// The description.
        pub admin_comment: RpcUnicodeString,
    }
}

ndr_struct! {
    /// `SAMPR_DOMAIN_DISPLAY_USER_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DisplayUserBuffer {
        pub entries_read: u32,
        pub buffer: Option<Vec<DisplayUser>>,
    }
}

ndr_struct! {
    /// `SAMPR_DOMAIN_DISPLAY_GROUP_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DisplayGroupBuffer {
        pub entries_read: u32,
        pub buffer: Option<Vec<DisplayGroup>>,
    }
}

ndr_union! {
    /// The arms of `SAMPR_DISPLAY_INFO_BUFFER` this crate decodes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DisplayInfoBuffer: NdrEnum {
        1 => Users(DisplayUserBuffer),
        3 => Groups(DisplayGroupBuffer),
    }
}

impl Default for DisplayInfoBuffer {
    fn default() -> Self {
        Self::Users(DisplayUserBuffer::default())
    }
}

/// `SamrQueryDisplayInformation3` request for a [`display_information_class`]: up to `entry_count` accounts in the
/// order of their names, after the one with that `index` (0 for the first ones).
pub fn query_display_information3_stub(
    syntax: NdrSyntax,
    domain: &ContextHandle,
    class: u16,
    index: u32,
    entry_count: u32,
    max_length: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(domain)?;
    e.write_value(&NdrEnum(class))?;
    e.write_value(&index)?;
    e.write_value(&entry_count)?;
    e.write_value(&max_length)?;
    Ok(e.into_inner())
}

/// The response of `SamrQueryDisplayInformation3`. The server estimates both totals, which are in bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisplayInformationResponse {
    pub total_available: u32,
    pub total_returned: u32,
    pub buffer: DisplayInfoBuffer,
    /// The NTSTATUS: [`status::MORE_ENTRIES`] when others follow.
    pub status: u32,
}

impl DisplayInformationResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            total_available: d.read_value()?,
            total_returned: d.read_value()?,
            buffer: d.read_value()?,
            status: d.read_value()?,
        })
    }

    /// The stub data, for a server.
    pub fn to_stub(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.total_available)?;
        e.write_value(&self.total_returned)?;
        e.write_value(&self.buffer)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }
}

/// `SamrUnicodeChangePasswordUser4`.
pub const OPNUM_UNICODE_CHANGE_PASSWORD_USER4: u16 = 73;
/// `SamrUnicodeChangePasswordUser2`.
pub const OPNUM_UNICODE_CHANGE_PASSWORD_USER2: u16 = 55;
/// `SamrGetDomainPasswordInformation`.
pub const OPNUM_GET_DOMAIN_PASSWORD_INFORMATION: u16 = 56;

/// `SamrUnicodeChangePasswordUser4` request. The response is a [`status_response`].
pub fn change_password4_stub(syntax: NdrSyntax, user: &str, password: &EncryptedPassword) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    // `ServerName`, which the server ignores.
    e.write_value(&None::<RpcUnicodeString>)?;
    e.write_value(&RpcUnicodeString::from(user))?;
    e.write_value(password)?;
    Ok(e.into_inner())
}

/// `SamrUnicodeChangePasswordUser2` request, without a LAN Manager hash. The response is a [`status_response`].
pub fn change_password2_stub(
    syntax: NdrSyntax,
    user: &str,
    password: &LegacyEncryptedPassword,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<RpcUnicodeString>)?;
    e.write_value(&RpcUnicodeString::from(user))?;
    e.write_value(&password.new_password)?;
    e.write_value(&password.old_hash)?;
    // `LmPresent`, and what it is about.
    e.write_value(&0u8)?;
    e.write_value(&None::<[u8; 16]>)?;
    e.write_value(&None::<[u8; 16]>)?;
    Ok(e.into_inner())
}

ndr_struct! {
    /// `USER_DOMAIN_PASSWORD_INFORMATION`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PasswordRules {
        /// In characters.
        pub min_length: u16,
        /// The bits of [`password_properties`].
        pub properties: u32,
    }
}

/// `SamrGetDomainPasswordInformation` request.
pub fn get_password_rules_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<RpcUnicodeString>)?;
    Ok(e.into_inner())
}

/// `SamrGetDomainPasswordInformation` response, with its NTSTATUS.
pub fn get_password_rules_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(PasswordRules, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}
