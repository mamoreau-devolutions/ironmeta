//! The stubs of read-only samr methods ([MS-SAMR] 3.1.5).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, RpcSid, RpcUnicodeString, WideString,
    ndr_struct,
};
use ironmsrpc_pdu::SyntaxId;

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

/// Access rights ([MS-SAMR] 2.2.1).
pub mod access {
    pub const SAM_SERVER_CONNECT: u32 = 0x0001;
    pub const SAM_SERVER_ENUMERATE_DOMAINS: u32 = 0x0010;
    pub const SAM_SERVER_LOOKUP_DOMAIN: u32 = 0x0020;
    pub const DOMAIN_READ_OTHER_PARAMETERS: u32 = 0x0004;
    pub const DOMAIN_LIST_ACCOUNTS: u32 = 0x0100;
    pub const DOMAIN_LOOKUP: u32 = 0x0200;
    pub const USER_READ_GENERAL: u32 = 0x0001;
    pub const USER_LIST_GROUPS: u32 = 0x0100;
    pub const DOMAIN_GET_ALIAS_MEMBERSHIP: u32 = 0x0080;
    pub const GROUP_LIST_MEMBERS: u32 = 0x0010;
    pub const ALIAS_LIST_MEMBERS: u32 = 0x0004;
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
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const NO_SUCH_DOMAIN: u32 = 0xC000_00DF;
    /// Some names or RIDs were not found.
    pub const SOME_NOT_MAPPED: u32 = 0x0000_0107;
    /// None of the names or RIDs were found.
    pub const NONE_MAPPED: u32 = 0xC000_0073;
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
    let found = rids
        .element
        .unwrap_or_default()
        .into_iter()
        .zip(uses.element.unwrap_or_default())
        .zip(names)
        .map(|((rid, sid_type), &name)| LookedUp {
            rid,
            name: name.to_owned(),
            sid_type,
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
    let found = names
        .element
        .unwrap_or_default()
        .into_iter()
        .zip(uses.element.unwrap_or_default())
        .zip(rids)
        .map(|((name, sid_type), &rid)| LookedUp {
            rid,
            name: name.0.unwrap_or_default(),
            sid_type,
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
