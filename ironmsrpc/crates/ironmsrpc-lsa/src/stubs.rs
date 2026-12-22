//! The stubs of the lsarpc methods this crate implements ([MS-LSAT] and [MS-LSAD]).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{
    ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, RpcSid, RpcUnicodeString, WideString, ndr_struct,
    ndr_union,
};
use ironmsrpc_pdu::SyntaxId;

/// `lsarpc` v0.0.
pub const LSARPC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1234_5778,
        0x1234,
        0xABCD,
        [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB],
    ),
    0,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "lsarpc";

pub const OPNUM_CLOSE: u16 = 0;
pub const OPNUM_QUERY_INFORMATION_POLICY: u16 = 7;
pub const OPNUM_LOOKUP_NAMES: u16 = 14;
pub const OPNUM_LOOKUP_SIDS: u16 = 15;
pub const OPNUM_OPEN_POLICY2: u16 = 44;
pub const OPNUM_GET_USER_NAME: u16 = 45;
pub const OPNUM_LOOKUP_SIDS2: u16 = 57;
pub const OPNUM_LOOKUP_NAMES3: u16 = 68;
pub const OPNUM_ENUMERATE_ACCOUNTS_WITH_USER_RIGHT: u16 = 35;
pub const OPNUM_ENUMERATE_ACCOUNT_RIGHTS: u16 = 36;
pub const OPNUM_ENUMERATE_ACCOUNTS: u16 = 11;
pub const OPNUM_ENUMERATE_TRUSTED_DOMAINS_EX: u16 = 50;
pub const OPNUM_ADD_ACCOUNT_RIGHTS: u16 = 37;
pub const OPNUM_REMOVE_ACCOUNT_RIGHTS: u16 = 38;
pub const OPNUM_CREATE_ACCOUNT: u16 = 10;
pub const OPNUM_OPEN_ACCOUNT: u16 = 17;
pub const OPNUM_ENUMERATE_PRIVILEGES_ACCOUNT: u16 = 18;
pub const OPNUM_GET_SYSTEM_ACCESS_ACCOUNT: u16 = 23;
pub const OPNUM_SET_SYSTEM_ACCESS_ACCOUNT: u16 = 24;
pub const OPNUM_LOOKUP_PRIVILEGE_VALUE: u16 = 31;
pub const OPNUM_LOOKUP_PRIVILEGE_NAME: u16 = 32;
pub const OPNUM_DELETE_OBJECT: u16 = 34;

/// `LSA_CLIENT_REVISION_2`: the client understands the `*_EX` translations.
pub const CLIENT_REVISION_2: u32 = 2;

/// Access rights of a policy handle ([MS-LSAD] 2.2.1.1.2).
pub mod access {
    pub const POLICY_VIEW_LOCAL_INFORMATION: u32 = 0x0000_0001;
    pub const POLICY_LOOKUP_NAMES: u32 = 0x0000_0800;
    pub const POLICY_CREATE_ACCOUNT: u32 = 0x0000_0010;
    pub const ACCOUNT_VIEW: u32 = 0x0000_0001;
    pub const ACCOUNT_ADJUST_PRIVILEGES: u32 = 0x0000_0002;
    pub const ACCOUNT_ADJUST_SYSTEM_ACCESS: u32 = 0x0000_0008;
    pub const DELETE: u32 = 0x0001_0000;
}

/// The `POLICY_MODE_*` system access bits of an account object (the logon rights).
pub mod system_access {
    pub const INTERACTIVE: u32 = 0x0000_0001;
    pub const NETWORK: u32 = 0x0000_0002;
    pub const BATCH: u32 = 0x0000_0004;
    pub const SERVICE: u32 = 0x0000_0010;
    pub const DENY_INTERACTIVE: u32 = 0x0000_0040;
    pub const DENY_NETWORK: u32 = 0x0000_0080;
    pub const DENY_BATCH: u32 = 0x0000_0100;
    pub const DENY_SERVICE: u32 = 0x0000_0200;
    pub const REMOTE_INTERACTIVE: u32 = 0x0000_0400;
    pub const DENY_REMOTE_INTERACTIVE: u32 = 0x0000_0800;
}

/// NTSTATUS values the methods return.
pub mod status {
    pub const SUCCESS: u32 = 0;
    /// Some names or SIDs were not translated.
    pub const SOME_NOT_MAPPED: u32 = 0x0000_0107;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    /// None of the names or SIDs were translated.
    pub const NONE_MAPPED: u32 = 0xC000_0073;
    /// No account holds the right; an enumeration is complete.
    pub const NO_MORE_ENTRIES: u32 = 0x8000_001A;
    /// More entries follow from the enumeration context.
    pub const MORE_ENTRIES: u32 = 0x0000_0105;
    pub const OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
    /// The account has no rights of its own.
    pub const OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
    /// The server does not know the right.
    pub const NO_SUCH_PRIVILEGE: u32 = 0xC000_0060;
}

/// `SID_NAME_USE`: what a translated name or SID is.
pub mod sid_type {
    pub const USER: u16 = 1;
    pub const GROUP: u16 = 2;
    pub const DOMAIN: u16 = 3;
    pub const ALIAS: u16 = 4;
    pub const WELL_KNOWN_GROUP: u16 = 5;
    pub const DELETED_ACCOUNT: u16 = 6;
    pub const INVALID: u16 = 7;
    pub const UNKNOWN: u16 = 8;
    pub const COMPUTER: u16 = 9;
    pub const LABEL: u16 = 10;
}

/// `LSAP_LOOKUP_LEVEL`.
pub mod lookup_level {
    /// Local accounts, built-in and well-known SIDs, and the domains the server trusts directly.
    pub const WKSTA: u16 = 1;
    /// A domain controller: also the forest, through the global catalog.
    pub const GC: u16 = 4;
}

/// `POLICY_INFORMATION_CLASS` values this crate decodes.
pub mod information_class {
    pub const PRIMARY_DOMAIN: u16 = 3;
    pub const ACCOUNT_DOMAIN: u16 = 5;
    pub const DNS_DOMAIN: u16 = 12;
}

ndr_struct! {
    /// `LSAPR_OBJECT_ATTRIBUTES`, which the server ignores: every pointer is null.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct ObjectAttributes {
        length: u32,
        root_directory: Option<u8>,
        object_name: Option<u32>,
        attributes: u32,
        security_descriptor: Option<u32>,
        security_quality_of_service: Option<u32>,
    }
}

/// `LsarOpenPolicy2` request.
pub fn open_policy2_stub(syntax: NdrSyntax, desired_access: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&ObjectAttributes::default())?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// A request whose only parameter is a handle (`LsarClose`).
pub fn handle_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// The response of a method that returns a handle and an NTSTATUS (`LsarOpenPolicy2`, `LsarClose`).
pub fn handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `LSAPR_POLICY_ACCOUNT_DOM_INFO` and `LSAPR_POLICY_PRIMARY_DOM_INFO`: a domain's NetBIOS name and SID.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DomainInfo {
        pub name: RpcUnicodeString,
        pub sid: Option<RpcSid>,
    }
}

ndr_struct! {
    /// `LSAPR_POLICY_DNS_DOMAIN_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DnsDomainInfo {
        pub name: RpcUnicodeString,
        pub dns_domain_name: RpcUnicodeString,
        pub dns_forest_name: RpcUnicodeString,
        pub domain_guid: Uuid,
        pub sid: Option<RpcSid>,
    }
}

ndr_union! {
    /// The arms of `LSAPR_POLICY_INFORMATION` this crate decodes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PolicyInformation: NdrEnum {
        3 => PrimaryDomain(DomainInfo),
        5 => AccountDomain(DomainInfo),
        12 => DnsDomain(DnsDomainInfo),
    }
}

impl Default for PolicyInformation {
    fn default() -> Self {
        Self::AccountDomain(DomainInfo::default())
    }
}

/// `LsarQueryInformationPolicy` request.
pub fn query_information_policy_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    information_class: u16,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&NdrEnum(information_class))?;
    Ok(e.into_inner())
}

/// `LsarQueryInformationPolicy` response.
pub fn query_information_policy_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<PolicyInformation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `LSAPR_TRUST_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustInformation {
        pub name: RpcUnicodeString,
        pub sid: Option<RpcSid>,
    }
}

ndr_struct! {
    /// `LSAPR_REFERENCED_DOMAIN_LIST`: the domains the translations point into.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReferencedDomainList {
        pub entries: u32,
        pub domains: Option<Vec<TrustInformation>>,
        pub max_entries: u32,
    }
}

ndr_struct! {
    /// `LSA_TRANSLATED_SID`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedSid {
        pub sid_type: NdrEnum,
        pub relative_id: u32,
        pub domain_index: i32,
    }
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_SIDS`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedSids {
        pub entries: u32,
        pub sids: Option<Vec<TranslatedSid>>,
    }
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_NAME`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedName {
        pub sid_type: NdrEnum,
        pub name: RpcUnicodeString,
        pub domain_index: i32,
    }
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_NAMES`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedNames {
        pub entries: u32,
        pub names: Option<Vec<TranslatedName>>,
    }
}

ndr_struct! {
    /// `LSAPR_SID_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SidInformation {
        sid: Option<RpcSid>,
    }
}

ndr_struct! {
    /// `LSAPR_SID_ENUM_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SidEnumBuffer {
        entries: u32,
        sid_info: Option<Vec<SidInformation>>,
    }
}

/// The result of a lookup for one name or SID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Translation {
    /// A [`sid_type`]: [`sid_type::UNKNOWN`] when the name or SID was not translated.
    pub sid_type: u16,
    /// The account name (without its domain), or the input name for an unknown one.
    pub name: String,
    /// The NetBIOS name of the account's domain.
    pub domain: Option<String>,
    pub sid: Option<RpcSid>,
}

impl Translation {
    pub fn is_mapped(&self) -> bool {
        !matches!(self.sid_type, sid_type::UNKNOWN | sid_type::INVALID)
    }
}

fn domain(domains: &[TrustInformation], index: i32) -> Option<&TrustInformation> {
    usize::try_from(index).ok().and_then(|i| domains.get(i))
}

fn domains(list: Option<ReferencedDomainList>) -> Vec<TrustInformation> {
    list.and_then(|l| l.domains).unwrap_or_default()
}

/// `LsarLookupNames` request.
pub fn lookup_names_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    names: &[&str],
    level: u16,
) -> EncodeResult<Vec<u8>> {
    let names: Vec<RpcUnicodeString> = names.iter().map(|&n| RpcUnicodeString::from(n)).collect();
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&u32::try_from(names.len()).unwrap_or(u32::MAX))?;
    e.write_value(&names)?;
    e.write_value(&TranslatedSids::default())?;
    e.write_value(&NdrEnum(level))?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `LsarLookupNames` response: a translation for each name, in order, and the NTSTATUS.
pub fn lookup_names_response(syntax: NdrSyntax, stub: &[u8], names: &[&str]) -> DecodeResult<(Vec<Translation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let list: Option<ReferencedDomainList> = d.read_value()?;
    let sids: TranslatedSids = d.read_value()?;
    let _mapped: u32 = d.read_value()?;
    let status = d.read_value()?;
    let domains = domains(list);
    let mut found = sids.sids.unwrap_or_default();
    found.resize_with(names.len(), || TranslatedSid {
        sid_type: NdrEnum(sid_type::UNKNOWN),
        domain_index: -1,
        ..TranslatedSid::default()
    });
    let translations = found
        .into_iter()
        .zip(names)
        .map(|(t, &name)| {
            let domain = domain(&domains, t.domain_index);
            let sid = domain.and_then(|d| d.sid.as_ref()).and_then(|sid| match t.sid_type.0 {
                // A name its domain does not know comes with the domain, and no RID.
                sid_type::UNKNOWN | sid_type::INVALID => None,
                // The SID of a domain is the domain's own.
                sid_type::DOMAIN => Some(sid.clone()),
                _ => Some(sid.with_rid(t.relative_id)),
            });
            Translation {
                sid_type: t.sid_type.0,
                name: name.rsplit('\\').next().unwrap_or(name).to_owned(),
                domain: domain.and_then(|d| d.name.0.clone()),
                sid,
            }
        })
        .collect();
    Ok((translations, status))
}

/// `LsarLookupSids` request.
pub fn lookup_sids_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    sids: &[RpcSid],
    level: u16,
) -> EncodeResult<Vec<u8>> {
    let buffer = SidEnumBuffer {
        entries: u32::try_from(sids.len()).unwrap_or(u32::MAX),
        sid_info: Some(sids.iter().map(|s| SidInformation { sid: Some(s.clone()) }).collect()),
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&buffer)?;
    e.write_value(&TranslatedNames::default())?;
    e.write_value(&NdrEnum(level))?;
    e.write_value(&0u32)?;
    Ok(e.into_inner())
}

/// `LsarLookupSids` response: a translation for each SID, in order, and the NTSTATUS.
pub fn lookup_sids_response(syntax: NdrSyntax, stub: &[u8], sids: &[RpcSid]) -> DecodeResult<(Vec<Translation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let list: Option<ReferencedDomainList> = d.read_value()?;
    let names: TranslatedNames = d.read_value()?;
    let _mapped: u32 = d.read_value()?;
    let status = d.read_value()?;
    let domains = domains(list);
    let mut found = names.names.unwrap_or_default();
    found.resize_with(sids.len(), || TranslatedName {
        sid_type: NdrEnum(sid_type::UNKNOWN),
        domain_index: -1,
        ..TranslatedName::default()
    });
    let translations = found
        .into_iter()
        .zip(sids)
        .map(|(t, sid)| Translation {
            sid_type: t.sid_type.0,
            name: t.name.0.unwrap_or_default(),
            domain: domain(&domains, t.domain_index).and_then(|d| d.name.0.clone()),
            sid: Some(sid.clone()),
        })
        .collect();
    Ok((translations, status))
}

/// `LsarGetUserName` request: asks for the caller's user and domain names.
pub fn get_user_name_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&None::<RpcUnicodeString>)?;
    e.write_value(&Some(None::<RpcUnicodeString>))?;
    Ok(e.into_inner())
}

/// `LsarGetUserName` response: the user name, its domain name and the NTSTATUS.
pub fn get_user_name_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(String, Option<String>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let user: Option<RpcUnicodeString> = d.read_value()?;
    let domain: Option<Option<RpcUnicodeString>> = d.read_value()?;
    let status = d.read_value()?;
    Ok((
        user.and_then(|u| u.0).unwrap_or_default(),
        domain.flatten().and_then(|d| d.0),
        status,
    ))
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_SID_EX2`: a whole SID rather than a RID.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedSidEx2 {
        pub sid_type: NdrEnum,
        pub sid: Option<RpcSid>,
        pub domain_index: i32,
        pub flags: u32,
    }
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_SIDS_EX2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedSidsEx2 {
        pub entries: u32,
        pub sids: Option<Vec<TranslatedSidEx2>>,
    }
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_NAME_EX`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedNameEx {
        pub sid_type: NdrEnum,
        pub name: RpcUnicodeString,
        pub domain_index: i32,
        pub flags: u32,
    }
}

ndr_struct! {
    /// `LSAPR_TRANSLATED_NAMES_EX`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TranslatedNamesEx {
        pub entries: u32,
        pub names: Option<Vec<TranslatedNameEx>>,
    }
}

/// `LsarLookupNames3` request.
pub fn lookup_names3_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    names: &[&str],
    level: u16,
) -> EncodeResult<Vec<u8>> {
    let names: Vec<RpcUnicodeString> = names.iter().map(|&n| RpcUnicodeString::from(n)).collect();
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&u32::try_from(names.len()).unwrap_or(u32::MAX))?;
    e.write_value(&names)?;
    e.write_value(&TranslatedSidsEx2::default())?;
    e.write_value(&NdrEnum(level))?;
    e.write_value(&0u32)?;
    e.write_value(&0u32)?;
    e.write_value(&CLIENT_REVISION_2)?;
    Ok(e.into_inner())
}

/// `LsarLookupNames3` response: a translation for each name, in order, with the SIDs the server returned
/// whole, and the NTSTATUS.
pub fn lookup_names3_response(syntax: NdrSyntax, stub: &[u8], names: &[&str]) -> DecodeResult<(Vec<Translation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let list: Option<ReferencedDomainList> = d.read_value()?;
    let sids: TranslatedSidsEx2 = d.read_value()?;
    let _mapped: u32 = d.read_value()?;
    let status = d.read_value()?;
    let domains = domains(list);
    let mut found = sids.sids.unwrap_or_default();
    found.resize_with(names.len(), || TranslatedSidEx2 {
        sid_type: NdrEnum(sid_type::UNKNOWN),
        domain_index: -1,
        ..TranslatedSidEx2::default()
    });
    let translations = found
        .into_iter()
        .zip(names)
        .map(|(t, &name)| Translation {
            sid_type: t.sid_type.0,
            name: name.rsplit('\\').next().unwrap_or(name).to_owned(),
            domain: domain(&domains, t.domain_index).and_then(|d| d.name.0.clone()),
            sid: t.sid,
        })
        .collect();
    Ok((translations, status))
}

/// `LsarLookupSids2` request.
pub fn lookup_sids2_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    sids: &[RpcSid],
    level: u16,
) -> EncodeResult<Vec<u8>> {
    let buffer = SidEnumBuffer {
        entries: u32::try_from(sids.len()).unwrap_or(u32::MAX),
        sid_info: Some(sids.iter().map(|s| SidInformation { sid: Some(s.clone()) }).collect()),
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&buffer)?;
    e.write_value(&TranslatedNamesEx::default())?;
    e.write_value(&NdrEnum(level))?;
    e.write_value(&0u32)?;
    e.write_value(&0u32)?;
    e.write_value(&CLIENT_REVISION_2)?;
    Ok(e.into_inner())
}

/// `LsarLookupSids2` response: a translation for each SID, in order, and the NTSTATUS.
pub fn lookup_sids2_response(syntax: NdrSyntax, stub: &[u8], sids: &[RpcSid]) -> DecodeResult<(Vec<Translation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let list: Option<ReferencedDomainList> = d.read_value()?;
    let names: TranslatedNamesEx = d.read_value()?;
    let _mapped: u32 = d.read_value()?;
    let status = d.read_value()?;
    let domains = domains(list);
    let mut found = names.names.unwrap_or_default();
    found.resize_with(sids.len(), || TranslatedNameEx {
        sid_type: NdrEnum(sid_type::UNKNOWN),
        domain_index: -1,
        ..TranslatedNameEx::default()
    });
    let translations = found
        .into_iter()
        .zip(sids)
        .map(|(t, sid)| Translation {
            sid_type: t.sid_type.0,
            name: t.name.0.unwrap_or_default(),
            domain: domain(&domains, t.domain_index).and_then(|d| d.name.0.clone()),
            sid: Some(sid.clone()),
        })
        .collect();
    Ok((translations, status))
}

ndr_struct! {
    /// `LSAPR_ACCOUNT_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AccountInformation {
        pub sid: Option<RpcSid>,
    }
}

ndr_struct! {
    /// `LSAPR_ACCOUNT_ENUM_BUFFER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AccountEnumBuffer {
        pub entries_read: u32,
        pub information: Option<Vec<AccountInformation>>,
    }
}

ndr_struct! {
    /// `LSAPR_USER_RIGHT_SET`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct UserRightSet {
        pub entries: u32,
        pub user_rights: Option<Vec<RpcUnicodeString>>,
    }
}

/// `LsarEnumerateAccountsWithUserRight` request: the accounts that hold `right` (a privilege such as
/// `SeBackupPrivilege` or a logon right such as `SeRemoteInteractiveLogonRight`).
pub fn enumerate_accounts_with_user_right_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    right: &str,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&Some(RpcUnicodeString::from(right)))?;
    Ok(e.into_inner())
}

/// `LsarEnumerateAccountsWithUserRight` response: the SIDs and the NTSTATUS.
pub fn enumerate_accounts_with_user_right_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<RpcSid>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let buffer: AccountEnumBuffer = d.read_value()?;
    let sids = buffer
        .information
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| a.sid)
        .collect();
    Ok((sids, d.read_value()?))
}

/// `LsarEnumerateAccountRights` request.
pub fn enumerate_account_rights_stub(syntax: NdrSyntax, policy: &ContextHandle, sid: &RpcSid) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(sid)?;
    Ok(e.into_inner())
}

/// `LsarEnumerateAccountRights` response: the names of the rights and the NTSTATUS.
pub fn enumerate_account_rights_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<String>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let set: UserRightSet = d.read_value()?;
    let rights = set
        .user_rights
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r.0)
        .collect();
    Ok((rights, d.read_value()?))
}

/// `TrustDirection` values.
pub mod trust_direction {
    pub const DISABLED: u32 = 0;
    pub const INBOUND: u32 = 1;
    pub const OUTBOUND: u32 = 2;
    pub const BIDIRECTIONAL: u32 = 3;
}

ndr_struct! {
    /// `LSAPR_TRUSTED_DOMAIN_INFORMATION_EX`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustedDomainInformationEx {
        /// The DNS name.
        pub name: RpcUnicodeString,
        /// The NetBIOS name.
        pub flat_name: RpcUnicodeString,
        pub sid: Option<RpcSid>,
        /// A [`trust_direction`].
        pub trust_direction: u32,
        pub trust_type: u32,
        pub trust_attributes: u32,
    }
}

ndr_struct! {
    /// `LSAPR_TRUSTED_ENUM_BUFFER_EX`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustedEnumBufferEx {
        pub entries_read: u32,
        pub enumeration_buffer: Option<Vec<TrustedDomainInformationEx>>,
    }
}

/// `LsarEnumerateAccounts` and `LsarEnumerateTrustedDomainsEx` request.
pub fn enumerate_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    context: u32,
    max_length: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&context)?;
    e.write_value(&max_length)?;
    Ok(e.into_inner())
}

/// `LsarEnumerateAccounts` response: the next context, the SIDs and the NTSTATUS.
pub fn enumerate_accounts_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, Vec<RpcSid>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let context = d.read_value()?;
    let buffer: AccountEnumBuffer = d.read_value()?;
    let sids = buffer
        .information
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| a.sid)
        .collect();
    Ok((context, sids, d.read_value()?))
}

/// `LsarEnumerateTrustedDomainsEx` response: the next context, the trusts and the NTSTATUS.
pub fn enumerate_trusted_domains_ex_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(u32, Vec<TrustedDomainInformationEx>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let context = d.read_value()?;
    let buffer: TrustedEnumBufferEx = d.read_value()?;
    Ok((context, buffer.enumeration_buffer.unwrap_or_default(), d.read_value()?))
}

impl UserRightSet {
    /// The set of the rights named.
    pub fn new(rights: &[&str]) -> Self {
        Self {
            entries: u32::try_from(rights.len()).unwrap_or(u32::MAX),
            user_rights: Some(rights.iter().map(|r| RpcUnicodeString::from(*r)).collect()),
        }
    }
}

/// `LsarAddAccountRights` request.
pub fn add_account_rights_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    sid: &RpcSid,
    rights: &[&str],
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(sid)?;
    e.write_value(&UserRightSet::new(rights))?;
    Ok(e.into_inner())
}

/// `LsarRemoveAccountRights` request: `all` removes every right and the account object, and ignores `rights`.
pub fn remove_account_rights_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    sid: &RpcSid,
    all: bool,
    rights: &[&str],
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(sid)?;
    e.write_value(&u8::from(all))?;
    e.write_value(&UserRightSet::new(rights))?;
    Ok(e.into_inner())
}

/// The response of a method that returns only an NTSTATUS.
pub fn status_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

ndr_struct! {
    /// A `LUID`: a locally unique identifier, here of a privilege.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
    pub struct Luid {
        pub low_part: u32,
        pub high_part: i32,
    }
}

ndr_struct! {
    /// `LSAPR_LUID_AND_ATTRIBUTES`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct LuidAndAttributes {
        pub luid: Luid,
        pub attributes: u32,
    }
}

ndr_struct! {
    /// `LSAPR_PRIVILEGE_SET`, a conformant structure.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PrivilegeSet {
        pub privilege_count: u32,
        pub control: u32,
        pub privileges: Vec<LuidAndAttributes>,
    }
}

/// `LsarCreateAccount` and `LsarOpenAccount` request.
pub fn account_stub(
    syntax: NdrSyntax,
    policy: &ContextHandle,
    sid: &RpcSid,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(sid)?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// `LsarEnumeratePrivilegesAccount` response: the privileges and the NTSTATUS.
pub fn enumerate_privileges_account_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<PrivilegeSet>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// A response with a `u32` then the NTSTATUS (`LsarGetSystemAccessAccount`).
pub fn number_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `LsarSetSystemAccessAccount` request.
pub fn set_system_access_account_stub(
    syntax: NdrSyntax,
    account: &ContextHandle,
    system_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(account)?;
    e.write_value(&system_access)?;
    Ok(e.into_inner())
}

/// `LsarLookupPrivilegeValue` request.
pub fn lookup_privilege_value_stub(syntax: NdrSyntax, policy: &ContextHandle, name: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&RpcUnicodeString::from(name))?;
    Ok(e.into_inner())
}

/// `LsarLookupPrivilegeValue` response: the LUID and the NTSTATUS.
pub fn lookup_privilege_value_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Luid, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `LsarLookupPrivilegeName` request.
pub fn lookup_privilege_name_stub(syntax: NdrSyntax, policy: &ContextHandle, luid: Luid) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(policy)?;
    e.write_value(&luid)?;
    Ok(e.into_inner())
}

/// `LsarLookupPrivilegeName` response: the name and the NTSTATUS.
pub fn lookup_privilege_name_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<RpcUnicodeString>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}
