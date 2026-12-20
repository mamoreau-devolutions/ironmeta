//! The stubs of read-only lsarpc methods ([MS-LSAT] and [MS-LSAD]).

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

/// `LSA_CLIENT_REVISION_2`: the client understands the `*_EX` translations.
pub const CLIENT_REVISION_2: u32 = 2;

/// Access rights of a policy handle ([MS-LSAD] 2.2.1.1.2).
pub mod access {
    pub const POLICY_VIEW_LOCAL_INFORMATION: u32 = 0x0000_0001;
    pub const POLICY_LOOKUP_NAMES: u32 = 0x0000_0800;
}

/// NTSTATUS values the methods return.
pub mod status {
    pub const SUCCESS: u32 = 0;
    /// Some names or SIDs were not translated.
    pub const SOME_NOT_MAPPED: u32 = 0x0000_0107;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    /// None of the names or SIDs were translated.
    pub const NONE_MAPPED: u32 = 0xC000_0073;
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
    let translations = sids
        .sids
        .unwrap_or_default()
        .into_iter()
        .zip(names)
        .map(|(t, &name)| {
            let domain = domain(&domains, t.domain_index);
            let sid = domain.and_then(|d| d.sid.as_ref()).map(|sid| match t.sid_type.0 {
                // The SID of a domain is the domain's own.
                sid_type::DOMAIN => sid.clone(),
                _ => sid.with_rid(t.relative_id),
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
    let translations = names
        .names
        .unwrap_or_default()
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
    let translations = sids
        .sids
        .unwrap_or_default()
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
    let translations = names
        .names
        .unwrap_or_default()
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
