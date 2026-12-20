//! The stubs of the Netlogon methods that need no secure channel ([MS-NRPC] 3.5.4.3 and 3.5.4.7).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, RpcSid, WideString, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

/// `logon` v1.0.
pub const NETLOGON: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1234_5678,
        0x1234,
        0xABCD,
        [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0xCF, 0xFB],
    ),
    1,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "netlogon";

pub const OPNUM_DSR_GET_SITE_NAME: u16 = 28;
pub const OPNUM_DSR_GET_DC_NAME_EX2: u16 = 34;
pub const OPNUM_DSR_ENUMERATE_DOMAIN_TRUSTS: u16 = 40;

/// `DsrGetDcNameEx2` flags ([MS-NRPC] 3.5.4.3.1).
pub mod dc_flags {
    pub const FORCE_REDISCOVERY: u32 = 0x0000_0001;
    pub const DIRECTORY_SERVICE_REQUIRED: u32 = 0x0000_0010;
    pub const GC_SERVER_REQUIRED: u32 = 0x0000_0040;
    pub const PDC_REQUIRED: u32 = 0x0000_0080;
    pub const KDC_REQUIRED: u32 = 0x0000_0400;
    pub const TIMESERV_REQUIRED: u32 = 0x0000_0800;
    pub const WRITABLE_REQUIRED: u32 = 0x0000_1000;
    pub const IS_FLAT_NAME: u32 = 0x0001_0000;
    pub const IS_DNS_NAME: u32 = 0x0002_0000;
    pub const RETURN_DNS_NAME: u32 = 0x4000_0000;
    pub const RETURN_FLAT_NAME: u32 = 0x8000_0000;
}

/// `DomainControllerInfo.Flags`: what the DC is.
pub mod dc_info_flags {
    pub const PDC: u32 = 0x0000_0001;
    pub const GC: u32 = 0x0000_0004;
    pub const LDAP: u32 = 0x0000_0008;
    pub const DS: u32 = 0x0000_0010;
    pub const KDC: u32 = 0x0000_0020;
    pub const TIMESERV: u32 = 0x0000_0040;
    pub const WRITABLE: u32 = 0x0000_0100;
    pub const DNS_CONTROLLER: u32 = 0x2000_0000;
    pub const DNS_DOMAIN: u32 = 0x4000_0000;
    pub const DNS_FOREST: u32 = 0x8000_0000;
}

/// `DsrEnumerateDomainTrusts` flags, also the `flags` of each [`DomainTrust`].
pub mod trust_flags {
    pub const IN_FOREST: u32 = 0x0001;
    pub const DIRECT_OUTBOUND: u32 = 0x0002;
    pub const TREE_ROOT: u32 = 0x0004;
    pub const PRIMARY: u32 = 0x0008;
    pub const NATIVE_MODE: u32 = 0x0010;
    pub const DIRECT_INBOUND: u32 = 0x0020;
    /// Every domain the server knows of.
    pub const ALL: u32 = IN_FOREST | DIRECT_OUTBOUND | TREE_ROOT | PRIMARY | NATIVE_MODE | DIRECT_INBOUND;
}

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    pub const NO_SUCH_DOMAIN: u32 = 1355;
    /// No site for the client's address.
    pub const NO_SITENAME: u32 = 1919;
}

ndr_struct! {
    /// `DOMAIN_CONTROLLER_INFOW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DomainControllerInfoNdr {
        pub domain_controller_name: Option<WideString>,
        pub domain_controller_address: Option<WideString>,
        pub domain_controller_address_type: u32,
        pub domain_guid: Uuid,
        pub domain_name: Option<WideString>,
        pub dns_forest_name: Option<WideString>,
        pub flags: u32,
        pub dc_site_name: Option<WideString>,
        pub client_site_name: Option<WideString>,
    }
}

/// A located domain controller.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainControllerInfo {
    /// `\\name`, DNS or NetBIOS as asked.
    pub name: String,
    /// `\\address`: an IP address ([`address_type`](Self::address_type) 1) or a NetBIOS name (2).
    pub address: String,
    pub address_type: u32,
    pub domain_guid: Uuid,
    pub domain_name: String,
    pub dns_forest_name: String,
    /// [`dc_info_flags`].
    pub flags: u32,
    pub dc_site_name: String,
    pub client_site_name: String,
}

fn string(s: Option<WideString>) -> String {
    s.map(|s| s.0).unwrap_or_default()
}

impl From<DomainControllerInfoNdr> for DomainControllerInfo {
    fn from(i: DomainControllerInfoNdr) -> Self {
        Self {
            name: string(i.domain_controller_name),
            address: string(i.domain_controller_address),
            address_type: i.domain_controller_address_type,
            domain_guid: i.domain_guid,
            domain_name: string(i.domain_name),
            dns_forest_name: string(i.dns_forest_name),
            flags: i.flags,
            dc_site_name: string(i.dc_site_name),
            client_site_name: string(i.client_site_name),
        }
    }
}

/// `DsrGetDcNameEx2` request: a DC of `domain_name` (the server's own domain when `None`).
pub fn dsr_get_dc_name_ex2_stub(
    syntax: NdrSyntax,
    domain_name: Option<&str>,
    site_name: Option<&str>,
    flags: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&None::<WideString>)?;
    e.write_value(&0u32)?;
    e.write_value(&domain_name.map(WideString::from))?;
    e.write_value(&None::<Uuid>)?;
    e.write_value(&site_name.map(WideString::from))?;
    e.write_value(&flags)?;
    Ok(e.into_inner())
}

/// `DsrGetDcNameEx2` response.
pub fn dsr_get_dc_name_ex2_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<DomainControllerInfo>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let info: Option<DomainControllerInfoNdr> = d.read_value()?;
    Ok((info.map(DomainControllerInfo::from), d.read_value()?))
}

/// A request whose only parameter is the (null) server name: `DsrGetSiteName`.
pub fn dsr_get_site_name_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    Ok(e.into_inner())
}

/// `DsrGetSiteName` response.
pub fn dsr_get_site_name_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<String>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let site: Option<WideString> = d.read_value()?;
    Ok((site.map(|s| s.0), d.read_value()?))
}

ndr_struct! {
    /// `DS_DOMAIN_TRUSTSW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DsDomainTrusts {
        pub netbios_domain_name: Option<WideString>,
        pub dns_domain_name: Option<WideString>,
        pub flags: u32,
        pub parent_index: u32,
        pub trust_type: u32,
        pub trust_attributes: u32,
        pub domain_sid: Option<RpcSid>,
        pub domain_guid: Uuid,
    }
}

ndr_struct! {
    /// `NETLOGON_TRUSTED_DOMAIN_ARRAY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TrustedDomainArray {
        pub domain_count: u32,
        pub domains: Option<Vec<DsDomainTrusts>>,
    }
}

/// A domain the server's domain trusts or is trusted by, or the server's own ([`trust_flags::PRIMARY`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainTrust {
    pub netbios_name: String,
    pub dns_name: String,
    /// [`trust_flags`].
    pub flags: u32,
    pub parent_index: u32,
    /// `TRUST_TYPE_UPLEVEL` (2) for Active Directory domains.
    pub trust_type: u32,
    pub trust_attributes: u32,
    pub sid: Option<RpcSid>,
    pub guid: Uuid,
}

impl From<DsDomainTrusts> for DomainTrust {
    fn from(t: DsDomainTrusts) -> Self {
        Self {
            netbios_name: string(t.netbios_domain_name),
            dns_name: string(t.dns_domain_name),
            flags: t.flags,
            parent_index: t.parent_index,
            trust_type: t.trust_type,
            trust_attributes: t.trust_attributes,
            sid: t.domain_sid,
            guid: t.domain_guid,
        }
    }
}

/// `DsrEnumerateDomainTrusts` request.
pub fn dsr_enumerate_domain_trusts_stub(syntax: NdrSyntax, flags: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&flags)?;
    Ok(e.into_inner())
}

/// `DsrEnumerateDomainTrusts` response.
pub fn dsr_enumerate_domain_trusts_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<DomainTrust>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let array: TrustedDomainArray = d.read_value()?;
    let trusts = array
        .domains
        .unwrap_or_default()
        .into_iter()
        .map(DomainTrust::from)
        .collect();
    Ok((trusts, d.read_value()?))
}
