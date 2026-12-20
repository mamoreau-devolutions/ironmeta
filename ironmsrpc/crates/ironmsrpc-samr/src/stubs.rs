//! The stubs of read-only samr methods ([MS-SAMR] 3.1.5).

use core::fmt;

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, RpcUnicodeString, WideString, ndr_struct};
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
pub const OPNUM_ENUMERATE_USERS_IN_DOMAIN: u16 = 13;

/// Access rights ([MS-SAMR] 2.2.1).
pub mod access {
    pub const SAM_SERVER_CONNECT: u32 = 0x0001;
    pub const SAM_SERVER_ENUMERATE_DOMAINS: u32 = 0x0010;
    pub const SAM_SERVER_LOOKUP_DOMAIN: u32 = 0x0020;
    pub const DOMAIN_READ_OTHER_PARAMETERS: u32 = 0x0004;
    pub const DOMAIN_LIST_ACCOUNTS: u32 = 0x0100;
    pub const DOMAIN_LOOKUP: u32 = 0x0200;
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
}

/// `RID_ADMINISTRATOR`: the built-in administrator.
pub const RID_ADMINISTRATOR: u32 = 500;

ndr_struct! {
    /// `RPC_SID` ([MS-DTYP] 2.4.2.3).
    #[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
    pub struct RpcSid {
        pub revision: u8,
        pub sub_authority_count: u8,
        pub identifier_authority: [u8; 6],
        pub sub_authority: Vec<u32>,
    }
}

impl RpcSid {
    /// A SID of revision 1.
    pub fn new(identifier_authority: u64, sub_authority: Vec<u32>) -> Self {
        let bytes = identifier_authority.to_be_bytes();
        Self {
            revision: 1,
            sub_authority_count: u8::try_from(sub_authority.len()).unwrap_or(u8::MAX),
            identifier_authority: [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]],
            sub_authority,
        }
    }

    /// This SID with `rid` appended: the SID of an account of a domain.
    #[must_use]
    pub fn with_rid(&self, rid: u32) -> Self {
        let mut sid = self.clone();
        sid.sub_authority.push(rid);
        sid.sub_authority_count = sid.sub_authority_count.saturating_add(1);
        sid
    }
}

impl fmt::Display for RpcSid {
    /// `S-1-5-21-...`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut authority = [0; 8];
        authority[2..].copy_from_slice(&self.identifier_authority);
        write!(f, "S-{}-{}", self.revision, u64::from_be_bytes(authority))?;
        for sub in &self.sub_authority {
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}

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
