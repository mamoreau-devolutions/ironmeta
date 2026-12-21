//! The stubs of the `drsuapi` methods that do not replicate ([MS-DRSR] 4.1).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `drsuapi` v4.0.
pub const DRSUAPI: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xE351_4235,
        0x4B06,
        0x11D1,
        [0xAB, 0x04, 0x00, 0xC0, 0x4F, 0xC2, 0xDC, 0xD2],
    ),
    4,
    0,
);

/// `NTDSAPI_CLIENT_GUID`: the client DSA GUID of a client that is not a DC.
pub const NTDSAPI_CLIENT_GUID: Uuid = Uuid::new(
    0xE24D_201A,
    0x4FD6,
    0x11D1,
    [0xA3, 0xDA, 0x00, 0x00, 0xF8, 0x75, 0xAE, 0x0D],
);

pub const OPNUM_BIND: u16 = 0;
pub const OPNUM_UNBIND: u16 = 1;
pub const OPNUM_CRACK_NAMES: u16 = 12;
pub const OPNUM_DOMAIN_CONTROLLER_INFO: u16 = 16;
/// `IDL_DRSGetNCChanges`: replication, which hands out every secret of the domain to whoever may replicate
/// ("DCSync").
pub const OPNUM_GET_NC_CHANGES: u16 = 3;

/// The `drsuapi` methods that only read and do not replicate ([MS-DRSR] 4.1): `IDL_DRSBind`, `IDL_DRSUnbind`,
/// `IDL_DRSVerifyNames`, `IDL_DRSGetMemberships`, `IDL_DRSGetNT4ChangeLog`, `IDL_DRSCrackNames`,
/// `IDL_DRSDomainControllerInfo`, `IDL_DRSGetReplInfo`, `IDL_DRSGetMemberships2`, `IDL_DRSQuerySitesByCost` and
/// `IDL_DRSReadNgcKey`. For a gateway's policy (ironmsrpc-proxy's
/// `Policy::allow_operations(DRSUAPI, READ_ONLY_OPNUMS)`).
///
/// Left out: replication itself (`IDL_DRSGetNCChanges`, [`OPNUM_GET_NC_CHANGES`], and `IDL_DRSGetObjectExistence`,
/// its consistency check), what starts or changes replication (`IDL_DRSReplicaSync`, `IDL_DRSUpdateRefs`,
/// `IDL_DRSReplicaAdd`, `IDL_DRSReplicaDel`, `IDL_DRSReplicaModify`, `IDL_DRSExecuteKCC`,
/// `IDL_DRSReplicaVerifyObjects`), and every write (`IDL_DRSInterDomainMove`, `IDL_DRSWriteSPN`,
/// `IDL_DRSRemoveDsServer`, `IDL_DRSRemoveDsDomain`, `IDL_DRSAddEntry`, `IDL_DRSAddSidHistory`, the demotion
/// methods, `IDL_DRSAddCloneDC`, `IDL_DRSWriteNgcKey`).
pub const READ_ONLY_OPNUMS: &[u16] = &[
    0,  // IDL_DRSBind
    1,  // IDL_DRSUnbind
    8,  // IDL_DRSVerifyNames
    9,  // IDL_DRSGetMemberships
    11, // IDL_DRSGetNT4ChangeLog
    12, // IDL_DRSCrackNames
    16, // IDL_DRSDomainControllerInfo
    19, // IDL_DRSGetReplInfo
    21, // IDL_DRSGetMemberships2
    24, // IDL_DRSQuerySitesByCost
    30, // IDL_DRSReadNgcKey
];

/// `DRS_EXTENSIONS_INT.dwFlags` bits ([MS-DRSR] 5.39).
pub mod ext {
    pub const BASE: u32 = 0x0000_0001;
    pub const ASYNCREPL: u32 = 0x0000_0002;
    pub const REMOVEAPI: u32 = 0x0000_0004;
    pub const MOVEREQ_V2: u32 = 0x0000_0008;
    pub const GETCHG_DEFLATE: u32 = 0x0000_0010;
    pub const DCINFO_V1: u32 = 0x0000_0020;
    pub const ADDENTRY: u32 = 0x0000_0080;
    pub const DCINFO_V2: u32 = 0x0000_0800;
    pub const GET_REPL_INFO: u32 = 0x0000_4000;
    pub const STRONG_ENCRYPTION: u32 = 0x0000_8000;
    pub const DCINFO_VFFFFFFFF: u32 = 0x0001_0000;
}

/// `DS_NAME_FORMAT` ([MS-DRSR] 4.1.4.1.3).
pub mod name_format {
    pub const UNKNOWN: u32 = 0;
    /// A distinguished name.
    pub const FQDN_1779: u32 = 1;
    /// `DOMAIN\user`.
    pub const NT4_ACCOUNT: u32 = 2;
    pub const DISPLAY: u32 = 3;
    /// `{objectGUID}`.
    pub const UNIQUE_ID: u32 = 6;
    /// `example.com/Users/Name`.
    pub const CANONICAL: u32 = 7;
    pub const USER_PRINCIPAL: u32 = 8;
    pub const CANONICAL_EX: u32 = 9;
    pub const SERVICE_PRINCIPAL: u32 = 10;
    /// `S-1-5-...`.
    pub const SID_OR_SID_HISTORY: u32 = 11;
}

/// `DS_NAME_ERROR` ([MS-DRSR] 4.1.4.1.8).
pub mod name_error {
    pub const NO_ERROR: u32 = 0;
    pub const RESOLVING: u32 = 1;
    pub const NOT_FOUND: u32 = 2;
    pub const NOT_UNIQUE: u32 = 3;
    pub const NO_MAPPING: u32 = 4;
    pub const DOMAIN_ONLY: u32 = 5;
    pub const NO_SYNTACTICAL_MAPPING: u32 = 6;
    pub const TRUST_REFERRAL: u32 = 7;
}

ndr_struct! {
    /// `DRS_EXTENSIONS`: the capability bytes of `DRS_EXTENSIONS_INT` after its `cb`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DrsExtensions {
        pub cb: u32,
        pub rgb: Vec<u8>,
    }
}

impl DrsExtensions {
    /// The extensions of a client with the capabilities `flags` (`dwFlags`, `SiteObjGuid`, `Pid`,
    /// `dwReplEpoch`).
    pub fn client(flags: u32) -> Self {
        let mut rgb = flags.to_le_bytes().to_vec();
        rgb.extend([0; 16 + 4 + 4]);
        Self {
            cb: u32::try_from(rgb.len()).unwrap_or(u32::MAX),
            rgb,
        }
    }

    fn dword(&self, at: usize) -> Option<u32> {
        let b = self.rgb.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `dwFlags`: [`ext`] bits.
    pub fn flags(&self) -> u32 {
        self.dword(0).unwrap_or_default()
    }

    /// `SiteObjGuid`: the site of the server.
    pub fn site_object_guid(&self) -> Option<Uuid> {
        let b: [u8; 16] = self.rgb.get(4..20)?.try_into().ok()?;
        Some(Uuid::from_le_bytes(b))
    }

    /// `dwReplEpoch`.
    pub fn repl_epoch(&self) -> Option<u32> {
        self.dword(24)
    }
}

/// `IDL_DRSBind` request.
pub fn bind_stub(syntax: NdrSyntax, client_dsa: &Uuid, extensions: &DrsExtensions) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&Some(*client_dsa))?;
    e.write_value(&Some(extensions.clone()))?;
    Ok(e.into_inner())
}

/// `IDL_DRSBind` response: the server's extensions, the DRS handle and the Win32 status.
pub fn bind_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<DrsExtensions>, ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// `IDL_DRSUnbind` request.
pub fn unbind_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// `IDL_DRSUnbind` response: the closed handle and the Win32 status.
pub fn unbind_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `DRS_MSG_CRACKREQ_V1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct CrackRequestV1 {
        pub code_page: u32,
        pub locale_id: u32,
        pub flags: u32,
        pub format_offered: u32,
        pub format_desired: u32,
        pub count: u32,
        pub names: Option<Vec<Option<WideString>>>,
    }
}

ndr_union! {
    /// `DRS_MSG_CRACKREQ`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CrackRequest: u32 {
        1 => V1(CrackRequestV1),
    }
}

impl Default for CrackRequest {
    fn default() -> Self {
        Self::V1(CrackRequestV1::default())
    }
}

ndr_struct! {
    /// `DS_NAME_RESULT_ITEMW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct NameResultItem {
        /// A [`name_error`].
        pub status: u32,
        pub domain: Option<WideString>,
        pub name: Option<WideString>,
    }
}

ndr_struct! {
    /// `DS_NAME_RESULTW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct NameResult {
        pub count: u32,
        pub items: Option<Vec<NameResultItem>>,
    }
}

ndr_struct! {
    /// `DRS_MSG_CRACKREPLY_V1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct CrackReplyV1 {
        pub result: Option<NameResult>,
    }
}

ndr_union! {
    /// `DRS_MSG_CRACKREPLY`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CrackReply: u32 {
        1 => V1(CrackReplyV1),
    }
}

impl Default for CrackReply {
    fn default() -> Self {
        Self::V1(CrackReplyV1::default())
    }
}

/// A name `IDL_DRSCrackNames` translated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrackedName {
    /// A [`name_error`].
    pub status: u32,
    /// The DNS name of the domain of the object.
    pub domain: Option<String>,
    /// The name in the format asked for.
    pub name: Option<String>,
}

/// `IDL_DRSCrackNames` request: translate `names` from `offered` to `desired` ([`name_format`] values).
pub fn crack_names_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    flags: u32,
    offered: u32,
    desired: u32,
    names: &[&str],
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&1u32)?;
    e.write_value(&CrackRequest::V1(CrackRequestV1 {
        flags,
        format_offered: offered,
        format_desired: desired,
        count: u32::try_from(names.len()).unwrap_or(u32::MAX),
        names: Some(names.iter().map(|n| Some(WideString::from(*n))).collect()),
        ..CrackRequestV1::default()
    }))?;
    Ok(e.into_inner())
}

/// `IDL_DRSCrackNames` response: the names, in the order asked, and the Win32 status.
pub fn crack_names_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<CrackedName>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let _version: u32 = d.read_value()?;
    let CrackReply::V1(reply) = d.read_value()?;
    let status = d.read_value()?;
    let names = reply
        .result
        .and_then(|r| r.items)
        .unwrap_or_default()
        .into_iter()
        .map(|item| CrackedName {
            status: item.status,
            domain: item.domain.map(|s| s.0),
            name: item.name.map(|s| s.0),
        })
        .collect();
    Ok((names, status))
}

ndr_struct! {
    /// `DRS_MSG_DCINFOREQ_V1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DcInfoRequestV1 {
        pub domain: Option<WideString>,
        pub info_level: u32,
    }
}

ndr_union! {
    /// `DRS_MSG_DCINFOREQ`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DcInfoRequest: u32 {
        1 => V1(DcInfoRequestV1),
    }
}

impl Default for DcInfoRequest {
    fn default() -> Self {
        Self::V1(DcInfoRequestV1::default())
    }
}

ndr_struct! {
    /// `DS_DOMAIN_CONTROLLER_INFO_1W`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DcInfo1 {
        pub netbios_name: Option<WideString>,
        pub dns_host_name: Option<WideString>,
        pub site_name: Option<WideString>,
        pub computer_object_name: Option<WideString>,
        pub server_object_name: Option<WideString>,
        pub is_pdc: u32,
        pub ds_enabled: u32,
    }
}

ndr_struct! {
    /// `DS_DOMAIN_CONTROLLER_INFO_2W`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DcInfo2 {
        pub netbios_name: Option<WideString>,
        pub dns_host_name: Option<WideString>,
        pub site_name: Option<WideString>,
        pub site_object_name: Option<WideString>,
        pub computer_object_name: Option<WideString>,
        pub server_object_name: Option<WideString>,
        pub ntds_dsa_object_name: Option<WideString>,
        pub is_pdc: u32,
        pub ds_enabled: u32,
        pub is_gc: u32,
        pub site_object_guid: Uuid,
        pub computer_object_guid: Uuid,
        pub server_object_guid: Uuid,
        pub ntds_dsa_object_guid: Uuid,
    }
}

ndr_struct! {
    /// `DRS_MSG_DCINFOREPLY_V1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DcInfoReplyV1 {
        pub count: u32,
        pub items: Option<Vec<DcInfo1>>,
    }
}

ndr_struct! {
    /// `DRS_MSG_DCINFOREPLY_V2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DcInfoReplyV2 {
        pub count: u32,
        pub items: Option<Vec<DcInfo2>>,
    }
}

ndr_union! {
    /// The arms of `DRS_MSG_DCINFOREPLY` this crate decodes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DcInfoReply: u32 {
        1 => V1(DcInfoReplyV1),
        2 => V2(DcInfoReplyV2),
    }
}

impl Default for DcInfoReply {
    fn default() -> Self {
        Self::V2(DcInfoReplyV2::default())
    }
}

/// A domain controller of a domain, from `IDL_DRSDomainControllerInfo` level 2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainController {
    pub netbios_name: Option<String>,
    pub dns_host_name: Option<String>,
    pub site_name: Option<String>,
    /// The distinguished names of its site, computer, server and `nTDSDSA` objects.
    pub site_object_name: Option<String>,
    pub computer_object_name: Option<String>,
    pub server_object_name: Option<String>,
    pub ntds_dsa_object_name: Option<String>,
    pub is_pdc: bool,
    pub ds_enabled: bool,
    pub is_gc: bool,
    pub ntds_dsa_object_guid: Uuid,
}

impl From<DcInfo2> for DomainController {
    fn from(i: DcInfo2) -> Self {
        Self {
            netbios_name: i.netbios_name.map(|s| s.0),
            dns_host_name: i.dns_host_name.map(|s| s.0),
            site_name: i.site_name.map(|s| s.0),
            site_object_name: i.site_object_name.map(|s| s.0),
            computer_object_name: i.computer_object_name.map(|s| s.0),
            server_object_name: i.server_object_name.map(|s| s.0),
            ntds_dsa_object_name: i.ntds_dsa_object_name.map(|s| s.0),
            is_pdc: i.is_pdc != 0,
            ds_enabled: i.ds_enabled != 0,
            is_gc: i.is_gc != 0,
            ntds_dsa_object_guid: i.ntds_dsa_object_guid,
        }
    }
}

impl From<DcInfo1> for DomainController {
    fn from(i: DcInfo1) -> Self {
        Self {
            netbios_name: i.netbios_name.map(|s| s.0),
            dns_host_name: i.dns_host_name.map(|s| s.0),
            site_name: i.site_name.map(|s| s.0),
            computer_object_name: i.computer_object_name.map(|s| s.0),
            server_object_name: i.server_object_name.map(|s| s.0),
            is_pdc: i.is_pdc != 0,
            ds_enabled: i.ds_enabled != 0,
            ..Self::default()
        }
    }
}

/// `IDL_DRSDomainControllerInfo` request at `InfoLevel` 2 for the domain `domain` (DNS or NetBIOS name).
pub fn domain_controller_info_stub(syntax: NdrSyntax, handle: &ContextHandle, domain: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&1u32)?;
    e.write_value(&DcInfoRequest::V1(DcInfoRequestV1 {
        domain: Some(WideString::from(domain)),
        info_level: 2,
    }))?;
    Ok(e.into_inner())
}

/// `IDL_DRSDomainControllerInfo` response: the domain controllers and the Win32 status.
pub fn domain_controller_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<DomainController>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let _version: u32 = d.read_value()?;
    let reply: DcInfoReply = d.read_value()?;
    let status = d.read_value()?;
    let dcs = match reply {
        DcInfoReply::V1(r) => r.items.unwrap_or_default().into_iter().map(Into::into).collect(),
        DcInfoReply::V2(r) => r.items.unwrap_or_default().into_iter().map(Into::into).collect(),
    };
    Ok((dcs, status))
}
