//! Active Directory controls ([MS-ADTS] 3.1.1.3.4.1) and capabilities (3.1.1.3.4.3).
//!
//! The constants keep the names of the specification. Paged results, server-side sorting and virtual list
//! views, which Active Directory implements from RFCs, are in [`crate::controls`].
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use bitflags::bitflags;
use ironldap_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, Tag, TagClass, WriteBuf};

use crate::ResultCode;
use crate::common::{parse_decimal, read_bytes, read_string};
use crate::controls::{ControlValue, marker_control, required, sequence_of_value, sequence_value};

pub use crate::controls::{
    PAGED_RESULTS_OID as LDAP_PAGED_RESULT_OID_STRING, SORT_REQUEST_OID as LDAP_SERVER_SORT_OID,
    SORT_RESPONSE_OID as LDAP_SERVER_RESP_SORT_OID, VLV_REQUEST_OID as LDAP_CONTROL_VLVREQUEST,
    VLV_RESPONSE_OID as LDAP_CONTROL_VLVRESPONSE,
};

pub const LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID: &str = "1.2.840.113556.1.4.521";
pub const LDAP_SERVER_DIRSYNC_OID: &str = "1.2.840.113556.1.4.841";
pub const LDAP_SERVER_DOMAIN_SCOPE_OID: &str = "1.2.840.113556.1.4.1339";
pub const LDAP_SERVER_EXTENDED_DN_OID: &str = "1.2.840.113556.1.4.529";
pub const LDAP_SERVER_GET_STATS_OID: &str = "1.2.840.113556.1.4.970";
pub const LDAP_SERVER_LAZY_COMMIT_OID: &str = "1.2.840.113556.1.4.619";
pub const LDAP_SERVER_PERMISSIVE_MODIFY_OID: &str = "1.2.840.113556.1.4.1413";
pub const LDAP_SERVER_NOTIFICATION_OID: &str = "1.2.840.113556.1.4.528";
pub const LDAP_SERVER_SD_FLAGS_OID: &str = "1.2.840.113556.1.4.801";
pub const LDAP_SERVER_SEARCH_OPTIONS_OID: &str = "1.2.840.113556.1.4.1340";
pub const LDAP_SERVER_SHOW_DELETED_OID: &str = "1.2.840.113556.1.4.417";
pub const LDAP_SERVER_TREE_DELETE_OID: &str = "1.2.840.113556.1.4.805";
pub const LDAP_SERVER_VERIFY_NAME_OID: &str = "1.2.840.113556.1.4.1338";
pub const LDAP_SERVER_ASQ_OID: &str = "1.2.840.113556.1.4.1504";
pub const LDAP_SERVER_QUOTA_CONTROL_OID: &str = "1.2.840.113556.1.4.1852";
/// Not a control: advertised in `supportedControl` to signal range retrieval of multivalued attributes.
pub const LDAP_SERVER_RANGE_OPTION_OID: &str = "1.2.840.113556.1.4.802";
pub const LDAP_SERVER_SHUTDOWN_NOTIFY_OID: &str = "1.2.840.113556.1.4.1907";
pub const LDAP_SERVER_FORCE_UPDATE_OID: &str = "1.2.840.113556.1.4.1974";
pub const LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID: &str = "1.2.840.113556.1.4.1948";
pub const LDAP_SERVER_RODC_DCPROMO_OID: &str = "1.2.840.113556.1.4.1341";
pub const LDAP_SERVER_DN_INPUT_OID: &str = "1.2.840.113556.1.4.2026";
pub const LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID: &str = "1.2.840.113556.1.4.2065";
pub const LDAP_SERVER_SHOW_RECYCLED_OID: &str = "1.2.840.113556.1.4.2064";
pub const LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID: &str = "1.2.840.113556.1.4.2066";
pub const LDAP_SERVER_DIRSYNC_EX_OID: &str = "1.2.840.113556.1.4.2090";
pub const LDAP_SERVER_UPDATE_STATS_OID: &str = "1.2.840.113556.1.4.2205";
pub const LDAP_SERVER_TREE_DELETE_EX_OID: &str = "1.2.840.113556.1.4.2204";
pub const LDAP_SERVER_SEARCH_HINTS_OID: &str = "1.2.840.113556.1.4.2206";
pub const LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID: &str = "1.2.840.113556.1.4.2211";
pub const LDAP_SERVER_POLICY_HINTS_OID: &str = "1.2.840.113556.1.4.2239";
pub const LDAP_SERVER_SET_OWNER_OID: &str = "1.2.840.113556.1.4.2255";
pub const LDAP_SERVER_BYPASS_QUOTA_OID: &str = "1.2.840.113556.1.4.2256";
pub const LDAP_SERVER_LINK_TTL_OID: &str = "1.2.840.113556.1.4.2309";
pub const LDAP_SERVER_SET_CORRELATION_ID_OID: &str = "1.2.840.113556.1.4.2330";
pub const LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID: &str = "1.2.840.113556.1.4.2354";

/// Search hint "Require Sort Index" of [`SearchHints`].
pub const REQUIRE_SORT_INDEX_HINT_OID: &str = "1.2.840.113556.1.4.2207";
/// Search hint "Soft Size Limit" of [`SearchHints`].
pub const SOFT_SIZE_LIMIT_HINT_OID: &str = "1.2.840.113556.1.4.2210";

// Capabilities advertised in the rootDSE `supportedCapabilities` attribute ([MS-ADTS] 3.1.1.3.4.3).
pub const LDAP_CAP_ACTIVE_DIRECTORY_OID: &str = "1.2.840.113556.1.4.800";
/// A client can bind again on a connection with a SASL security layer ([MS-ADTS] 5.1.1.1.2).
pub const LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID: &str = "1.2.840.113556.1.4.1791";
pub const LDAP_CAP_ACTIVE_DIRECTORY_V51_OID: &str = "1.2.840.113556.1.4.1670";
pub const LDAP_CAP_ACTIVE_DIRECTORY_ADAM_DIGEST_OID: &str = "1.2.840.113556.1.4.1880";
pub const LDAP_CAP_ACTIVE_DIRECTORY_ADAM_OID: &str = "1.2.840.113556.1.4.1851";
pub const LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID: &str = "1.2.840.113556.1.4.1920";
pub const LDAP_CAP_ACTIVE_DIRECTORY_V60_OID: &str = "1.2.840.113556.1.4.1935";
pub const LDAP_CAP_ACTIVE_DIRECTORY_V61_R2_OID: &str = "1.2.840.113556.1.4.2080";
pub const LDAP_CAP_ACTIVE_DIRECTORY_W8_OID: &str = "1.2.840.113556.1.4.2237";

/// Writes a 32-bit flags field as the `INTEGER` Windows sends: the bits as a signed 32-bit value, so that
/// `0x8000_0000` is encoded on four bytes.
fn write_flags(dst: &mut WriteBuf, bits: u32) {
    dst.write_integer(Tag::INTEGER, i64::from(i32::from_ne_bytes(bits.to_ne_bytes())));
}

/// Reads a 32-bit flags field, accepting the signed and the unsigned interpretation.
fn read_flags(src: &mut ReadCursor<'_>, context: &'static str) -> DecodeResult<u32> {
    let value = src.read_integer(Tag::INTEGER)?;
    if let Ok(v) = u32::try_from(value) {
        Ok(v)
    } else if let Ok(v) = i32::try_from(value) {
        Ok(u32::from_ne_bytes(v.to_ne_bytes()))
    } else {
        Err(DecodeError::invalid_field(
            context,
            "Flags",
            format!("{value} does not fit 32 bits"),
        ))
    }
}

fn read_u32(src: &mut ReadCursor<'_>, context: &'static str, field: &'static str) -> DecodeResult<u32> {
    let value = src.read_integer(Tag::INTEGER)?;
    u32::try_from(value).map_err(|_| DecodeError::invalid_field(context, field, format!("{value} is out of range")))
}

fn utf8(bytes: &[u8], context: &'static str, field: &'static str) -> DecodeResult<String> {
    core::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| DecodeError::invalid_field(context, field, e.to_string()))
}

marker_control!(
    /// `LDAP_SERVER_SHOW_DELETED_OID`: tombstones and deleted-objects are visible to the operation.
    ShowDeleted,
    LDAP_SERVER_SHOW_DELETED_OID
);
marker_control!(
    /// `LDAP_SERVER_SHOW_RECYCLED_OID`: tombstones, deleted-objects and recycled-objects are visible.
    ShowRecycled,
    LDAP_SERVER_SHOW_RECYCLED_OID
);
marker_control!(
    /// `LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID`: link values referring to deleted-objects are visible.
    ShowDeactivatedLink,
    LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID
);
marker_control!(
    /// `LDAP_SERVER_LAZY_COMMIT_OID`: the DC may trade durability of updates for performance.
    LazyCommit,
    LDAP_SERVER_LAZY_COMMIT_OID
);
marker_control!(
    /// `LDAP_SERVER_TREE_DELETE_OID`: a delete removes the whole subtree.
    TreeDelete,
    LDAP_SERVER_TREE_DELETE_OID
);
marker_control!(
    /// `LDAP_SERVER_NOTIFICATION_OID`: a search that returns entries as they change.
    Notification,
    LDAP_SERVER_NOTIFICATION_OID
);
marker_control!(
    /// `LDAP_SERVER_PERMISSIVE_MODIFY_OID`: adding a present value or removing an absent one succeeds.
    PermissiveModify,
    LDAP_SERVER_PERMISSIVE_MODIFY_OID
);
marker_control!(
    /// `LDAP_SERVER_SHUTDOWN_NOTIFY_OID`: notifies the client when the DC shuts down.
    ShutdownNotify,
    LDAP_SERVER_SHUTDOWN_NOTIFY_OID
);
marker_control!(
    /// `LDAP_SERVER_FORCE_UPDATE_OID`: performs an update even when it changes nothing.
    ForceUpdate,
    LDAP_SERVER_FORCE_UPDATE_OID
);
marker_control!(
    /// `LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID`: no error for a range starting past the last link value.
    RangeRetrievalNoErr,
    LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID
);
marker_control!(
    /// `LDAP_SERVER_RODC_DCPROMO_OID`: used when promoting an RODC.
    RodcDcpromo,
    LDAP_SERVER_RODC_DCPROMO_OID
);
marker_control!(
    /// `LDAP_SERVER_BYPASS_QUOTA_OID`: quota limits do not apply to an add.
    BypassQuota,
    LDAP_SERVER_BYPASS_QUOTA_OID
);
marker_control!(
    /// `LDAP_SERVER_LINK_TTL_OID`: link values with an expiry time are returned as TTL-DNs.
    LinkTtl,
    LDAP_SERVER_LINK_TTL_OID
);
marker_control!(
    /// `LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID`: asks the DC for implementation-defined troubleshooting.
    ThreadTraceOverride,
    LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID
);
marker_control!(
    /// `LDAP_SERVER_UPDATE_STATS_OID`, as a request: the response carries [`UpdateStatsResponse`].
    UpdateStats,
    LDAP_SERVER_UPDATE_STATS_OID
);

/// `LDAP_SERVER_DOMAIN_SCOPE_OID`: no continuation references are generated.
///
/// Sent with a zero-length value, as the specification requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DomainScope;

impl ControlValue for DomainScope {
    const OID: &'static str = LDAP_SERVER_DOMAIN_SCOPE_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        Ok(Some(Vec::new()))
    }

    fn decode_value(_value: Option<&[u8]>) -> DecodeResult<Self> {
        Ok(Self)
    }
}

bitflags! {
    /// `SECURITY_INFORMATION` bits of [`SdFlags`]: the parts of a security descriptor to read or write.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SecurityInformation: u32 {
        const OWNER = 0x1;
        const GROUP = 0x2;
        const DACL = 0x4;
        const SACL = 0x8;
    }
}

/// `LDAP_SERVER_SD_FLAGS_OID`: which parts of `nTSecurityDescriptor` a search returns or a modify sets.
///
/// No flags means all four parts. Reading the SACL needs `SeSecurityPrivilege`, so a search for the
/// descriptor usually asks for `OWNER | GROUP | DACL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SdFlags {
    pub flags: SecurityInformation,
}

impl ControlValue for SdFlags {
    const OID: &'static str = LDAP_SERVER_SD_FLAGS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            write_flags(dst, self.flags.bits());
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "SdFlags", |c| {
            Ok(Self {
                flags: SecurityInformation::from_bits_retain(read_flags(c, "SdFlags")?),
            })
        })
    }
}

bitflags! {
    /// Flags of [`SearchOptions`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct SearchOptionsFlags: u32 {
        /// `SERVER_SEARCH_FLAG_DOMAIN_SCOPE`: no continuation references.
        const DOMAIN_SCOPE = 0x1;
        /// `SERVER_SEARCH_FLAG_PHANTOM_ROOT`: search every NC replica under the base, even if the base is not
        /// instantiated on the DC.
        const PHANTOM_ROOT = 0x2;
    }
}

/// `LDAP_SERVER_SEARCH_OPTIONS_OID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SearchOptions {
    pub flags: SearchOptionsFlags,
}

impl ControlValue for SearchOptions {
    const OID: &'static str = LDAP_SERVER_SEARCH_OPTIONS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            write_flags(dst, self.flags.bits());
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "SearchOptions", |c| {
            Ok(Self {
                flags: SearchOptionsFlags::from_bits_retain(read_flags(c, "SearchOptions")?),
            })
        })
    }
}

bitflags! {
    /// Flags of [`DirSyncRequest`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct DirSyncFlags: u32 {
        /// `LDAP_DIRSYNC_OBJECT_SECURITY`: only return what the caller can otherwise read.
        const OBJECT_SECURITY = 0x0000_0001;
        /// `LDAP_DIRSYNC_ANCESTORS_FIRST_ORDER`: parents before children.
        const ANCESTORS_FIRST_ORDER = 0x0000_0800;
        /// `LDAP_DIRSYNC_PUBLIC_DATA_ONLY`: accepted, no effect.
        const PUBLIC_DATA_ONLY = 0x0000_2000;
        /// `LDAP_DIRSYNC_INCREMENTAL_VALUES`: only the changed values of forward links.
        const INCREMENTAL_VALUES = 0x8000_0000;
    }
}

/// The value of DirSync requests: `DirSyncRequestValue`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DirSyncRequestValue {
    pub flags: DirSyncFlags,
    /// `MaxBytes`: the reply size limit; values under `0x100000` mean `0x100000`.
    pub max_bytes: u32,
    /// `Cookie`: empty on the first search, then the `CookieServer` of the last response.
    pub cookie: Vec<u8>,
}

impl DirSyncRequestValue {
    const CTX: &'static str = "DirSyncRequest";

    fn encode(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            write_flags(dst, self.flags.bits());
            dst.write_integer(Tag::INTEGER, i64::from(self.max_bytes));
            dst.write_octet_string(Tag::OCTET_STRING, &self.cookie);
            Ok(())
        })
    }

    fn decode(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, Self::CTX, |c| {
            Ok(Self {
                flags: DirSyncFlags::from_bits_retain(read_flags(c, Self::CTX)?),
                max_bytes: read_u32(c, Self::CTX, "MaxBytes")?,
                cookie: read_bytes(c, Tag::OCTET_STRING)?,
            })
        })
    }
}

/// `LDAP_SERVER_DIRSYNC_OID`: a search returning the changes since the cookie. The response carries
/// [`DirSyncResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DirSyncRequest(pub DirSyncRequestValue);

impl ControlValue for DirSyncRequest {
    const OID: &'static str = LDAP_SERVER_DIRSYNC_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        self.0.encode()
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        DirSyncRequestValue::decode(value).map(Self)
    }
}

/// `LDAP_SERVER_DIRSYNC_EX_OID`: as [`DirSyncRequest`], but returns the unchanged requested attributes too.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DirSyncExRequest(pub DirSyncRequestValue);

impl ControlValue for DirSyncExRequest {
    const OID: &'static str = LDAP_SERVER_DIRSYNC_EX_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        self.0.encode()
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        DirSyncRequestValue::decode(value).map(Self)
    }
}

/// The response control of a DirSync search (`DirSyncResponseValue`), under either DirSync OID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DirSyncResponse {
    /// `MoreResults`: there are more changes to retrieve.
    pub more_results: bool,
    /// `CookieServer`: the cookie of the next DirSync search.
    pub cookie: Vec<u8>,
}

impl ControlValue for DirSyncResponse {
    const OID: &'static str = LDAP_SERVER_DIRSYNC_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            dst.write_integer(Tag::INTEGER, i64::from(self.more_results));
            dst.write_integer(Tag::INTEGER, 0);
            dst.write_octet_string(Tag::OCTET_STRING, &self.cookie);
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "DirSyncResponse", |c| {
            let more_results = c.read_integer(Tag::INTEGER)? != 0;
            c.read_integer(Tag::INTEGER)?;
            Ok(Self {
                more_results,
                cookie: read_bytes(c, Tag::OCTET_STRING)?,
            })
        })
    }

    fn matches_oid(oid: &str) -> bool {
        oid == LDAP_SERVER_DIRSYNC_OID || oid == LDAP_SERVER_DIRSYNC_EX_OID
    }
}

/// The format of the GUID and SID of extended DNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedDnFormat {
    /// `Flag` 0: hexadecimal of the binary values.
    Hex,
    /// `Flag` 1: dashed GUID string and SDDL SID string (`S-1-5-…`).
    String,
}

/// `LDAP_SERVER_EXTENDED_DN_OID`: DNs are returned as `<GUID=…>;<SID=…>;dn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ExtendedDn {
    /// `None` omits the value (as for Windows 2000), which means [`ExtendedDnFormat::Hex`].
    pub format: Option<ExtendedDnFormat>,
}

impl ControlValue for ExtendedDn {
    const OID: &'static str = LDAP_SERVER_EXTENDED_DN_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        match self.format {
            None => Ok(None),
            Some(format) => sequence_value(|dst| {
                dst.write_integer(Tag::INTEGER, i64::from(format == ExtendedDnFormat::String));
                Ok(())
            }),
        }
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        if value.is_none() {
            return Ok(Self { format: None });
        }
        sequence_of_value(value, "ExtendedDn", |c| {
            let format = match c.read_integer(Tag::INTEGER)? {
                0 => ExtendedDnFormat::Hex,
                1 => ExtendedDnFormat::String,
                other => {
                    return Err(DecodeError::invalid_field(
                        "ExtendedDn",
                        "Flag",
                        format!("unknown value {other}"),
                    ));
                }
            };
            Ok(Self { format: Some(format) })
        })
    }
}

bitflags! {
    /// Request values of [`GetStats`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct GetStatsFlags: u32 {
        /// `SO_STATS`: run the search and return statistics.
        const STATS = 0x1;
        /// `SO_ONLY_OPTIMIZE`: return how the search would run, without results.
        const ONLY_OPTIMIZE = 0x2;
        /// `SO_EXTENDED_FMT`: statistics in the named format (`StatsResponseValueV4`).
        const EXTENDED_FMT = 0x4;
    }
}

/// `LDAP_SERVER_GET_STATS_OID`, as a request: the response carries [`GetStatsResponse`].
///
/// The value is a 32-bit unsigned integer that is not BER-encoded, sent little-endian: checked against a
/// Windows Server domain controller, which answers `SO_STATS | SO_EXTENDED_FMT` (`05 00 00 00`) in the named
/// format, and ignores a BER `INTEGER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GetStats {
    /// `None` omits the value, which means `SO_STATS`.
    pub flags: Option<GetStatsFlags>,
}

impl ControlValue for GetStats {
    const OID: &'static str = LDAP_SERVER_GET_STATS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        Ok(self.flags.map(|f| f.bits().to_le_bytes().to_vec()))
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        let Some(value) = value else {
            return Ok(Self { flags: None });
        };
        let bytes: [u8; 4] = value
            .try_into()
            .map_err(|_| DecodeError::invalid_field("GetStats", "controlValue", "not a 32-bit integer"))?;
        Ok(Self {
            flags: Some(GetStatsFlags::from_bits_retain(u32::from_le_bytes(bytes))),
        })
    }
}

/// The identifier of a statistic of [`GetStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StatName {
    /// The positional formats (V1 to V3) identify a statistic by an integer tag.
    Tag(i64),
    /// The extended format (V4) names it.
    Name(String),
}

/// The value of a statistic of [`GetStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StatValue {
    Integer(i64),
    String(Vec<u8>),
}

/// One statistic of [`GetStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stat {
    pub name: StatName,
    pub value: StatValue,
}

/// `LDAP_SERVER_GET_STATS_OID`, as a response: `StatsResponseValueV1` to `V4`.
///
/// The positional formats are kept as (tag, value) pairs; their meaning depends on the DC version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct GetStatsResponse {
    pub stats: Vec<Stat>,
}

impl ControlValue for GetStatsResponse {
    const OID: &'static str = LDAP_SERVER_GET_STATS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        let write_value = |dst: &mut WriteBuf, value: &StatValue, named: bool| match value {
            StatValue::Integer(i) => dst.write_integer(if named { Tag::context(0, false) } else { Tag::INTEGER }, *i),
            StatValue::String(s) => {
                dst.write_octet_string(
                    if named {
                        Tag::context(1, false)
                    } else {
                        Tag::OCTET_STRING
                    },
                    s,
                );
            }
        };
        sequence_value(|dst| {
            for stat in &self.stats {
                match &stat.name {
                    StatName::Tag(tag) => {
                        dst.write_integer(Tag::INTEGER, *tag);
                        write_value(dst, &stat.value, false);
                    }
                    StatName::Name(name) => dst.write_constructed(Tag::SEQUENCE, |dst| {
                        dst.write_octet_string(Tag::OCTET_STRING, name.as_bytes());
                        write_value(dst, &stat.value, true);
                        Ok(())
                    })?,
                }
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        const CTX: &str = "GetStatsResponse";
        sequence_of_value(value, CTX, |c| {
            let mut stats = Vec::new();
            while !c.is_empty() {
                if let Some(mut s) = c.read_optional(Tag::SEQUENCE)? {
                    let name = StatName::Name(read_string(&mut s, Tag::OCTET_STRING)?);
                    let (tag, mut v) = s.read_tlv()?;
                    let value = match (tag.class, tag.number) {
                        (TagClass::ContextSpecific, 0) => {
                            StatValue::Integer(ironldap_core::ber::decode_integer(v.read_remaining())?)
                        }
                        (TagClass::ContextSpecific, 1) => StatValue::String(v.read_remaining().to_vec()),
                        _ => {
                            return Err(DecodeError::invalid_field(
                                CTX,
                                "statistic",
                                format!("unexpected {tag}"),
                            ));
                        }
                    };
                    stats.push(Stat { name, value });
                } else {
                    let name = StatName::Tag(c.read_integer(Tag::INTEGER)?);
                    let value = if c.next_is(Tag::OCTET_STRING) {
                        StatValue::String(read_bytes(c, Tag::OCTET_STRING)?)
                    } else {
                        StatValue::Integer(c.read_integer(Tag::INTEGER)?)
                    };
                    stats.push(Stat { name, value });
                }
            }
            Ok(Self { stats })
        })
    }
}

/// `LDAP_SERVER_VERIFY_NAME_OID`: the GC an add or modify uses to verify DN-valued attributes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct VerifyName {
    /// `Flags`: ignored by the DC.
    pub flags: u32,
    /// `ServerName`: FQDN of the GC, sent as UTF-16LE.
    pub server_name: String,
}

impl ControlValue for VerifyName {
    const OID: &'static str = LDAP_SERVER_VERIFY_NAME_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        let name: Vec<u8> = self.server_name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        sequence_value(|dst| {
            write_flags(dst, self.flags);
            dst.write_octet_string(Tag::OCTET_STRING, &name);
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        const CTX: &str = "VerifyName";
        sequence_of_value(value, CTX, |c| {
            let flags = read_flags(c, CTX)?;
            let bytes = c.read_octet_string(Tag::OCTET_STRING)?;
            let (units, rest) = bytes.as_chunks::<2>();
            if !rest.is_empty() {
                return Err(DecodeError::invalid_field(CTX, "ServerName", "odd UTF-16 byte length"));
            }
            let server_name = char::decode_utf16(units.iter().map(|u| u16::from_le_bytes(*u)))
                .collect::<Result<String, _>>()
                .map_err(|e| DecodeError::invalid_field(CTX, "ServerName", e.to_string()))?;
            Ok(Self { flags, server_name })
        })
    }
}

/// `LDAP_SERVER_ASQ_OID`, as a request: an attribute scoped query, which searches the objects named by a
/// DN-valued attribute of the base. The response carries [`AsqResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Asq {
    pub source_attribute: String,
}

impl ControlValue for Asq {
    const OID: &'static str = LDAP_SERVER_ASQ_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            dst.write_octet_string(Tag::OCTET_STRING, self.source_attribute.as_bytes());
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "Asq", |c| {
            Ok(Self {
                source_attribute: read_string(c, Tag::OCTET_STRING)?,
            })
        })
    }
}

/// `LDAP_SERVER_ASQ_OID`, as a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AsqResponse {
    /// `searchResults`: `success`, `invalidAttributeSyntax`, `unwillingToPerform` or `affectsMultipleDSAs`.
    pub result: ResultCode,
}

impl ControlValue for AsqResponse {
    const OID: &'static str = LDAP_SERVER_ASQ_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            self.result.write(dst);
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "AsqResponse", |c| {
            Ok(Self {
                result: ResultCode::read(c)?,
            })
        })
    }
}

/// `LDAP_SERVER_QUOTA_CONTROL_OID`: retrieve the quota of another security principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Quota {
    /// `querySID`: the binary SID of the principal.
    pub query_sid: Vec<u8>,
}

impl ControlValue for Quota {
    const OID: &'static str = LDAP_SERVER_QUOTA_CONTROL_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            dst.write_octet_string(Tag::OCTET_STRING, &self.query_sid);
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "Quota", |c| {
            Ok(Self {
                query_sid: read_bytes(c, Tag::OCTET_STRING)?,
            })
        })
    }
}

/// `LDAP_SERVER_DN_INPUT_OID`: the DN of a principal, used to read `msDS-IsUserCachableAtRodc`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DnInput {
    pub input_dn: String,
}

impl ControlValue for DnInput {
    const OID: &'static str = LDAP_SERVER_DN_INPUT_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            dst.write_octet_string(Tag::OCTET_STRING, self.input_dn.as_bytes());
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "DnInput", |c| {
            Ok(Self {
                input_dn: read_string(c, Tag::OCTET_STRING)?,
            })
        })
    }
}

fn encode_policy_hints(flags: u32) -> EncodeResult<Option<Vec<u8>>> {
    sequence_value(|dst| {
        write_flags(dst, flags);
        Ok(())
    })
}

fn decode_policy_hints(value: Option<&[u8]>) -> DecodeResult<u32> {
    sequence_of_value(value, "PolicyHints", |c| read_flags(c, "PolicyHints"))
}

/// `LDAP_SERVER_POLICY_HINTS_OID`: with `flags` 1, a password set enforces the history and age policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PolicyHints {
    pub flags: u32,
}

impl PolicyHints {
    /// Flags value that enforces the password history and age policies.
    pub const ENFORCE: u32 = 0x1;
}

impl ControlValue for PolicyHints {
    const OID: &'static str = LDAP_SERVER_POLICY_HINTS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        encode_policy_hints(self.flags)
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        decode_policy_hints(value).map(|flags| Self { flags })
    }
}

/// `LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID`: [`PolicyHints`] for DCs without the newer OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PolicyHintsDeprecated {
    pub flags: u32,
}

impl ControlValue for PolicyHintsDeprecated {
    const OID: &'static str = LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        encode_policy_hints(self.flags)
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        decode_policy_hints(value).map(|flags| Self { flags })
    }
}

/// One statistic of [`UpdateStatsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct UpdateStat {
    pub stat_id: String,
    pub stat_value: Vec<u8>,
}

/// `LDAP_SERVER_UPDATE_STATS_OID`, as a response: `UpdateStatsResponseValue`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct UpdateStatsResponse {
    pub stats: Vec<UpdateStat>,
}

impl ControlValue for UpdateStatsResponse {
    const OID: &'static str = LDAP_SERVER_UPDATE_STATS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            for stat in &self.stats {
                dst.write_constructed(Tag::SEQUENCE, |dst| {
                    dst.write_octet_string(Tag::OCTET_STRING, stat.stat_id.as_bytes());
                    dst.write_octet_string(Tag::OCTET_STRING, &stat.stat_value);
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "UpdateStatsResponse", |c| {
            let mut stats = Vec::new();
            while !c.is_empty() {
                let mut s = c.read_element(Tag::SEQUENCE)?;
                stats.push(UpdateStat {
                    stat_id: read_string(&mut s, Tag::OCTET_STRING)?,
                    stat_value: read_bytes(&mut s, Tag::OCTET_STRING)?,
                });
            }
            Ok(Self { stats })
        })
    }
}

/// `LDAP_SERVER_TREE_DELETE_EX_OID`: a subtree delete of at most `count_of_objects_to_delete` objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TreeDeleteEx {
    pub count_of_objects_to_delete: u32,
}

impl ControlValue for TreeDeleteEx {
    const OID: &'static str = LDAP_SERVER_TREE_DELETE_EX_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            dst.write_integer(Tag::INTEGER, i64::from(self.count_of_objects_to_delete));
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "TreeDeleteEx", |c| {
            Ok(Self {
                count_of_objects_to_delete: read_u32(c, "TreeDeleteEx", "countOfObjectsToDelete")?,
            })
        })
    }
}

/// One hint of [`SearchHints`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SearchHint {
    pub hint_id: String,
    /// The BER-encoded value of the hint.
    pub hint_value: Vec<u8>,
}

impl SearchHint {
    /// "Require Sort Index": sort with an index over the attribute of the sort control.
    pub fn require_sort_index(index_only: bool) -> Self {
        let mut buf = WriteBuf::new();
        // A closure that cannot fail.
        let _ = buf.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_boolean(Tag::BOOLEAN, index_only);
            Ok(())
        });
        Self {
            hint_id: REQUIRE_SORT_INDEX_HINT_OID.to_owned(),
            hint_value: buf.into_inner(),
        }
    }

    /// "Soft Size Limit": with a sort control, return at most `limit` entries.
    pub fn soft_size_limit(limit: u32) -> Self {
        let mut buf = WriteBuf::new();
        // A closure that cannot fail.
        let _ = buf.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_integer(Tag::INTEGER, i64::from(limit));
            Ok(())
        });
        Self {
            hint_id: SOFT_SIZE_LIMIT_HINT_OID.to_owned(),
            hint_value: buf.into_inner(),
        }
    }
}

/// `LDAP_SERVER_SEARCH_HINTS_OID`: hints on how to run a search.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SearchHints {
    pub hints: Vec<SearchHint>,
}

impl ControlValue for SearchHints {
    const OID: &'static str = LDAP_SERVER_SEARCH_HINTS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            for hint in &self.hints {
                dst.write_constructed(Tag::SEQUENCE, |dst| {
                    dst.write_octet_string(Tag::OCTET_STRING, hint.hint_id.as_bytes());
                    dst.write_octet_string(Tag::OCTET_STRING, &hint.hint_value);
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "SearchHints", |c| {
            let mut hints = Vec::new();
            while !c.is_empty() {
                let mut h = c.read_element(Tag::SEQUENCE)?;
                hints.push(SearchHint {
                    hint_id: read_string(&mut h, Tag::OCTET_STRING)?,
                    hint_value: read_bytes(&mut h, Tag::OCTET_STRING)?,
                });
            }
            Ok(Self { hints })
        })
    }
}

/// `LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID`: a successful search returning fewer than `min` or more than
/// `max` entries fails with `constraintViolation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ExpectedEntryCount {
    pub min: u32,
    pub max: u32,
}

impl ControlValue for ExpectedEntryCount {
    const OID: &'static str = LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            dst.write_integer(Tag::INTEGER, i64::from(self.min));
            dst.write_integer(Tag::INTEGER, i64::from(self.max));
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        const CTX: &str = "ExpectedEntryCount";
        sequence_of_value(value, CTX, |c| {
            Ok(Self {
                min: read_u32(c, CTX, "searchEntriesMin")?,
                max: read_u32(c, CTX, "searchEntriesMax")?,
            })
        })
    }
}

/// `LDAP_SERVER_SET_OWNER_OID`: the owner of an object being added.
///
/// The value is the SDDL form of the SID as raw UTF-8, not BER-encoded. [MS-ADTS] 3.1.1.3.4.1.34 describes a
/// BER `OCTET STRING`, but Windows Server refuses that (and a `SEQUENCE` around it) with
/// `ERROR_INVALID_PARAMETER`, and applies the raw string: checked against a Windows Server domain controller.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SetOwner {
    /// SDDL SID string, such as `S-1-5-21-…-500`.
    pub sid: String,
}

impl ControlValue for SetOwner {
    const OID: &'static str = LDAP_SERVER_SET_OWNER_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        Ok(Some(self.sid.as_bytes().to_vec()))
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        Ok(Self {
            sid: utf8(required(value, "SetOwner")?, "SetOwner", "SID")?,
        })
    }
}

/// `LDAP_SERVER_SET_CORRELATION_ID_OID`: an identifier for troubleshooting, sent as 16 raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SetCorrelationId {
    pub id: [u8; 16],
}

impl ControlValue for SetCorrelationId {
    const OID: &'static str = LDAP_SERVER_SET_CORRELATION_ID_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        Ok(Some(self.id.to_vec()))
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        let id = required(value, "SetCorrelationId")?
            .try_into()
            .map_err(|_| DecodeError::invalid_field("SetCorrelationId", "controlValue", "not 16 bytes"))?;
        Ok(Self { id })
    }
}

/// `LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID`: a modify DN that moves an object to another domain.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct CrossDomainMoveTarget {
    /// FQDN of a DC of the target domain, sent as raw UTF-8 (not BER-encoded).
    pub dc_name: String,
}

impl ControlValue for CrossDomainMoveTarget {
    const OID: &'static str = LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        Ok(Some(self.dc_name.as_bytes().to_vec()))
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        Ok(Self {
            dc_name: utf8(
                required(value, "CrossDomainMoveTarget")?,
                "CrossDomainMoveTarget",
                "dcName",
            )?,
        })
    }
}

/// The attribute that holds a password in Active Directory, written as the quoted password in UTF-16LE
/// ([MS-ADTS] 3.1.1.3.1.5.1). Domain controllers accept the write only over an encrypted connection (TLS, or a
/// SASL layer with confidentiality).
pub const UNICODE_PWD: &str = "unicodePwd";

/// Encodes a password as a `unicodePwd` value: the password between double quotes, in UTF-16LE.
pub fn encode_unicode_pwd(password: &str) -> Vec<u8> {
    core::iter::once('"')
        .chain(password.chars())
        .chain(core::iter::once('"'))
        .collect::<String>()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Decodes a `unicodePwd` value; `None` unless it is quoted UTF-16LE.
pub fn decode_unicode_pwd(value: &[u8]) -> Option<String> {
    decode_utf16(value)?
        .strip_prefix('"')?
        .strip_suffix('"')
        .map(str::to_owned)
}

pub(crate) fn decode_utf16(value: &[u8]) -> Option<String> {
    let (units, rest) = value.as_chunks::<2>();
    let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
    String::from_utf16(&units).ok().filter(|_| rest.is_empty())
}

impl crate::ModifyRequest {
    /// A password change ([MS-ADTS] 3.1.1.3.1.5.1): deletes the old `unicodePwd` value and adds the new one. Any
    /// user may change their own password this way, knowing the old one.
    pub fn change_password(object: impl Into<String>, old_password: &str, new_password: &str) -> Self {
        Self {
            object: object.into(),
            changes: vec![
                crate::Change::new(
                    crate::ModifyOperation::Delete,
                    crate::PartialAttribute::new(UNICODE_PWD, [encode_unicode_pwd(old_password)]),
                ),
                crate::Change::new(
                    crate::ModifyOperation::Add,
                    crate::PartialAttribute::new(UNICODE_PWD, [encode_unicode_pwd(new_password)]),
                ),
            ],
        }
    }

    /// A password reset ([MS-ADTS] 3.1.1.3.1.5.1): replaces `unicodePwd`, which needs the "Reset Password"
    /// right on the object.
    pub fn reset_password(object: impl Into<String>, new_password: &str) -> Self {
        Self {
            object: object.into(),
            changes: vec![crate::Change::new(
                crate::ModifyOperation::Replace,
                crate::PartialAttribute::new(UNICODE_PWD, [encode_unicode_pwd(new_password)]),
            )],
        }
    }
}

pub use crate::domains::{AccountName, DomainTrust, ForestDomain, TrustAttributes};
pub use crate::features::{OptionalFeature, OptionalFeatureFlags};
pub use crate::logon::LogonIdentity;
pub use crate::managed_password::{AccountPassword, LapsEncryptedPassword, LapsPassword, ManagedPassword};
pub use crate::netlogon::{DomainControllerFlags, NetlogonResponse};
pub use crate::principal::{Principal, PrincipalKind};
pub use crate::sites::{
    InvalidSiteName, InvalidSubnet, Schedule, Site, SiteLink, SiteLinkOptions, SiteOptions, SiteServer, SiteSettings,
    SiteSubnet, SiteTopology, SiteTransport, Subnet,
};
pub(crate) use crate::values::file_time;
pub use crate::values::{
    UserAccountControl, format_file_time, format_generalized_time, logon_error, parse_file_time,
    parse_generalized_time, win32_error,
};

/// The dashed string of an `objectGUID` value ([RFC 4122] 3, with the first three fields little-endian as
/// Windows stores them), such as `bdbfd4b3-453c-42ee-98e2-7b4a698a61b8`; `None` unless it has 16 bytes.
///
/// [RFC 4122]: https://www.rfc-editor.org/rfc/rfc4122
pub fn guid_string(guid: &[u8]) -> Option<String> {
    let guid: &[u8; 16] = guid.try_into().ok()?;
    let [a0, a1, a2, a3, b0, b1, c0, c1, rest @ ..] = *guid;
    let [d0, d1, e @ ..] = rest;
    let tail: String = e.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "{a3:02x}{a2:02x}{a1:02x}{a0:02x}-{b1:02x}{b0:02x}-{c1:02x}{c0:02x}-{d0:02x}{d1:02x}-{tail}"
    ))
}

/// The SDDL string of an `objectSid` value ([MS-DTYP] 2.4.2.1), such as `S-1-5-21-…-500`; `None` when the
/// bytes are not a SID.
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
pub fn sid_string(sid: &[u8]) -> Option<String> {
    let [revision, count, rest @ ..] = sid else {
        return None;
    };
    let (authority, sub_authorities) = rest.split_at_checked(6)?;
    if sub_authorities.len() != usize::from(*count) * 4 {
        return None;
    }
    let authority = authority
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut text = if authority < 1 << 32 {
        format!("S-{revision}-{authority}")
    } else {
        format!("S-{revision}-0x{authority:012X}")
    };
    for sub_authority in sub_authorities.as_chunks::<4>().0 {
        text.push_str(&format!("-{}", u32::from_le_bytes(*sub_authority)));
    }
    Some(text)
}

/// The bytes of a SID from its string form ([MS-DTYP] 2.4.2.1), `S-1-5-21-…-500`: the inverse of [`sid_string`].
/// `None` when the text is not a SID.
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
pub fn sid_from_string(text: &str) -> Option<Vec<u8>> {
    let mut parts = text.strip_prefix("S-").or_else(|| text.strip_prefix("s-"))?.split('-');
    let revision: u8 = parse_decimal(parts.next()?)?;
    let authority = parts.next()?;
    let authority = match authority.strip_prefix("0x").or_else(|| authority.strip_prefix("0X")) {
        Some(hex) if hex.starts_with('+') => return None,
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => parse_decimal(authority)?,
    };
    if authority >= 1 << 48 {
        return None;
    }
    let sub_authorities = parts.map(parse_decimal::<u32>).collect::<Option<Vec<_>>>()?;
    let count = u8::try_from(sub_authorities.len())
        .ok()
        .filter(|c| (1..=15).contains(c))?;
    let mut sid = vec![revision, count];
    sid.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub_authority in sub_authorities {
        sid.extend_from_slice(&sub_authority.to_le_bytes());
    }
    Some(sid)
}

/// A self-relative security descriptor ([MS-DTYP] 2.4.6) with `owner` (the bytes of a SID) as its owner: the
/// other parts of `descriptor` are kept; with no descriptor, one with only the owner. What
/// `LDAP_SERVER_SET_OWNER_OID` asks of an add. `None` when `descriptor` is malformed.
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
pub fn security_descriptor_with_owner(descriptor: Option<&[u8]>, owner: &[u8]) -> Option<Vec<u8>> {
    const SE_SELF_RELATIVE: u16 = 0x8000;
    const HEADER: usize = 20;
    let mut out = vec![0u8; HEADER];
    out[0] = 1;
    let mut parts: [Option<&[u8]>; 4] = [Some(owner), None, None, None];
    let mut control = SE_SELF_RELATIVE;
    if let Some(descriptor) = descriptor {
        let header = descriptor.get(..HEADER)?;
        out[0] = header[0];
        control |= u16::from_le_bytes([header[2], header[3]]);
        let offset = |at: usize| -> Option<usize> {
            let bytes: [u8; 4] = header.get(at..at + 4)?.try_into().ok()?;
            usize::try_from(u32::from_le_bytes(bytes)).ok()
        };
        // OffsetGroup, OffsetSacl and OffsetDacl: a SID's length from its SubAuthorityCount, an ACL's from its
        // AclSize.
        for (index, at, is_sid) in [(1, 8, true), (2, 12, false), (3, 16, false)] {
            let start = offset(at)?;
            if start == 0 {
                continue;
            }
            // An ACL is at least its 8-byte header (MS-DTYP 2.4.5).
            let length = if is_sid {
                8 + 4 * usize::from(*descriptor.get(start.checked_add(1)?)?)
            } else {
                let bytes: [u8; 2] = descriptor
                    .get(start.checked_add(2)?..start.checked_add(4)?)?
                    .try_into()
                    .ok()?;
                Some(usize::from(u16::from_le_bytes(bytes))).filter(|length| *length >= 8)?
            };
            parts[index] = Some(descriptor.get(start..start.checked_add(length)?)?);
        }
    }
    out[2..4].copy_from_slice(&control.to_le_bytes());
    // Owner, group, SACL and DACL in their header slots (4, 8, 12, 16).
    for (part, at) in parts.into_iter().zip([4usize, 8, 12, 16]) {
        let Some(part) = part else {
            continue;
        };
        let start = u32::try_from(out.len()).ok()?;
        out.extend_from_slice(part);
        out[at..at + 4].copy_from_slice(&start.to_le_bytes());
    }
    Some(out)
}

/// The extended form of a DN that [`ExtendedDn`] asks for: `<GUID=…>;<SID=…>;dn`, each part present when the
/// object has the attribute (`objectGUID`, `objectSid`), in hexadecimal or as strings.
pub fn extended_dn(format: ExtendedDnFormat, guid: Option<&[u8]>, sid: Option<&[u8]>, dn: &str) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut text = String::new();
    if let Some(guid) = guid {
        let value = match format {
            ExtendedDnFormat::Hex => Some(hex(guid)),
            ExtendedDnFormat::String => guid_string(guid),
        };
        if let Some(value) = value {
            text.push_str(&format!("<GUID={value}>;"));
        }
    }
    if let Some(sid) = sid {
        let value = match format {
            ExtendedDnFormat::Hex => Some(hex(sid)),
            ExtendedDnFormat::String => sid_string(sid),
        };
        if let Some(value) = value {
            text.push_str(&format!("<SID={value}>;"));
        }
    }
    text.push_str(dn);
    text
}

/// The parts of a self-relative `SECURITY_DESCRIPTOR` ([MS-DTYP] 2.4.6) that `flags` names, as a domain
/// controller returns `nTSecurityDescriptor` under [`SdFlags`]: the offsets of the other parts are 0, and the
/// `SE_DACL_PRESENT` and `SE_SACL_PRESENT` control bits of a dropped ACL are cleared. Empty flags mean all
/// four parts. `None` when the descriptor is malformed.
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
pub fn filter_security_descriptor(descriptor: &[u8], flags: SecurityInformation) -> Option<Vec<u8>> {
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_SACL_PRESENT: u16 = 0x0010;
    const HEADER: usize = 20;
    let flags = if flags.is_empty() {
        SecurityInformation::all()
    } else {
        flags
    };
    let header = descriptor.get(..HEADER)?;
    let offset = |at: usize| -> Option<usize> {
        let bytes: [u8; 4] = header.get(at..at + 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(bytes)).ok()
    };
    // A SID's length from its SubAuthorityCount; an ACL's from its AclSize.
    let sid_length = |at: usize| Some(8 + 4 * usize::from(*descriptor.get(at.checked_add(1)?)?));
    // An ACL is at least its 8-byte header (MS-DTYP 2.4.5).
    let acl_length = |at: usize| {
        let bytes: [u8; 2] = descriptor
            .get(at.checked_add(2)?..at.checked_add(4)?)?
            .try_into()
            .ok()?;
        Some(usize::from(u16::from_le_bytes(bytes))).filter(|length| *length >= 8)
    };
    let mut control = u16::from_le_bytes([header[2], header[3]]);
    let mut out = header.to_vec();
    // OffsetOwner, OffsetGroup, OffsetSacl and OffsetDacl, in their header order.
    let parts = [
        (4, SecurityInformation::OWNER, true, 0),
        (8, SecurityInformation::GROUP, true, 0),
        (12, SecurityInformation::SACL, false, SE_SACL_PRESENT),
        (16, SecurityInformation::DACL, false, SE_DACL_PRESENT),
    ];
    for (at, flag, is_sid, present) in parts {
        let start = offset(at)?;
        let kept = if !flags.contains(flag) {
            control &= !present;
            0
        } else if start == 0 {
            // Absent, or with the present bit a NULL DACL (MS-DTYP 2.4.6), which stays as it is.
            0
        } else {
            let length = if is_sid { sid_length(start)? } else { acl_length(start)? };
            let part = descriptor.get(start..start.checked_add(length)?)?;
            let new_start = out.len();
            out.extend_from_slice(part);
            u32::try_from(new_start).ok()?
        };
        out[at..at + 4].copy_from_slice(&kept.to_le_bytes());
    }
    out[2..4].copy_from_slice(&control.to_le_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use ironldap_core::{decode_exact, encode_vec};

    use super::*;
    use crate::controls::{Control, find_control};

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap(), 16).unwrap())
            .collect()
    }

    /// An ACL shorter than its header is refused: kept, it would leave an offset past the end of the result.
    #[test]
    fn filter_refuses_an_acl_shorter_than_its_header() {
        // The same in the owner change.
        let mut short = vec![1, 0, 0x04, 0x80];
        short.extend([0; 12]);
        short.extend(20u32.to_le_bytes());
        short.extend([2, 0, 0, 0, 0, 0, 0, 0]);
        let owner = sid_from_string("S-1-5-32-544").unwrap();
        assert_eq!(security_descriptor_with_owner(Some(&short), &owner), None);
        // A NULL DACL (present, offset 0) stays one when the DACL is asked for, and goes when it is not.
        let mut null_dacl = vec![1, 0, 0x04, 0x80];
        null_dacl.extend([0; 16]);
        let filtered = filter_security_descriptor(&null_dacl, SecurityInformation::DACL).unwrap();
        assert_eq!(filtered[2] & 0x04, 0x04);
        let filtered = filter_security_descriptor(&null_dacl, SecurityInformation::OWNER).unwrap();
        assert_eq!(filtered[2] & 0x04, 0);

        let mut descriptor = vec![1, 0, 0x04, 0x80];
        descriptor.extend([0; 12]);
        descriptor.extend(20u32.to_le_bytes()); // OffsetDacl
        descriptor.extend([2, 0, 0, 0, 0, 0, 0, 0]); // AclSize 0
        assert_eq!(filter_security_descriptor(&descriptor, SecurityInformation::DACL), None);
        descriptor[22] = 8;
        let filtered = filter_security_descriptor(&descriptor, SecurityInformation::DACL).unwrap();
        assert_eq!(
            filter_security_descriptor(&filtered, SecurityInformation::DACL),
            Some(filtered)
        );
    }

    #[test]
    fn sid_strings_and_owner() {
        for text in [
            "S-1-5-21-1004336348-1177238915-682003330-512",
            "S-1-5-32-544",
            "S-1-0x123456789ABC-1",
        ] {
            let sid = sid_from_string(text).unwrap();
            assert_eq!(sid_string(&sid).as_deref(), Some(text));
        }
        for bad in ["", "S-1", "S-1-5", "S-1-5-x", "X-1-5-32", "S-1-0x1000000000000-1"] {
            assert_eq!(sid_from_string(bad), None, "{bad}");
        }
        let owner = sid_from_string("S-1-5-32-544").unwrap();
        let alone = security_descriptor_with_owner(None, &owner).unwrap();
        assert_eq!(crate::sddl::security_descriptor(&alone).as_deref(), Some("O:BA"));

        // An owner, a group and an empty DACL: the owner changes, the rest stays.
        let group = sid_from_string("S-1-5-18").unwrap();
        let mut descriptor = vec![1, 0, 0x04, 0x80, 20, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0];
        descriptor.extend_from_slice(&owner);
        descriptor.extend_from_slice(&group);
        descriptor.extend_from_slice(&[2, 0, 8, 0, 0, 0, 0, 0]);
        let users = sid_from_string("S-1-5-32-545").unwrap();
        let changed = security_descriptor_with_owner(Some(&descriptor), &users).unwrap();
        assert_eq!(
            crate::sddl::security_descriptor(&changed).as_deref(),
            Some("O:BUG:SYD:")
        );
        assert_eq!(security_descriptor_with_owner(Some(&descriptor[..10]), &users), None);
    }

    #[test]
    fn security_descriptor_parts() {
        // Self-relative, DACL and SACL present; owner S-1-5-32-544, group S-1-5-18, an empty SACL and an empty
        // DACL (8-byte ACL headers).
        let owner = unhex("01020000000000052000000020020000");
        let group = unhex("010100000000000512000000");
        let acl = unhex("0200080000000000");
        let mut descriptor = unhex("01001480");
        let (o, g, sacl, dacl) = (20u32, 36u32, 48u32, 56u32);
        for offset in [o, g, sacl, dacl] {
            descriptor.extend_from_slice(&offset.to_le_bytes());
        }
        descriptor.extend([owner.as_slice(), &group, &acl, &acl].concat());

        assert_eq!(
            filter_security_descriptor(&descriptor, SecurityInformation::empty()).unwrap(),
            descriptor
        );
        let only_owner = filter_security_descriptor(&descriptor, SecurityInformation::OWNER).unwrap();
        let mut expected = unhex("01000080");
        expected.extend(20u32.to_le_bytes());
        expected.extend([0; 12]);
        expected.extend(&owner);
        assert_eq!(only_owner, expected);
        let only_dacl = filter_security_descriptor(&descriptor, SecurityInformation::DACL).unwrap();
        let mut expected = unhex("01000480");
        expected.extend([0; 12]);
        expected.extend(20u32.to_le_bytes());
        expected.extend(&acl);
        assert_eq!(only_dacl, expected);
        assert!(
            filter_security_descriptor(
                &descriptor[..30],
                SecurityInformation::OWNER | SecurityInformation::GROUP
            )
            .is_none()
        );
    }

    /// The example of [MS-ADTS] 3.1.1.3.4.1.5.
    #[test]
    fn extended_dn_strings() {
        let guid = unhex("b3d4bfbd3c45ee4298e27b4a698a61b8");
        let sid = unhex("01050000000000051500000061eb5b8c50ef705befda808bf4010000");
        let dn = "CN=Administrator,CN=Users,DC=Fabrikam,DC=com";
        assert_eq!(guid_string(&guid).unwrap(), "bdbfd4b3-453c-42ee-98e2-7b4a698a61b8");
        assert_eq!(
            sid_string(&sid).unwrap(),
            "S-1-5-21-2354834273-1534127952-2340477679-500"
        );
        assert_eq!(
            extended_dn(ExtendedDnFormat::Hex, Some(&guid), Some(&sid), dn),
            format!(
                "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;<SID=01050000000000051500000061eb5b8c50ef705befda808bf4010000>;{dn}"
            )
        );
        assert_eq!(
            extended_dn(ExtendedDnFormat::String, Some(&guid), None, dn),
            format!("<GUID=bdbfd4b3-453c-42ee-98e2-7b4a698a61b8>;{dn}")
        );
        assert_eq!(guid_string(&guid[1..]), None);
        assert_eq!(sid_string(&sid[..sid.len() - 1]), None);
        assert_eq!(sid_string(&unhex("010100000000000512000000")).unwrap(), "S-1-5-18");
    }

    fn roundtrip<T: ControlValue + PartialEq + core::fmt::Debug>(value: &T) -> Option<Vec<u8>> {
        let control = Control::from_value(value, true).unwrap();
        let decoded: Control = decode_exact(&encode_vec(&control).unwrap()).unwrap();
        assert_eq!(decoded.control_type, T::OID);
        assert_eq!(&decoded.value_as::<T>().unwrap().unwrap(), value);
        control.control_value
    }

    #[test]
    fn known_values() {
        // OWNER | GROUP | DACL.
        assert_eq!(
            roundtrip(&SdFlags {
                flags: SecurityInformation::OWNER | SecurityInformation::GROUP | SecurityInformation::DACL,
            }),
            Some(vec![0x30, 0x03, 0x02, 0x01, 0x07])
        );
        // The high bit is a four-byte negative INTEGER, as Windows sends it.
        assert_eq!(
            roundtrip(&DirSyncRequest(DirSyncRequestValue {
                flags: DirSyncFlags::INCREMENTAL_VALUES | DirSyncFlags::OBJECT_SECURITY,
                max_bytes: 0x0010_0000,
                cookie: Vec::new(),
            })),
            Some(vec![
                0x30, 0x0D, 0x02, 0x04, 0x80, 0x00, 0x00, 0x01, 0x02, 0x03, 0x10, 0x00, 0x00, 0x04, 0x00
            ])
        );
        assert_eq!(roundtrip(&ShowDeleted), None);
        assert_eq!(roundtrip(&DomainScope), Some(Vec::new()));
        assert_eq!(
            roundtrip(&ExtendedDn {
                format: Some(ExtendedDnFormat::String)
            }),
            Some(vec![0x30, 0x03, 0x02, 0x01, 0x01])
        );
        assert_eq!(roundtrip(&ExtendedDn { format: None }), None);
        assert_eq!(
            roundtrip(&VerifyName {
                flags: 0,
                server_name: "gc".into(),
            }),
            Some(vec![0x30, 0x09, 0x02, 0x01, 0x00, 0x04, 0x04, b'g', 0, b'c', 0])
        );
        assert_eq!(
            roundtrip(&SetOwner {
                sid: "S-1-5-32-544".into()
            }),
            Some(b"S-1-5-32-544".to_vec())
        );
        assert_eq!(
            roundtrip(&GetStats {
                flags: Some(GetStatsFlags::STATS | GetStatsFlags::EXTENDED_FMT)
            }),
            Some(vec![5, 0, 0, 0])
        );
    }

    #[test]
    fn roundtrips() {
        for marker in [
            ShowRecycled::OID,
            ShowDeactivatedLink::OID,
            LazyCommit::OID,
            TreeDelete::OID,
            Notification::OID,
            PermissiveModify::OID,
            ShutdownNotify::OID,
            ForceUpdate::OID,
            RangeRetrievalNoErr::OID,
            RodcDcpromo::OID,
            BypassQuota::OID,
            LinkTtl::OID,
            ThreadTraceOverride::OID,
            UpdateStats::OID,
        ] {
            assert!(marker.starts_with("1.2.840.113556.1.4."));
        }
        roundtrip(&SearchOptions {
            flags: SearchOptionsFlags::PHANTOM_ROOT,
        });
        roundtrip(&DirSyncExRequest(DirSyncRequestValue {
            flags: DirSyncFlags::ANCESTORS_FIRST_ORDER,
            max_bytes: 1,
            cookie: vec![1, 2, 3],
        }));
        roundtrip(&DirSyncResponse {
            more_results: true,
            cookie: vec![4, 5],
        });
        roundtrip(&GetStats { flags: None });
        roundtrip(&GetStatsResponse {
            stats: vec![
                Stat {
                    name: StatName::Tag(1),
                    value: StatValue::Integer(3),
                },
                Stat {
                    name: StatName::Tag(9),
                    value: StatValue::String(b"(objectClass=*)".to_vec()),
                },
            ],
        });
        roundtrip(&GetStatsResponse {
            stats: vec![
                Stat {
                    name: StatName::Name("threadCount".into()),
                    value: StatValue::Integer(1),
                },
                Stat {
                    name: StatName::Name("filter".into()),
                    value: StatValue::String(b" (objectClass=*)".to_vec()),
                },
            ],
        });
        roundtrip(&Asq {
            source_attribute: "member".into(),
        });
        roundtrip(&AsqResponse {
            result: ResultCode::AFFECTS_MULTIPLE_DSAS,
        });
        roundtrip(&Quota {
            query_sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
        });
        roundtrip(&DnInput {
            input_dn: "CN=u,DC=example,DC=com".into(),
        });
        roundtrip(&PolicyHints {
            flags: PolicyHints::ENFORCE,
        });
        roundtrip(&PolicyHintsDeprecated { flags: 1 });
        roundtrip(&UpdateStatsResponse {
            stats: vec![UpdateStat {
                stat_id: "1.2.840.113556.1.4.2208".into(),
                stat_value: vec![1],
            }],
        });
        roundtrip(&TreeDeleteEx {
            count_of_objects_to_delete: 1000,
        });
        roundtrip(&SearchHints {
            hints: vec![SearchHint::require_sort_index(true), SearchHint::soft_size_limit(50)],
        });
        roundtrip(&ExpectedEntryCount { min: 1, max: 1 });
        roundtrip(&SetCorrelationId { id: [7; 16] });
        roundtrip(&CrossDomainMoveTarget {
            dc_name: "dc1.other.example.com".into(),
        });
    }

    #[test]
    fn search_hint_values() {
        assert_eq!(
            SearchHint::require_sort_index(true).hint_value,
            [0x30, 0x03, 0x01, 0x01, 0xFF]
        );
        assert_eq!(
            SearchHint::soft_size_limit(50).hint_value,
            [0x30, 0x03, 0x02, 0x01, 0x32]
        );
    }

    #[test]
    fn dirsync_response_under_either_oid() {
        let value = DirSyncResponse {
            more_results: false,
            cookie: vec![1],
        }
        .encode_value()
        .unwrap();
        let controls = [Control::new(LDAP_SERVER_DIRSYNC_EX_OID, false, value)];
        assert_eq!(find_control::<DirSyncResponse>(&controls).unwrap().unwrap().cookie, [1]);
        // The unsigned form of the flags is accepted too.
        let unsigned = [0x30, 0x07, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00];
        assert_eq!(
            SdFlags::decode_value(Some(&unsigned)).unwrap().flags.bits(),
            0x8000_0000
        );
        assert!(SetCorrelationId::decode_value(Some(&[0; 15])).is_err());
        assert!(ExtendedDn::decode_value(Some(&[0x30, 0x03, 0x02, 0x01, 0x02])).is_err());
    }

    #[test]
    fn unicode_pwd() {
        // The example of MS-ADTS 3.1.1.3.1.5.1.
        let value = encode_unicode_pwd("new");
        assert_eq!(value, [0x22, 0, 0x6e, 0, 0x65, 0, 0x77, 0, 0x22, 0]);
        assert_eq!(decode_unicode_pwd(&value).as_deref(), Some("new"));
        assert_eq!(
            decode_unicode_pwd(&encode_unicode_pwd("pässwörd😀")).as_deref(),
            Some("pässwörd😀")
        );
        assert_eq!(decode_unicode_pwd(b"n\0e\0w\0"), None);
        assert_eq!(decode_unicode_pwd(&value[1..]), None);
        let change = crate::ModifyRequest::change_password("CN=a", "old", "new");
        assert_eq!(change.changes[0].operation, crate::ModifyOperation::Delete);
        assert_eq!(change.changes[1].modification.values, [value]);
    }
}
