//! The operations of `DnsServer` that read and those that act, for a filter such as the `Policy` of
//! `ironmsrpc-proxy`.
//!
//! The three lists have all the operations that the specification describes. A filter should allow what it knows
//! rather than refuse the lists that act: a server may have more operations.
//!
//! The opnum is not enough for the complex operations: the name in the stub says what they do, and
//! [`complex_operation_name`] reads it.

use ironmsrpc_core::DecodeResult;
use ironmsrpc_ndr::{NdrDecoder, NdrSyntax, WideString};

use crate::text::DnsText;

/// What only reads in [`DNSSERVER`](crate::DNSSERVER): the queries and the enumerations of records.
pub const DNSSERVER_READS: &[u16] = &[1, 3, 6, 8, 11, 13, 16, 18];
/// What changes the server, its zones and their records.
pub const DNSSERVER_ACTIONS: &[u16] = &[0, 4, 5, 9, 10, 12, 15, 17];
/// The complex operations. Most read (the lists of zones, trust points and trust anchors are here), some act:
/// see [`COMPLEX_OPERATION_READS`].
pub const DNSSERVER_COMPLEX: &[u16] = &[2, 7, 14];

/// The complex operations that only read. The others in the specification are `ModifyZoneSigningKeyDescriptor`,
/// `SetZoneSigningKeyDescriptorState`, `ImportZoneSigningSettings`, and `ZoneStatistics`, which also clears.
pub const COMPLEX_OPERATION_READS: &[&str] = &[
    "EnumZones",
    "EnumZones2",
    "EnumDirectoryPartitions",
    "DirectoryPartitionInfo",
    "Statistics",
    "QueryDwordProperty",
    "IpValidate",
    "EnumZoneSigningKeyDescriptors",
    "GetZoneSigningKeyDescriptorState",
    "ValidateZoneSigningParameters",
    "EnumerateKeyStorageProviders",
    "EnumerateTrustPoints",
    "EnumerateTrustAnchors",
    "ExportZoneSigningSettings",
    "EnumZoneScopes",
    "EnumServerScopes",
    "EnumerateClientSubnetRecord",
    "GetClientSubnetRecord",
    "EnumeratePolicy",
    "GetPolicy",
    "GetRRLInfo",
    "EnumVirtualizationInstances",
];

/// The `pszOperation` of an `R_DnssrvComplexOperation2` (opnum 7) request. It reads no further, so it works for the
/// operations whose data this crate does not know.
pub fn complex_operation_name(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Option<DnsText>> {
    let mut d = NdrDecoder::new(syntax, stub);
    let _client_version: u32 = d.read_value()?;
    let _setting_flags: u32 = d.read_value()?;
    let _server_name: Option<WideString> = d.read_value()?;
    let _zone: Option<DnsText> = d.read_value()?;
    d.read_value()
}

/// Whether the complex operation of that name only reads, by [`COMPLEX_OPERATION_READS`].
pub fn is_reading_complex_operation(name: &DnsText) -> bool {
    COMPLEX_OPERATION_READS
        .iter()
        .any(|known| known.as_bytes().eq_ignore_ascii_case(name.as_bytes()))
}
