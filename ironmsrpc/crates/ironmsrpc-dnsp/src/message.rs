//! The requests and responses of the methods, which both sides can write and read ([MS-DNSP] 3.1.4.6 to 3.1.4.10).
//!
//! The parameters are separate values on the wire: each one is complete, with the referents of its pointers, before
//! the next one starts.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, len_u32};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString};

use crate::records::{DnsNode, DnsRecord};
use crate::structures::{CLIENT_VERSION_LONGHORN, DnsData, RpcRecord, check_count, error};
use crate::text::DnsText;

/// The first methods, for old clients. A server may refuse them.
pub const OPNUM_OPERATION: u16 = 0;
pub const OPNUM_QUERY: u16 = 1;
pub const OPNUM_COMPLEX_OPERATION: u16 = 2;
pub const OPNUM_ENUM_RECORDS: u16 = 3;
pub const OPNUM_UPDATE_RECORD: u16 = 4;
/// `R_DnssrvOperation2`.
pub const OPNUM_OPERATION2: u16 = 5;
/// `R_DnssrvQuery2`.
pub const OPNUM_QUERY2: u16 = 6;
/// `R_DnssrvComplexOperation2`.
pub const OPNUM_COMPLEX_OPERATION2: u16 = 7;
/// `R_DnssrvEnumRecords2`.
pub const OPNUM_ENUM_RECORDS2: u16 = 8;
/// `R_DnssrvUpdateRecord2`.
pub const OPNUM_UPDATE_RECORD2: u16 = 9;

/// The names of the operations that this crate makes.
pub mod operation {
    pub const ZONE_CREATE: &str = "ZoneCreate";
    pub const DELETE_ZONE: &str = "DeleteZone";
    pub const DELETE_ZONE_FROM_DS: &str = "DeleteZoneFromDs";
    pub const PAUSE_ZONE: &str = "PauseZone";
    pub const RESUME_ZONE: &str = "ResumeZone";
    pub const RELOAD_ZONE: &str = "ReloadZone";
    pub const DELETE_NODE: &str = "DeleteNode";
    pub const DELETE_RECORD_SET: &str = "DeleteRecordSet";
    /// The query for a [`ServerInfo`](crate::ServerInfo).
    pub const SERVER_INFO: &str = "ServerInfo";
    /// The query for a [`Zone`](crate::Zone).
    pub const ZONE: &str = "Zone";
    /// The query for a [`ZoneInfo`](crate::ZoneInfo).
    pub const ZONE_INFO: &str = "ZoneInfo";
    /// The query for whether a zone is in the directory.
    pub const DS_INTEGRATED: &str = "DsIntegrated";
    pub const ENUM_ZONES2: &str = "EnumZones2";
    pub const ENUMERATE_TRUST_POINTS: &str = "EnumerateTrustPoints";
    pub const ENUMERATE_TRUST_ANCHORS: &str = "EnumerateTrustAnchors";
}

/// `DNS_RPC_VIEW_*`: the records that an enumeration selects ([MS-DNSP] 3.1.4.4).
pub mod select {
    pub const AUTHORITY_DATA: u32 = 0x0000_0001;
    pub const CACHE_DATA: u32 = 0x0000_0002;
    pub const GLUE_DATA: u32 = 0x0000_0004;
    pub const ROOT_HINT_DATA: u32 = 0x0000_0008;
    pub const ADDITIONAL_DATA: u32 = 0x0000_0010;
    pub const NO_CHILDREN: u32 = 0x0001_0000;
    pub const ONLY_CHILDREN: u32 = 0x0002_0000;
}

fn write_data(e: &mut NdrEncoder, data: &DnsData) -> EncodeResult<()> {
    e.write_value(&data.type_id())?;
    e.write_value(data)
}

fn read_data(d: &mut NdrDecoder<'_>) -> DecodeResult<DnsData> {
    const NAME: &str = "DNSSRV_RPC_UNION";

    let id: u32 = d.read_value()?;
    if !DnsData::is_known(id) {
        return Err(DecodeError::unsupported(NAME, format!("type ID {id}")));
    }
    let data: DnsData = d.read_value()?;
    if data.type_id() != id {
        return Err(DecodeError::invalid_field(
            NAME,
            "discriminant",
            format!("{} with a type ID of {id}", data.type_id()),
        ));
    }
    data.check()?;
    Ok(data)
}

/// What every request starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    pub client_version: u32,
    pub setting_flags: u32,
    /// The name of the server, which it ignores.
    pub server_name: Option<WideString>,
    /// The zone, or `None` for the server itself.
    pub zone: Option<DnsText>,
}

impl RequestHeader {
    pub fn new(server_name: Option<&str>, zone: Option<DnsText>) -> Self {
        Self {
            client_version: CLIENT_VERSION_LONGHORN,
            setting_flags: 0,
            server_name: server_name.map(WideString::from),
            zone,
        }
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<NdrEncoder> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.client_version)?;
        e.write_value(&self.setting_flags)?;
        e.write_value(&self.server_name)?;
        e.write_value(&self.zone)?;
        Ok(e)
    }

    fn decode(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            client_version: d.read_value()?,
            setting_flags: d.read_value()?,
            server_name: d.read_value()?,
            zone: d.read_value()?,
        })
    }
}

/// `R_DnssrvOperation2` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRequest {
    pub header: RequestHeader,
    /// With no zone, the zones to act on, by [`zone_filter`](crate::zone_filter); 0 for operations on the server.
    pub context: u32,
    pub operation: Option<DnsText>,
    pub data: DnsData,
}

impl OperationRequest {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = self.header.encode(syntax)?;
        e.write_value(&self.context)?;
        e.write_value(&self.operation)?;
        write_data(&mut e, &self.data)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            header: RequestHeader::decode(&mut d)?,
            context: d.read_value()?,
            operation: d.read_value()?,
            data: read_data(&mut d)?,
        })
    }
}

/// `R_DnssrvQuery2` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRequest {
    pub header: RequestHeader,
    /// The name of a property, or one of [`operation`].
    pub operation: Option<DnsText>,
}

impl QueryRequest {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = self.header.encode(syntax)?;
        e.write_value(&self.operation)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            header: RequestHeader::decode(&mut d)?,
            operation: d.read_value()?,
        })
    }
}

/// `R_DnssrvComplexOperation2` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplexOperationRequest {
    pub header: RequestHeader,
    pub operation: Option<DnsText>,
    pub data: DnsData,
}

impl ComplexOperationRequest {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = self.header.encode(syntax)?;
        e.write_value(&self.operation)?;
        write_data(&mut e, &self.data)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            header: RequestHeader::decode(&mut d)?,
            operation: d.read_value()?,
            data: read_data(&mut d)?,
        })
    }
}

/// `R_DnssrvEnumRecords2` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumRecordsRequest {
    pub header: RequestHeader,
    /// Relative to the zone, or absolute with a dot at the end; `@` is the root of the zone.
    pub node: Option<DnsText>,
    /// The last child of the page before.
    pub start_child: Option<DnsText>,
    /// See [`record_type`](crate::record_type).
    pub record_type: u16,
    /// See [`select`].
    pub select: u32,
    /// Reserved, as the next one.
    pub filter_start: Option<DnsText>,
    pub filter_stop: Option<DnsText>,
}

impl EnumRecordsRequest {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = self.header.encode(syntax)?;
        e.write_value(&self.node)?;
        e.write_value(&self.start_child)?;
        e.write_value(&self.record_type)?;
        e.write_value(&self.select)?;
        e.write_value(&self.filter_start)?;
        e.write_value(&self.filter_stop)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            header: RequestHeader::decode(&mut d)?,
            node: d.read_value()?,
            start_child: d.read_value()?,
            record_type: d.read_value()?,
            select: d.read_value()?,
            filter_start: d.read_value()?,
            filter_stop: d.read_value()?,
        })
    }
}

/// `R_DnssrvUpdateRecord2` request: adds a record, deletes one, or replaces one with both. With neither, the server
/// makes an empty node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRecordRequest {
    pub header: RequestHeader,
    /// As in [`EnumRecordsRequest`].
    pub node: DnsText,
    pub add: Option<DnsRecord>,
    pub delete: Option<DnsRecord>,
}

impl UpdateRecordRequest {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = self.header.encode(syntax)?;
        e.write_value(&self.node)?;
        for record in [&self.add, &self.delete] {
            let record = record.as_ref().map(RpcRecord::from_record).transpose()?;
            e.write_value(&record)?;
        }
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let header = RequestHeader::decode(&mut d)?;
        let node = d.read_value()?;
        let mut record = || {
            let record: Option<RpcRecord> = d.read_value()?;
            record.map(RpcRecord::into_record).transpose()
        };
        Ok(Self {
            header,
            node,
            add: record()?,
            delete: record()?,
        })
    }
}

/// The response of `R_DnssrvOperation2` and `R_DnssrvUpdateRecord2`: only a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusResponse {
    /// A Win32 error, see [`error`](crate::error).
    pub status: u32,
}

impl StatusResponse {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        ironmsrpc_ndr::encode(syntax, &self.status)
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let status = NdrDecoder::new(syntax, stub).read_value()?;
        Ok(Self { status })
    }
}

/// The response of `R_DnssrvQuery2` and `R_DnssrvComplexOperation2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataResponse {
    pub data: DnsData,
    /// A Win32 error, see [`error`](crate::error).
    pub status: u32,
}

impl DataResponse {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        write_data(&mut e, &self.data)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            data: read_data(&mut d)?,
            status: d.read_value()?,
        })
    }
}

/// The response of `R_DnssrvEnumRecords2`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnumRecordsResponse {
    pub nodes: Vec<DnsNode>,
    /// A Win32 error, see [`error`](crate::error). [`MORE_DATA`](crate::error::MORE_DATA) comes with nodes.
    pub status: u32,
}

impl EnumRecordsResponse {
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let buffer = DnsNode::encode_all(&self.nodes)?;
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&len_u32("R_DnssrvEnumRecords2", "pdwBufferLength", buffer.len())?)?;
        e.write_value(&(!buffer.is_empty()).then_some(buffer))?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let length: u32 = d.read_value()?;
        let buffer: Option<Vec<u8>> = d.read_value()?;
        let status: u32 = d.read_value()?;
        let nodes = match buffer {
            // What comes with a failure has no meaning, and must not hide it.
            Some(buffer) if matches!(status, error::SUCCESS | error::MORE_DATA) => {
                check_count("R_DnssrvEnumRecords2", length, buffer.len())?;
                DnsNode::decode_all(&buffer)?
            }
            _ => Vec::new(),
        };
        Ok(Self { nodes, status })
    }
}
