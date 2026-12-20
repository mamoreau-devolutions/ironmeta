//! `IObjectExporter` ([MS-DCOM] 3.1.2.5.1), the object resolver's interface: OXID resolution and pinging.
//! It is a plain RPC interface (no `ORPCTHIS`).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax};

use crate::objref::{DualStringArray, tower_id};
use crate::types::{ComVersion, DualStringArrayNdr};

pub const OPNUM_RESOLVE_OXID: u16 = 0;
pub const OPNUM_SIMPLE_PING: u16 = 1;
pub const OPNUM_COMPLEX_PING: u16 = 2;
pub const OPNUM_SERVER_ALIVE: u16 = 3;
pub const OPNUM_RESOLVE_OXID2: u16 = 4;
pub const OPNUM_SERVER_ALIVE2: u16 = 5;

/// The result of `ServerAlive2`: the object resolver's version and bindings. Its request has no parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAlive2Response {
    pub com_version: ComVersion,
    pub bindings: DualStringArray,
    pub status: u32,
}

impl ServerAlive2Response {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let com_version = d.read_value()?;
        let bindings: Option<DualStringArrayNdr> = d.read_value()?;
        let _reserved: u32 = d.read_value()?;
        let status = d.read_value()?;
        Ok(Self {
            com_version,
            bindings: bindings.map(|b| b.bindings()).transpose()?.unwrap_or_default(),
            status,
        })
    }
}

/// `ResolveOxid2`: the bindings of an object exporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveOxid2Request {
    pub oxid: u64,
    pub protseqs: Vec<u16>,
}

impl ResolveOxid2Request {
    pub fn new(oxid: u64) -> Self {
        Self {
            oxid,
            protseqs: vec![tower_id::NCACN_IP_TCP],
        }
    }

    pub fn to_stub(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.oxid)?;
        e.write_value(&u16::try_from(self.protseqs.len()).unwrap_or(u16::MAX))?;
        e.write_value(&self.protseqs)?;
        Ok(e.into_inner())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveOxid2Response {
    pub bindings: DualStringArray,
    pub ipid_rem_unknown: Uuid,
    pub authn_hint: u32,
    pub com_version: ComVersion,
    pub status: u32,
}

impl ResolveOxid2Response {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let bindings: Option<DualStringArrayNdr> = d.read_value()?;
        Ok(Self {
            bindings: bindings.map(|b| b.bindings()).transpose()?.unwrap_or_default(),
            ipid_rem_unknown: d.read_value()?,
            authn_hint: d.read_value()?,
            com_version: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

/// `SimplePing`: keeps the objects of a ping set alive. The response is an `error_status_t`.
pub fn simple_ping_stub(syntax: NdrSyntax, set_id: u64) -> EncodeResult<Vec<u8>> {
    ironmsrpc_ndr::encode(syntax, &set_id)
}

/// `ComplexPing`: creates or changes a ping set. A zero `set_id` creates one; the response carries its ID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComplexPingRequest {
    pub set_id: u64,
    /// Incremented for each `ComplexPing` on the set.
    pub sequence_num: u16,
    pub add_to_set: Vec<u64>,
    pub del_from_set: Vec<u64>,
}

impl ComplexPingRequest {
    pub fn to_stub(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let count = |oids: &[u64]| u16::try_from(oids.len()).unwrap_or(u16::MAX);
        let array = |oids: &[u64]| (!oids.is_empty()).then(|| oids.to_vec());
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.set_id)?;
        e.write_value(&self.sequence_num)?;
        e.write_value(&count(&self.add_to_set))?;
        e.write_value(&count(&self.del_from_set))?;
        e.write_value(&array(&self.add_to_set))?;
        e.write_value(&array(&self.del_from_set))?;
        Ok(e.into_inner())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComplexPingResponse {
    pub set_id: u64,
    /// The client may ping `2^factor` times less often.
    pub ping_backoff_factor: u16,
    pub status: u32,
}

impl ComplexPingResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            set_id: d.read_value()?,
            ping_backoff_factor: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

/// The `error_status_t` of `SimplePing`, `ServerAlive` and other calls that return only a status.
pub fn status_from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    NdrDecoder::new(syntax, stub).read_value()
}
