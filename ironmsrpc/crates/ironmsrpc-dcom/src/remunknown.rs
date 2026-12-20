//! `IRemUnknown` ([MS-DCOM] 3.1.1.5.6): reference counting and `QueryInterface` on remote objects. These are
//! ORPC calls on the exporter's `IRemUnknown` IPID.

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};

use crate::orpc::{OrpcResponse, orpc_request};
use crate::types::{OrpcThat, OrpcThis, RemInterfaceRef, RemQiResult};

pub const OPNUM_REM_QUERY_INTERFACE: u16 = 3;
pub const OPNUM_REM_ADD_REF: u16 = 4;
pub const OPNUM_REM_RELEASE: u16 = 5;
/// `IRemUnknown2::RemQueryInterface2`.
pub const OPNUM_REM_QUERY_INTERFACE2: u16 = 6;

fn count(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

/// `RemQueryInterface`: object references to other interfaces of the object behind `ipid`, with `refs` public
/// references each.
pub fn rem_query_interface_stub(orpc_this: &OrpcThis, ipid: Uuid, refs: u32, iids: &[Uuid]) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(&ipid)?;
        e.write_value(&refs)?;
        e.write_value(&count(iids.len()))?;
        e.write_value(&iids.to_vec())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemQueryInterfaceResponse {
    pub orpc_that: OrpcThat,
    pub results: Vec<RemQiResult>,
    pub hresult: u32,
}

impl RemQueryInterfaceResponse {
    pub fn from_stub(stub: &[u8]) -> DecodeResult<Self> {
        let OrpcResponse { orpc_that, mut decoder } = OrpcResponse::decode(stub)?;
        let results: Option<Vec<RemQiResult>> = decoder.read_value()?;
        Ok(Self {
            orpc_that,
            results: results.unwrap_or_default(),
            hresult: decoder.read_value()?,
        })
    }
}

/// `RemAddRef`.
pub fn rem_add_ref_stub(orpc_this: &OrpcThis, refs: &[RemInterfaceRef]) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(&count(refs.len()))?;
        e.write_value(&refs.to_vec())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemAddRefResponse {
    pub orpc_that: OrpcThat,
    /// One HRESULT per interface reference.
    pub results: Vec<u32>,
    pub hresult: u32,
}

impl RemAddRefResponse {
    pub fn from_stub(stub: &[u8]) -> DecodeResult<Self> {
        let OrpcResponse { orpc_that, mut decoder } = OrpcResponse::decode(stub)?;
        Ok(Self {
            orpc_that,
            results: decoder.read_value()?,
            hresult: decoder.read_value()?,
        })
    }
}

/// `RemRelease`: releases references obtained from activation, unmarshaling or `RemQueryInterface`.
pub fn rem_release_stub(orpc_this: &OrpcThis, refs: &[RemInterfaceRef]) -> EncodeResult<Vec<u8>> {
    rem_add_ref_stub(orpc_this, refs)
}

/// The response of `RemRelease`: `ORPCTHAT` and the HRESULT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemReleaseResponse {
    pub orpc_that: OrpcThat,
    pub hresult: u32,
}

impl RemReleaseResponse {
    pub fn from_stub(stub: &[u8]) -> DecodeResult<Self> {
        let OrpcResponse { orpc_that, mut decoder } = OrpcResponse::decode(stub)?;
        Ok(Self {
            orpc_that,
            hresult: decoder.read_value()?,
        })
    }
}
