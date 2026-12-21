//! The server side of the messages: decoding the requests a client sends and encoding the responses, for an
//! object resolver and object exporter (a test server, or a proxy that terminates DCOM).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax};

use crate::activation::{ActivationResult, PropsOutInfo, RemoteReplyScmInfo, ScmReplyInfoData, build_blob};
use crate::exporter::{ComplexPingRequest, ComplexPingResponse, ResolveOxid2Request, ResolveOxid2Response};
use crate::serialization::serialize;
use crate::types::{DualStringArrayNdr, MInterfacePointer, OrpcThat, OrpcThis, RemInterfaceRef, RemQiResult};
use crate::{
    CLSID_ACTIVATION_PROPERTIES_OUT, CLSID_PROPS_OUT_INFO, CLSID_SCM_REPLY_INFO, IID_IACTIVATION_PROPERTIES_OUT,
    ObjRef, ObjRefKind,
};

fn count32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

impl ActivationResult {
    /// The activation properties out (`IActivationPropertiesOut`, an `OBJREF_CUSTOM`).
    pub fn to_objref(&self) -> EncodeResult<ObjRef> {
        let scm_reply = ScmReplyInfoData {
            reserved: None,
            remote_reply: Some(RemoteReplyScmInfo {
                oxid: self.oxid,
                oxid_bindings: Some(DualStringArrayNdr::from(&self.oxid_bindings)),
                ipid_rem_unknown: self.ipid_rem_unknown,
                authn_hint: self.authn_hint,
                server_version: self.server_version,
            }),
        };
        let props_out = PropsOutInfo {
            interface_count: count32(self.interfaces.len()),
            iids: Some(self.interfaces.iter().map(|i| i.iid).collect()),
            hresults: Some(self.interfaces.iter().map(|i| i.hresult).collect()),
            interface_data: Some(
                self.interfaces
                    .iter()
                    .map(|i| i.objref.as_ref().map(MInterfacePointer::from_objref))
                    .collect(),
            ),
        };
        let blob = build_blob(&[
            (CLSID_PROPS_OUT_INFO, serialize(&props_out)?),
            (CLSID_SCM_REPLY_INFO, serialize(&scm_reply)?),
        ])?;
        Ok(ObjRef {
            iid: IID_IACTIVATION_PROPERTIES_OUT,
            kind: ObjRefKind::Custom {
                clsid: CLSID_ACTIVATION_PROPERTIES_OUT,
                object_data: blob,
            },
        })
    }

    /// The response stub of `RemoteCreateInstance` or `RemoteGetClassObject`.
    pub fn to_response_stub(&self, hresult: u32) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        e.write_value(&OrpcThat::default())?;
        e.write_value(&Some(MInterfacePointer::from_objref(&self.to_objref()?)))?;
        e.write_value(&hresult)?;
        Ok(e.into_inner())
    }
}

/// The response stub of a failed `RemoteCreateInstance` or `RemoteGetClassObject`: no properties.
pub fn activation_failure_stub(hresult: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default())?;
    e.write_value(&None::<MInterfacePointer>)?;
    e.write_value(&hresult)?;
    Ok(e.into_inner())
}

impl ResolveOxid2Request {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let oxid = d.read_value()?;
        let _count: u16 = d.read_value()?;
        Ok(Self {
            oxid,
            protseqs: d.read_value()?,
        })
    }
}

impl ResolveOxid2Response {
    pub fn to_stub(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(DualStringArrayNdr::from(&self.bindings)))?;
        e.write_value(&self.ipid_rem_unknown)?;
        e.write_value(&self.authn_hint)?;
        e.write_value(&self.com_version)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }
}

/// The `setId` of a `SimplePing` request.
pub fn simple_ping_set_id(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u64> {
    NdrDecoder::new(syntax, stub).read_value()
}

/// The response stub of a call that returns only an `error_status_t` (`SimplePing`, `ServerAlive`).
pub fn status_stub(syntax: NdrSyntax, status: u32) -> EncodeResult<Vec<u8>> {
    ironmsrpc_ndr::encode(syntax, &status)
}

impl ComplexPingRequest {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let set_id = d.read_value()?;
        let sequence_num = d.read_value()?;
        let _add_count: u16 = d.read_value()?;
        let _del_count: u16 = d.read_value()?;
        let add: Option<Vec<u64>> = d.read_value()?;
        let del: Option<Vec<u64>> = d.read_value()?;
        Ok(Self {
            set_id,
            sequence_num,
            add_to_set: add.unwrap_or_default(),
            del_from_set: del.unwrap_or_default(),
        })
    }
}

impl ComplexPingResponse {
    pub fn to_stub(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.set_id)?;
        e.write_value(&self.ping_backoff_factor)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }
}

/// A `RemQueryInterface` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemQueryInterfaceRequest {
    pub orpc_this: OrpcThis,
    /// The interface pointer whose object is queried.
    pub ipid: Uuid,
    /// The public references wanted on each new interface pointer.
    pub refs: u32,
    pub iids: Vec<Uuid>,
}

impl RemQueryInterfaceRequest {
    pub fn from_stub(stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let orpc_this = d.read_value()?;
        let ipid = d.read_value()?;
        let refs = d.read_value()?;
        let _count: u16 = d.read_value()?;
        Ok(Self {
            orpc_this,
            ipid,
            refs,
            iids: d.read_value()?,
        })
    }
}

/// The response stub of `RemQueryInterface`.
pub fn rem_query_interface_response_stub(results: &[RemQiResult], hresult: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default())?;
    e.write_value(&(!results.is_empty()).then(|| results.to_vec()))?;
    e.write_value(&hresult)?;
    Ok(e.into_inner())
}

/// A `RemAddRef` or `RemRelease` request: the interface references to add or release.
pub fn rem_refs_from_stub(stub: &[u8]) -> DecodeResult<(OrpcThis, Vec<RemInterfaceRef>)> {
    let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
    let orpc_this = d.read_value()?;
    let _count: u16 = d.read_value()?;
    Ok((orpc_this, d.read_value()?))
}

/// The response stub of `RemAddRef`: one HRESULT per reference.
pub fn rem_add_ref_response_stub(results: &[u32], hresult: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default())?;
    e.write_value(&results.to_vec())?;
    e.write_value(&hresult)?;
    Ok(e.into_inner())
}

/// The response stub of `RemRelease`.
pub fn rem_release_response_stub(hresult: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default())?;
    e.write_value(&hresult)?;
    Ok(e.into_inner())
}

/// An ORPC call as an object sees it: the request's `ORPCTHIS`, then a decoder on the parameters; the object
/// writes its results to the encoder, after the `ORPCTHAT`.
/// A request that does not decode faults with `RPC_X_BAD_STUB_DATA`.
pub fn orpc_call(
    stub: &[u8],
    handle: impl FnOnce(&OrpcThis, &mut NdrDecoder<'_>, &mut NdrEncoder) -> Result<(), u32>,
) -> Result<Vec<u8>, u32> {
    let malformed = ironmsrpc_pdu::status::RPC_X_BAD_STUB_DATA;
    let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
    let orpc_this: OrpcThis = d.read_value().map_err(|_| malformed)?;
    let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&OrpcThat::default()).map_err(|_| malformed)?;
    handle(&orpc_this, &mut d, &mut e)?;
    Ok(e.into_inner())
}

/// The STDOBJREF of a new interface pointer.
pub fn std_objref(oxid: u64, oid: u64, ipid: Uuid, public_refs: u32) -> crate::StdObjRef {
    crate::StdObjRef {
        flags: 0,
        public_refs,
        oxid,
        oid,
        ipid,
    }
}
