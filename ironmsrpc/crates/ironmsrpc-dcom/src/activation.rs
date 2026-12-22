//! Object activation through `IRemoteSCMActivator` ([MS-DCOM] 3.1.2.5.2.3): the activation properties BLOB
//! ([MS-DCOM] 2.2.22), `RemoteCreateInstance` and `RemoteGetClassObject`.
//!
//! The client binds `IRemoteSCMActivator` on the object resolver (TCP port 135), sends
//! [`ActivationRequest::to_stub`] with [`OPNUM_REMOTE_CREATE_INSTANCE`], and reads the object exporter's
//! bindings, its `IRemUnknown` IPID and the object references of the interfaces from the
//! [`ActivationResponse`]. It then binds the interfaces on the exporter's endpoint and makes ORPC calls on their
//! IPIDs.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct};

use crate::objref::{DualStringArray, ObjRef, ObjRefKind, tower_id};
use crate::serialization::{deserialize, serialize};
use crate::types::{ComVersion, DualStringArrayNdr, MInterfacePointer, OrpcThat, OrpcThis};
use crate::{
    CLSID_ACTIVATION_CONTEXT_INFO, CLSID_ACTIVATION_PROPERTIES_IN, CLSID_INSTANTIATION_INFO, CLSID_PROPS_OUT_INFO,
    CLSID_SCM_REPLY_INFO, CLSID_SCM_REQUEST_INFO, CLSID_SERVER_LOCATION_INFO, IID_IACTIVATION_PROPERTIES_IN, hresult,
};

/// `IRemoteSCMActivator::RemoteGetClassObject`: activates the class factory.
pub const OPNUM_REMOTE_GET_CLASS_OBJECT: u16 = 3;
/// `IRemoteSCMActivator::RemoteCreateInstance`: activates an object.
pub const OPNUM_REMOTE_CREATE_INSTANCE: u16 = 4;

/// `MSHCTX_DIFFERENTMACHINE`, the destination context of a remote activation.
const DEST_CTX_DIFFERENT_MACHINE: u32 = 2;
/// `RPC_C_IMP_LEVEL_IDENTIFY`.
const IMP_LEVEL_IDENTIFY: u32 = 2;
/// Upper bound of the properties in a BLOB (`MAX_ACTPROP_LIMIT`).
const MAX_PROPERTIES: usize = 10;

ndr_struct! {
    /// `InstantiationInfoData`: the class and the interfaces requested.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct InstantiationInfoData {
        pub class_id: Uuid,
        pub class_ctx: u32,
        pub actv_flags: u32,
        pub is_surrogate: i32,
        pub iid_count: u32,
        pub inst_flag: u32,
        pub iids: Option<Vec<Uuid>>,
        /// Size of this property, serialized.
        pub this_size: u32,
        pub client_version: ComVersion,
    }
}

ndr_struct! {
    /// `ActivationContextInfoData`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ActivationContextInfoData {
        pub client_ok: i32,
        pub reserved1: i32,
        pub reserved2: u32,
        pub reserved3: u32,
        pub client_ctx: Option<MInterfacePointer>,
        pub prototype_ctx: Option<MInterfacePointer>,
    }
}

ndr_struct! {
    /// `LocationInfoData`: present, and ignored by the server.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct LocationInfoData {
        pub machine_name: Option<WideString>,
        pub process_id: u32,
        pub apartment_id: u32,
        pub context_id: u32,
    }
}

ndr_struct! {
    /// `customREMOTE_REQUEST_SCM_INFO`: the protocol sequences the client supports.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RemoteRequestScmInfo {
        pub client_imp_level: u32,
        pub requested_protseq_count: u16,
        pub requested_protseqs: Option<Vec<u16>>,
    }
}

ndr_struct! {
    /// `ScmRequestInfoData`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ScmRequestInfoData {
        pub reserved: Option<u32>,
        pub remote_request: Option<RemoteRequestScmInfo>,
    }
}

ndr_struct! {
    /// `CustomHeader`: the list of the properties of the BLOB and their sizes.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct CustomHeader {
        pub total_size: u32,
        pub header_size: u32,
        pub reserved: u32,
        pub dest_ctx: u32,
        pub property_count: u32,
        pub class_info_clsid: Uuid,
        pub clsids: Option<Vec<Uuid>>,
        pub sizes: Option<Vec<u32>>,
        pub reserved_ptr: Option<u32>,
    }
}

ndr_struct! {
    /// `customREMOTE_REPLY_SCM_INFO`: the object exporter.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RemoteReplyScmInfo {
        pub oxid: u64,
        pub oxid_bindings: Option<DualStringArrayNdr>,
        pub ipid_rem_unknown: Uuid,
        pub authn_hint: u32,
        pub server_version: ComVersion,
    }
}

ndr_struct! {
    /// `ScmReplyInfoData`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ScmReplyInfoData {
        pub reserved: Option<u32>,
        pub remote_reply: Option<RemoteReplyScmInfo>,
    }
}

ndr_struct! {
    /// `PropsOutInfo`: the interfaces returned.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PropsOutInfo {
        pub interface_count: u32,
        pub iids: Option<Vec<Uuid>>,
        pub hresults: Option<Vec<u32>>,
        pub interface_data: Option<Vec<Option<MInterfacePointer>>>,
    }
}

/// The input of an activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRequest {
    pub clsid: Uuid,
    /// The interfaces to return, at least one.
    pub iids: Vec<Uuid>,
    pub client_version: ComVersion,
    /// The protocol sequences the client supports, in [`tower_id`] values.
    pub protseqs: Vec<u16>,
}

impl ActivationRequest {
    /// Activates `clsid` for `iids`, over TCP.
    pub fn new(clsid: Uuid, iids: Vec<Uuid>) -> Self {
        Self {
            clsid,
            iids,
            client_version: crate::CLIENT_VERSION,
            protseqs: vec![tower_id::NCACN_IP_TCP],
        }
    }

    /// The activation properties BLOB: `InstantiationInfoData`, `ActivationContextInfoData`, `LocationInfoData`
    /// and `ScmRequestInfoData`, as Windows clients send them.
    pub fn properties_blob(&self) -> EncodeResult<Vec<u8>> {
        let mut instantiation = InstantiationInfoData {
            class_id: self.clsid,
            iid_count: u32::try_from(self.iids.len()).unwrap_or(u32::MAX),
            iids: Some(self.iids.clone()),
            client_version: self.client_version,
            ..InstantiationInfoData::default()
        };
        instantiation.this_size = u32::try_from(serialize(&instantiation)?.len()).unwrap_or(u32::MAX);
        let scm_request = ScmRequestInfoData {
            reserved: None,
            remote_request: Some(RemoteRequestScmInfo {
                client_imp_level: IMP_LEVEL_IDENTIFY,
                requested_protseq_count: u16::try_from(self.protseqs.len()).unwrap_or(u16::MAX),
                requested_protseqs: Some(self.protseqs.clone()),
            }),
        };
        let properties = [
            (CLSID_INSTANTIATION_INFO, serialize(&instantiation)?),
            (
                CLSID_ACTIVATION_CONTEXT_INFO,
                serialize(&ActivationContextInfoData::default())?,
            ),
            (CLSID_SERVER_LOCATION_INFO, serialize(&LocationInfoData::default())?),
            (CLSID_SCM_REQUEST_INFO, serialize(&scm_request)?),
        ];
        build_blob(&properties)
    }

    /// The `OBJREF_CUSTOM` that carries the properties.
    pub fn objref(&self) -> EncodeResult<ObjRef> {
        Ok(ObjRef {
            iid: IID_IACTIVATION_PROPERTIES_IN,
            kind: ObjRefKind::Custom {
                clsid: CLSID_ACTIVATION_PROPERTIES_IN,
                object_data: self.properties_blob()?,
            },
        })
    }

    /// The stub of `RemoteCreateInstance` or `RemoteGetClassObject` (which takes no `pUnkOuter`).
    pub fn to_stub(&self, orpc_this: &OrpcThis, opnum: u16) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        e.write_value(orpc_this)?;
        if opnum == OPNUM_REMOTE_CREATE_INSTANCE {
            // pUnkOuter: no aggregation.
            e.write_value(&None::<MInterfacePointer>)?;
        }
        e.write_value(&Some(MInterfacePointer::from_objref(&self.objref()?)))?;
        Ok(e.into_inner())
    }

    /// Reads the stub of `RemoteCreateInstance` or `RemoteGetClassObject` (`opnum`), as a server or a proxy
    /// sees it: the `ORPCTHIS` and the request.
    pub fn from_stub(stub: &[u8], opnum: u16) -> DecodeResult<(OrpcThis, Self)> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let orpc_this = d.read_value()?;
        if opnum == OPNUM_REMOTE_CREATE_INSTANCE {
            let _outer: Option<MInterfacePointer> = d.read_value()?;
        }
        let properties: Option<MInterfacePointer> = d.read_value()?;
        let properties =
            properties.ok_or_else(|| DecodeError::invalid_field("RemoteCreateInstance", "pActProperties", "null"))?;
        Ok((orpc_this, Self::from_objref(&properties.objref()?)?))
    }

    /// Reads the activation properties in (`IActivationPropertiesIn`, an `OBJREF_CUSTOM`).
    pub fn from_objref(objref: &ObjRef) -> DecodeResult<Self> {
        const CTX: &str = "ActivationPropertiesIn";
        let ObjRefKind::Custom { object_data, .. } = &objref.kind else {
            return Err(DecodeError::invalid_field(CTX, "flags", "not a custom OBJREF"));
        };
        let mut instantiation = None;
        let mut scm_request = None;
        for (clsid, data) in parse_blob(object_data)? {
            // Which of two a server takes is its business: a filter must not choose another.
            if (clsid == CLSID_INSTANTIATION_INFO && instantiation.is_some())
                || (clsid == CLSID_SCM_REQUEST_INFO && scm_request.is_some())
            {
                return Err(DecodeError::invalid_field(CTX, "pclsid", "a property given twice"));
            }
            if clsid == CLSID_INSTANTIATION_INFO {
                instantiation = Some(deserialize::<InstantiationInfoData>(data)?.0);
            } else if clsid == CLSID_SCM_REQUEST_INFO {
                scm_request = Some(deserialize::<ScmRequestInfoData>(data)?.0);
            }
        }
        let instantiation =
            instantiation.ok_or_else(|| DecodeError::invalid_field(CTX, "InstantiationInfoData", "missing"))?;
        let iids = instantiation.iids.unwrap_or_default();
        if iids.is_empty() {
            return Err(DecodeError::invalid_field(CTX, "cIID", "no interface requested"));
        }
        let protseqs = scm_request
            .and_then(|s| s.remote_request)
            .and_then(|r| r.requested_protseqs)
            .unwrap_or_default();
        Ok(Self {
            clsid: instantiation.class_id,
            iids,
            client_version: instantiation.client_version,
            protseqs,
        })
    }
}

/// Builds a BLOB from serialized properties.
pub(crate) fn build_blob(properties: &[(Uuid, Vec<u8>)]) -> EncodeResult<Vec<u8>> {
    let sizes: Vec<u32> = properties
        .iter()
        .map(|(_, data)| u32::try_from(data.len()).unwrap_or(u32::MAX))
        .collect();
    let mut header = CustomHeader {
        dest_ctx: DEST_CTX_DIFFERENT_MACHINE,
        property_count: u32::try_from(properties.len()).unwrap_or(u32::MAX),
        clsids: Some(properties.iter().map(|(clsid, _)| *clsid).collect()),
        sizes: Some(sizes),
        ..CustomHeader::default()
    };
    let header_size = serialize(&header)?.len();
    let total_size = header_size + properties.iter().map(|(_, data)| data.len()).sum::<usize>();
    header.header_size = u32::try_from(header_size).unwrap_or(u32::MAX);
    header.total_size = u32::try_from(total_size).unwrap_or(u32::MAX);
    let mut blob = Vec::with_capacity(8 + total_size);
    blob.extend_from_slice(&header.total_size.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&serialize(&header)?);
    for (_, data) in properties {
        blob.extend_from_slice(data);
    }
    Ok(blob)
}

/// The properties of a BLOB, by CLSID, still serialized.
pub fn parse_blob(blob: &[u8]) -> DecodeResult<Vec<(Uuid, &[u8])>> {
    const CTX: &str = "activation properties";
    let src = &mut ReadCursor::new(blob);
    let total_size = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
    let _reserved = src.read_u32()?;
    let body = src.read_slice(total_size)?;
    let (header, consumed): (CustomHeader, usize) = deserialize(body)?;
    let header_size = usize::try_from(header.header_size).unwrap_or(usize::MAX).max(consumed);
    let clsids = header.clsids.unwrap_or_default();
    let sizes = header.sizes.unwrap_or_default();
    if clsids.len() != sizes.len() || clsids.len() > MAX_PROPERTIES {
        return Err(DecodeError::invalid_field(CTX, "cIfs", "inconsistent property count"));
    }
    let mut rest = body
        .get(header_size..)
        .ok_or_else(|| DecodeError::invalid_field(CTX, "headerSize", "beyond the BLOB"))?;
    let mut properties = Vec::with_capacity(clsids.len());
    for (clsid, size) in clsids.into_iter().zip(sizes) {
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        let (data, tail) = rest
            .split_at_checked(size)
            .ok_or_else(|| DecodeError::invalid_field(CTX, "pSizes", "beyond the BLOB"))?;
        properties.push((clsid, data));
        rest = tail;
    }
    Ok(properties)
}

/// One interface returned by an activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivatedInterface {
    pub iid: Uuid,
    pub hresult: u32,
    /// The object reference, when `hresult` is a success.
    pub objref: Option<ObjRef>,
}

/// The activated object: its exporter and its interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationResult {
    pub oxid: u64,
    /// The object exporter's bindings, with endpoints.
    pub oxid_bindings: DualStringArray,
    /// The IPID of the exporter's `IRemUnknown`.
    pub ipid_rem_unknown: Uuid,
    /// The minimum authentication level of the exporter.
    pub authn_hint: u32,
    pub server_version: ComVersion,
    pub interfaces: Vec<ActivatedInterface>,
}

impl ActivationResult {
    /// The object reference of `iid`, if the server returned it.
    pub fn interface(&self, iid: &Uuid) -> Option<&ObjRef> {
        self.interfaces
            .iter()
            .find(|i| i.iid == *iid && i.hresult == hresult::S_OK)
            .and_then(|i| i.objref.as_ref())
    }

    /// Reads the activation properties out of their `OBJREF_CUSTOM`.
    pub fn from_objref(objref: &ObjRef) -> DecodeResult<Self> {
        const CTX: &str = "ActivationPropertiesOut";
        let ObjRefKind::Custom { object_data, .. } = &objref.kind else {
            return Err(DecodeError::invalid_field(CTX, "flags", "not a custom OBJREF"));
        };
        let mut scm_reply = None;
        let mut props_out = None;
        for (clsid, data) in parse_blob(object_data)? {
            if clsid == CLSID_SCM_REPLY_INFO {
                scm_reply = Some(deserialize::<ScmReplyInfoData>(data)?.0);
            } else if clsid == CLSID_PROPS_OUT_INFO {
                props_out = Some(deserialize::<PropsOutInfo>(data)?.0);
            }
        }
        let reply = scm_reply
            .and_then(|s| s.remote_reply)
            .ok_or_else(|| DecodeError::invalid_field(CTX, "ScmReplyInfoData", "missing"))?;
        let props = props_out.ok_or_else(|| DecodeError::invalid_field(CTX, "PropsOutInfo", "missing"))?;
        let iids = props.iids.unwrap_or_default();
        let hresults = props.hresults.unwrap_or_default();
        let data = props.interface_data.unwrap_or_default();
        if iids.len() != hresults.len() || iids.len() != data.len() {
            return Err(DecodeError::invalid_field(CTX, "cIfs", "inconsistent interface count"));
        }
        let interfaces = iids
            .into_iter()
            .zip(hresults)
            .zip(data)
            .map(|((iid, hresult), data)| {
                Ok(ActivatedInterface {
                    iid,
                    hresult,
                    objref: data.map(|d| d.objref()).transpose()?,
                })
            })
            .collect::<DecodeResult<_>>()?;
        Ok(Self {
            oxid: reply.oxid,
            oxid_bindings: reply
                .oxid_bindings
                .map(|b| b.bindings())
                .transpose()?
                .unwrap_or_default(),
            ipid_rem_unknown: reply.ipid_rem_unknown,
            authn_hint: reply.authn_hint,
            server_version: reply.server_version,
            interfaces,
        })
    }
}

/// The output of `RemoteCreateInstance` or `RemoteGetClassObject`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationResponse {
    pub orpc_that: OrpcThat,
    /// The activation properties out; none when the activation failed.
    pub properties: Option<ObjRef>,
    pub hresult: u32,
}

impl ActivationResponse {
    pub fn from_stub(stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let orpc_that = d.read_value()?;
        let properties: Option<MInterfacePointer> = d.read_value()?;
        let hresult = d.read_value()?;
        Ok(Self {
            orpc_that,
            properties: properties.map(|p| p.objref()).transpose()?,
            hresult,
        })
    }

    /// The activated object, or the HRESULT of the failure.
    pub fn result(&self) -> Result<DecodeResult<ActivationResult>, u32> {
        match &self.properties {
            Some(objref) if !hresult::failed(self.hresult) => Ok(ActivationResult::from_objref(objref)),
            _ => Err(self.hresult),
        }
    }
}

/// `IActivation::RemoteActivation` ([MS-DCOM] 3.1.2.5.2.3.1), the activation of servers older than COM 5.6.
pub const OPNUM_REMOTE_ACTIVATION: u16 = 0;

/// `MODE_GET_CLASS_OBJECT`: `RemoteActivation` returns the class factory instead of an instance.
pub const MODE_GET_CLASS_OBJECT: u32 = 0xFFFF_FFFF;

impl ActivationRequest {
    /// The stub of `IActivation::RemoteActivation`: create an instance (`mode` 0) or get the class object
    /// ([`MODE_GET_CLASS_OBJECT`]).
    pub fn to_remote_activation_stub(&self, orpc_this: &OrpcThis, mode: u32) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        e.write_value(orpc_this)?;
        e.write_value(&self.clsid)?;
        // pwszObjectName, pObjectStorage.
        e.write_value(&None::<WideString>)?;
        e.write_value(&None::<MInterfacePointer>)?;
        // ClientImpLevel: RPC_C_IMP_LEVEL_IDENTIFY.
        e.write_value(&2u32)?;
        e.write_value(&mode)?;
        e.write_value(&u32::try_from(self.iids.len()).unwrap_or(u32::MAX))?;
        e.write_value(&Some(self.iids.clone()))?;
        e.write_value(&u16::try_from(self.protseqs.len()).unwrap_or(u16::MAX))?;
        e.write_value(&self.protseqs)?;
        Ok(e.into_inner())
    }

    /// Reads the stub of `IActivation::RemoteActivation`: the `ORPCTHIS`, the request (whose client version is
    /// the `ORPCTHIS` one) and the mode.
    pub fn from_remote_activation_stub(stub: &[u8]) -> DecodeResult<(OrpcThis, Self, u32)> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let orpc_this: OrpcThis = d.read_value()?;
        let clsid = d.read_value()?;
        let _object_name: Option<WideString> = d.read_value()?;
        let _object_storage: Option<MInterfacePointer> = d.read_value()?;
        let _imp_level: u32 = d.read_value()?;
        let mode = d.read_value()?;
        let _count: u32 = d.read_value()?;
        let iids: Option<Vec<Uuid>> = d.read_value()?;
        let _protseq_count: u16 = d.read_value()?;
        let protseqs = d.read_value()?;
        let iids = iids.unwrap_or_default();
        if iids.is_empty() {
            return Err(DecodeError::invalid_field(
                "RemoteActivation",
                "Interfaces",
                "no interface requested",
            ));
        }
        let request = Self {
            clsid,
            iids,
            client_version: orpc_this.version,
            protseqs,
        };
        Ok((orpc_this, request, mode))
    }
}

/// The response of `IActivation::RemoteActivation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteActivationResponse {
    pub orpc_that: OrpcThat,
    /// `phr`: the activation's HRESULT.
    pub hresult: u32,
    /// The result, when `hresult` is a success.
    pub result: Option<ActivationResult>,
    /// The `error_status_t` of the call.
    pub status: u32,
}

impl RemoteActivationResponse {
    pub fn from_stub(iids: &[Uuid], stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let orpc_that = d.read_value()?;
        let oxid: u64 = d.read_value()?;
        let bindings: Option<DualStringArrayNdr> = d.read_value()?;
        let ipid_rem_unknown: Uuid = d.read_value()?;
        let authn_hint: u32 = d.read_value()?;
        let server_version: ComVersion = d.read_value()?;
        let hresult: u32 = d.read_value()?;
        let interface_data: Vec<Option<MInterfacePointer>> = d.read_value()?;
        let results: Vec<u32> = d.read_value()?;
        let status: u32 = d.read_value()?;
        let result = if hresult::failed(hresult) {
            None
        } else {
            let mut interfaces = Vec::with_capacity(iids.len());
            for (i, iid) in iids.iter().enumerate() {
                let hresult = results.get(i).copied().unwrap_or(hresult::E_NOINTERFACE);
                let objref = match interface_data.get(i) {
                    Some(Some(pointer)) if !hresult::failed(hresult) => Some(pointer.objref()?),
                    _ => None,
                };
                interfaces.push(ActivatedInterface {
                    iid: *iid,
                    hresult,
                    objref,
                });
            }
            Some(ActivationResult {
                oxid,
                oxid_bindings: bindings.map(|b| b.bindings()).transpose()?.unwrap_or_default(),
                ipid_rem_unknown,
                authn_hint,
                server_version,
                interfaces,
            })
        };
        Ok(Self {
            orpc_that,
            hresult,
            result,
            status,
        })
    }
}
