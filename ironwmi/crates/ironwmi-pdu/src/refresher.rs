//! Stubs of the refresher interfaces: `IWbemRefreshingServices` and `IWbemRemoteRefresher`
//! ([MS-WMI] 2.2.15 to 2.2.28, 3.1.4.12 and 3.1.4.13).
//!
//! A client obtains `IWbemRefreshingServices` from its `IWbemServices` (`IRemUnknown::RemQueryInterface`),
//! adds objects and enumerations to a refresher it names with a [`RefresherId`], then reads all of them
//! at once with `IWbemRemoteRefresher::RemoteRefresh`. An object the server cannot refresh comes back as
//! [`RefreshInfoKind::NonHiperf`]: the client reads it with `GetObject` or `CreateInstanceEnum` instead.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, OrpcResponse, OrpcThis, orpc_request};
use ironmsrpc_ndr::{AnsiString, NdrDecoder, WideString, ndr_struct, ndr_union};
use ironwmi_wmio::{ClassPart, EncodingUnit, InstancePart, PageBudget, ReadCursor, WriteBuf};

use crate::calls::class_object_from_interface;
use crate::context::WbemContext;
use crate::services::class_object_interface;
use crate::status::WbemStatus;

/// The refresher version a client announces (`dwClientRefrVersion`).
pub const CLIENT_REFRESHER_VERSION: u32 = 2;
/// The refresher version a server answers (`pdwSvrRefrVersion`).
pub const SERVER_REFRESHER_VERSION: u32 = 1;

/// `WBEM_REFRESH_TYPE_INVALID`.
pub const REFRESH_TYPE_INVALID: u32 = 0;
/// `WBEM_REFRESH_TYPE_REMOTE`.
pub const REFRESH_TYPE_REMOTE: u32 = 3;
/// `WBEM_REFRESH_TYPE_NON_HIPERF`.
pub const REFRESH_TYPE_NON_HIPERF: u32 = 6;

/// `WBEM_BLOB_TYPE_ALL`: one instance.
pub const BLOB_TYPE_ALL: i32 = 2;
/// `WBEM_BLOB_TYPE_ERROR`: no object.
pub const BLOB_TYPE_ERROR: i32 = 3;
/// `WBEM_BLOB_TYPE_ENUM`: the instances of an enumeration.
pub const BLOB_TYPE_ENUM: i32 = 4;

/// `WBEM_RECONNECT_TYPE_OBJECT`.
pub const RECONNECT_TYPE_OBJECT: i32 = 0;
/// `WBEM_RECONNECT_TYPE_ENUM`.
pub const RECONNECT_TYPE_ENUM: i32 = 1;

ndr_struct! {
    /// `_WBEM_REFRESHER_ID`: names the refresher of a client.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RefresherId {
        /// `m_szMachineName`: the NetBIOS name of the client.
        pub machine_name: Option<AnsiString>,
        /// `m_dwProcessId`: unique within the client.
        pub process_id: u32,
        /// `m_guidRefresherId`: chosen by the client.
        pub refresher_id: Uuid,
    }
}

impl RefresherId {
    pub fn new(machine_name: &str, process_id: u32, refresher_id: Uuid) -> Self {
        Self {
            machine_name: Some(AnsiString::from(machine_name)),
            process_id,
            refresher_id,
        }
    }
}

ndr_struct! {
    /// `_WBEM_REFRESH_INFO_REMOTE`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RefreshInfoRemote {
        /// `m_pRefresher`: the `IWbemRemoteRefresher`.
        pub refresher: Option<MInterfacePointer>,
        /// `m_pTemplate`: an instance with default values, whose class decodes the refreshed instances.
        pub template: Option<MInterfacePointer>,
        /// `m_Guid`: identifies the remote refresher (compare with `GetRemoteRefresher` after a reconnect).
        pub guid: Uuid,
    }
}

ndr_struct! {
    /// `_WBEM_REFRESH_INFO_NON_HIPERF`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RefreshInfoNonHiperf {
        /// `m_wszNamespace`.
        pub namespace: Option<WideString>,
        /// `m_pTemplate`.
        pub template: Option<MInterfacePointer>,
    }
}

ndr_union! {
    /// `WBEM_REFRESH_INFO_UNION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RefreshInfoUnion: u32 {
        3 => Remote(RefreshInfoRemote),
        6 => NonHiperf(RefreshInfoNonHiperf),
        0 => Invalid(u32),
    }
}

impl Default for RefreshInfoUnion {
    fn default() -> Self {
        Self::Invalid(0)
    }
}

ndr_struct! {
    /// `_WBEM_REFRESH_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RefreshInfo {
        /// `m_lType`, one of the `REFRESH_TYPE_*` constants.
        pub kind: u32,
        pub info: RefreshInfoUnion,
        /// `m_lCancelId`: the id of the object for `StopRefreshing`.
        pub cancel_id: i32,
    }
}

impl RefreshInfo {
    /// A `WBEM_REFRESH_TYPE_REMOTE` answer.
    pub fn remote(refresher: &ObjRef, template: &EncodingUnit, guid: Uuid, cancel_id: i32) -> EncodeResult<Self> {
        Ok(Self {
            kind: REFRESH_TYPE_REMOTE,
            info: RefreshInfoUnion::Remote(RefreshInfoRemote {
                refresher: Some(MInterfacePointer::from_objref(refresher)),
                template: Some(class_object_interface(template)?),
                guid,
            }),
            cancel_id,
        })
    }

    /// A `WBEM_REFRESH_TYPE_NON_HIPERF` answer.
    pub fn non_hiperf(namespace: &str, template: &EncodingUnit, cancel_id: i32) -> EncodeResult<Self> {
        Ok(Self {
            kind: REFRESH_TYPE_NON_HIPERF,
            info: RefreshInfoUnion::NonHiperf(RefreshInfoNonHiperf {
                namespace: Some(WideString::from(namespace)),
                template: Some(class_object_interface(template)?),
            }),
            cancel_id,
        })
    }

    /// The answer of a failed call: zeroes and `WBEM_REFRESH_TYPE_INVALID`.
    pub fn invalid(status: WbemStatus) -> Self {
        Self {
            kind: REFRESH_TYPE_INVALID,
            info: RefreshInfoUnion::Invalid(status.0),
            cancel_id: 0,
        }
    }

    /// The decoded answer.
    pub fn kind(&self) -> DecodeResult<RefreshInfoKind> {
        const CTX: &str = "_WBEM_REFRESH_INFO";
        let template = |pointer: &Option<MInterfacePointer>| {
            pointer
                .as_ref()
                .ok_or_else(|| DecodeError::invalid_field(CTX, "m_pTemplate", "NULL"))
                .and_then(class_object_from_interface)
        };
        Ok(match &self.info {
            RefreshInfoUnion::Remote(remote) => RefreshInfoKind::Remote {
                refresher: remote
                    .refresher
                    .as_ref()
                    .ok_or_else(|| DecodeError::invalid_field(CTX, "m_pRefresher", "NULL"))?
                    .objref()?,
                template: template(&remote.template)?,
                guid: remote.guid,
            },
            RefreshInfoUnion::NonHiperf(info) => RefreshInfoKind::NonHiperf {
                namespace: info.namespace.as_ref().map(|n| n.0.clone()).unwrap_or_default(),
                template: template(&info.template)?,
            },
            RefreshInfoUnion::Invalid(status) => RefreshInfoKind::Invalid(WbemStatus(*status)),
        })
    }
}

/// The meaning of a [`RefreshInfo`].
#[derive(Debug, Clone, PartialEq)]
pub enum RefreshInfoKind {
    /// Refreshed by the remote refresher `refresher`; `template` gives the class of the refreshed objects.
    Remote {
        refresher: ObjRef,
        template: EncodingUnit,
        guid: Uuid,
    },
    /// Not refreshable: read it with `GetObject` or `CreateInstanceEnum` in `namespace`.
    NonHiperf { namespace: String, template: EncodingUnit },
    /// The call failed.
    Invalid(WbemStatus),
}

ndr_struct! {
    /// `_WBEM_RECONNECT_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReconnectInfo {
        /// `RECONNECT_TYPE_OBJECT` or `RECONNECT_TYPE_ENUM`.
        pub kind: i32,
        /// The path of the object, or the class of the enumeration.
        pub path: Option<WideString>,
    }
}

ndr_struct! {
    /// `_WBEM_RECONNECT_RESULTS`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReconnectResult {
        /// The new cancel id.
        pub id: i32,
        pub status: u32,
    }
}

ndr_struct! {
    /// `WBEM_REFRESHED_OBJECT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RefreshedObject {
        /// `m_lRequestId`: the cancel id of the object or enumeration.
        pub request_id: i32,
        /// `m_lBlobType`, one of the `BLOB_TYPE_*` constants.
        pub blob_type: i32,
        pub blob_length: i32,
        pub blob: Option<Vec<u8>>,
    }
}

impl RefreshedObject {
    /// One refreshed instance of `class`.
    pub fn single(request_id: i32, instance: &InstancePart, class: &ClassPart) -> EncodeResult<Self> {
        Self::with_blob(
            request_id,
            BLOB_TYPE_ALL,
            instance.encode_refreshed(class).map_err(wmio)?,
        )
    }

    /// The refreshed instances of an enumeration of `class` (`WBEM_INSTANCE_BLOB`).
    pub fn enumeration(request_id: i32, instances: &[InstancePart], class: &ClassPart) -> EncodeResult<Self> {
        let mut blob = WriteBuf::new();
        blob.write_u32(1);
        blob.write_u32(u32::try_from(instances.len()).map_err(|_| too_large("numObjects"))?);
        for instance in instances {
            let encoded = instance.encode_refreshed(class).map_err(wmio)?;
            blob.write_u32(u32::try_from(encoded.len()).map_err(|_| too_large("blobSize"))?);
            blob.write_slice(&encoded);
        }
        Self::with_blob(request_id, BLOB_TYPE_ENUM, blob.into_inner())
    }

    /// An object that could not be refreshed.
    pub fn error(request_id: i32) -> Self {
        Self {
            request_id,
            blob_type: BLOB_TYPE_ERROR,
            blob_length: 0,
            blob: None,
        }
    }

    fn with_blob(request_id: i32, blob_type: i32, blob: Vec<u8>) -> EncodeResult<Self> {
        Ok(Self {
            request_id,
            blob_type,
            blob_length: i32::try_from(blob.len()).map_err(|_| too_large("m_lBlobLength"))?,
            blob: Some(blob),
        })
    }

    /// The instances of the blob, decoded with `class`: one for `BLOB_TYPE_ALL`, all of an enumeration for
    /// `BLOB_TYPE_ENUM`, none for `BLOB_TYPE_ERROR`.
    pub fn instances(&self, class: &ClassPart) -> DecodeResult<Vec<InstancePart>> {
        const CTX: &str = "WBEM_REFRESHED_OBJECT";
        let blob = self.blob.as_deref().unwrap_or_default();
        let _budget = PageBudget::new(blob.len());
        let decode = |bytes: &[u8]| {
            InstancePart::decode_refreshed(bytes, class)
                .map_err(|e| DecodeError::invalid_field(CTX, "m_pbBlob", e.to_string()))
        };
        match self.blob_type {
            BLOB_TYPE_ERROR => Ok(Vec::new()),
            BLOB_TYPE_ALL => Ok(vec![decode(blob)?]),
            BLOB_TYPE_ENUM => {
                let mut src = ReadCursor::new(blob);
                let read = |src: &mut ReadCursor<'_>| {
                    src.read_u32()
                        .map_err(|e| DecodeError::invalid_field(CTX, "WBEM_INSTANCE_BLOB", e.to_string()))
                };
                let version = read(&mut src)?;
                if version != 1 {
                    return Err(DecodeError::invalid_field(CTX, "Version", format!("{version}")));
                }
                let count = read(&mut src)? as usize;
                let mut instances = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let size = read(&mut src)? as usize;
                    let bytes = src
                        .read_slice(size)
                        .map_err(|e| DecodeError::invalid_field(CTX, "blobSize", e.to_string()))?;
                    instances.push(decode(bytes)?);
                }
                Ok(instances)
            }
            other => Err(DecodeError::invalid_field(CTX, "m_lBlobType", format!("{other}"))),
        }
    }
}

fn wmio(error: ironwmi_wmio::EncodeError) -> EncodeError {
    EncodeError::invalid_field("WBEM_REFRESHED_OBJECT", "m_pbBlob", error.to_string())
}

fn too_large(field: &'static str) -> EncodeError {
    EncodeError::invalid_field("WBEM_REFRESHED_OBJECT", field, "too large")
}

/// The stub of `IWbemRefreshingServices::AddObjectToRefresher`: the instance at `path`.
pub fn add_object_to_refresher_request(
    orpc_this: &OrpcThis,
    id: &RefresherId,
    path: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(id)?;
        e.write_value(&WideString::from(path))?;
        e.write_i32(flags);
        crate::services::write_context(e, context)?;
        e.write_u32(CLIENT_REFRESHER_VERSION);
        Ok(())
    })
}

/// The stub of `IWbemRefreshingServices::AddObjectToRefresherByTemplate`: the instance `template`.
pub fn add_object_by_template_request(
    orpc_this: &OrpcThis,
    id: &RefresherId,
    template: &EncodingUnit,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    let template = class_object_interface(template)?;
    orpc_request(orpc_this, |e| {
        e.write_value(id)?;
        e.write_value(&Some(template))?;
        e.write_i32(flags);
        crate::services::write_context(e, context)?;
        e.write_u32(CLIENT_REFRESHER_VERSION);
        Ok(())
    })
}

/// The stub of `IWbemRefreshingServices::AddEnumToRefresher`: all the instances of `class`.
pub fn add_enum_to_refresher_request(
    orpc_this: &OrpcThis,
    id: &RefresherId,
    class: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    add_object_to_refresher_request(orpc_this, id, class, flags, context)
}

/// The response of the `AddObjectToRefresher`, `AddObjectToRefresherByTemplate` and `AddEnumToRefresher`
/// calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshInfoResponse {
    pub info: RefreshInfo,
    pub server_version: u32,
    pub status: WbemStatus,
}

impl RefreshInfoResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d: &mut NdrDecoder<'_> = &mut response.decoder;
        Ok(Self {
            info: d.read_value()?,
            server_version: d.read_u32()?,
            status: WbemStatus(d.read_u32()?),
        })
    }
}

/// The stub of `IWbemRefreshingServices::RemoveObjectFromRefresher` (Windows answers
/// `WBEM_E_NOT_AVAILABLE`); the response is a [`VersionResponse`].
pub fn remove_object_from_refresher_request(
    orpc_this: &OrpcThis,
    id: &RefresherId,
    cancel_id: i32,
    flags: i32,
) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(id)?;
        e.write_i32(cancel_id);
        e.write_i32(flags);
        e.write_u32(CLIENT_REFRESHER_VERSION);
        Ok(())
    })
}

/// The response of a call that returns the server version and an HRESULT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionResponse {
    pub server_version: u32,
    pub status: WbemStatus,
}

impl VersionResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        Ok(Self {
            server_version: d.read_u32()?,
            status: WbemStatus(d.read_u32()?),
        })
    }
}

/// The stub of `IWbemRefreshingServices::GetRemoteRefresher`.
pub fn get_remote_refresher_request(orpc_this: &OrpcThis, id: &RefresherId, flags: i32) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(id)?;
        e.write_i32(flags);
        e.write_u32(CLIENT_REFRESHER_VERSION);
        Ok(())
    })
}

/// The response of `IWbemRefreshingServices::GetRemoteRefresher`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefresherResponse {
    pub refresher: Option<ObjRef>,
    pub guid: Uuid,
    pub server_version: u32,
    pub status: WbemStatus,
}

impl RemoteRefresherResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        let pointer: Option<MInterfacePointer> = d.read_value()?;
        Ok(Self {
            refresher: pointer.map(|p| p.objref()).transpose()?,
            guid: d.read_value()?,
            server_version: d.read_u32()?,
            status: WbemStatus(d.read_u32()?),
        })
    }
}

/// The stub of `IWbemRefreshingServices::ReconnectRemoteRefresher`: adds back `objects` to the refresher.
pub fn reconnect_remote_refresher_request(
    orpc_this: &OrpcThis,
    id: &RefresherId,
    flags: i32,
    objects: &[ReconnectInfo],
) -> EncodeResult<Vec<u8>> {
    let count = i32::try_from(objects.len())
        .map_err(|_| EncodeError::invalid_field("ReconnectRemoteRefresher", "lNumObjects", "too many"))?;
    orpc_request(orpc_this, |e| {
        e.write_value(id)?;
        e.write_i32(flags);
        e.write_i32(count);
        e.write_u32(CLIENT_REFRESHER_VERSION);
        e.write_value(&objects.to_vec())?;
        e.write_value(&vec![ReconnectResult::default(); objects.len()])
    })
}

/// The response of `IWbemRefreshingServices::ReconnectRemoteRefresher`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectResponse {
    /// One result per reconnected object, in order.
    pub results: Vec<ReconnectResult>,
    pub server_version: u32,
    pub status: WbemStatus,
}

impl ReconnectResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        Ok(Self {
            results: d.read_value()?,
            server_version: d.read_u32()?,
            status: WbemStatus(d.read_u32()?),
        })
    }
}

/// The stub of `IWbemRemoteRefresher::RemoteRefresh`.
pub fn remote_refresh_request(orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_i32(0);
        Ok(())
    })
}

/// The response of `IWbemRemoteRefresher::RemoteRefresh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefreshResponse {
    pub objects: Vec<RefreshedObject>,
    pub status: WbemStatus,
}

impl RemoteRefreshResponse {
    const CTX: &'static str = "IWbemRemoteRefresher::RemoteRefresh";

    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        let count = d.read_i32()?;
        let objects: Option<Vec<RefreshedObject>> = d.read_value()?;
        let status = WbemStatus(d.read_u32()?);
        let objects = objects.unwrap_or_default();
        if usize::try_from(count).ok() != Some(objects.len()) && !(count == 0 && objects.is_empty()) {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "plNumObjects",
                format!("{count} announced, {} transmitted", objects.len()),
            ));
        }
        Ok(Self { objects, status })
    }

    /// Encodes the response (for a server), after its `ORPCTHAT`.
    pub fn encode(&self, e: &mut ironmsrpc_ndr::NdrEncoder) -> EncodeResult<()> {
        let count = i32::try_from(self.objects.len())
            .map_err(|_| EncodeError::invalid_field(Self::CTX, "plNumObjects", "too many"))?;
        e.write_i32(count);
        e.write_value(&Some(self.objects.clone()))?;
        e.write_u32(self.status.0);
        Ok(())
    }
}

/// The stub of `IWbemRemoteRefresher::StopRefreshing`: stops refreshing the objects of `cancel_ids`; the
/// response is a status ([`decode_status`](crate::decode_status)).
pub fn stop_refreshing_request(orpc_this: &OrpcThis, cancel_ids: &[i32]) -> EncodeResult<Vec<u8>> {
    let count = i32::try_from(cancel_ids.len())
        .map_err(|_| EncodeError::invalid_field("StopRefreshing", "lNumIds", "too many"))?;
    orpc_request(orpc_this, |e| {
        e.write_i32(count);
        e.write_value(&cancel_ids.to_vec())?;
        e.write_i32(0);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironmsrpc_dcom::OrpcThat;
    use ironmsrpc_ndr::{NdrEncoder, NdrSyntax};
    use ironwmi_wmio::{CimBaseType, CimValue, InstanceProperty, InstanceType, ObjectBlock, Property};

    fn class() -> ClassPart {
        ClassPart {
            name: Some("Test_Counter".into()),
            properties: vec![
                Property::new("Name", CimBaseType::String.into(), 0, 0),
                Property::new("Value", CimBaseType::Uint64.into(), 1, 0),
            ],
            ..ClassPart::default()
        }
    }

    fn instance(name: &str, value: u64) -> InstancePart {
        InstancePart {
            class_name: "Test_Counter".into(),
            values: vec![
                InstanceProperty::value(CimValue::String(name.into())),
                InstanceProperty::value(CimValue::Uint64(value)),
            ],
            ..InstancePart::default()
        }
    }

    fn orpc_that(e: &mut NdrEncoder) {
        e.write_value(&OrpcThat {
            flags: 0,
            extensions: None,
        })
        .unwrap();
    }

    #[test]
    fn refreshed_objects_round_trip() {
        let class = class();
        let single = RefreshedObject::single(7, &instance("a", 1), &class).unwrap();
        let many = RefreshedObject::enumeration(8, &[instance("b", 2), instance("c", 3)], &class).unwrap();
        let response = RemoteRefreshResponse {
            objects: vec![single, many, RefreshedObject::error(9)],
            status: WbemStatus::WBEM_S_NO_ERROR,
        };
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        orpc_that(&mut e);
        response.encode(&mut e).unwrap();
        let decoded = RemoteRefreshResponse::decode(e.as_slice()).unwrap();
        assert_eq!(decoded, response);
        assert_eq!(decoded.objects[0].instances(&class).unwrap(), [instance("a", 1)]);
        assert_eq!(
            decoded.objects[1].instances(&class).unwrap(),
            [instance("b", 2), instance("c", 3)]
        );
        assert!(decoded.objects[2].instances(&class).unwrap().is_empty());
    }

    #[test]
    fn refresh_info_round_trip() {
        let template = EncodingUnit {
            object: ObjectBlock::instance(InstanceType {
                class: class(),
                instance: instance("", 0),
            }),
        };
        let objref = ObjRef {
            iid: crate::IID_IWBEM_REMOTE_REFRESHER,
            kind: ironmsrpc_dcom::ObjRefKind::Custom {
                clsid: Uuid::new(2, 0, 0, [0; 8]),
                object_data: vec![1, 2, 3],
            },
        };
        let guid = Uuid::new(5, 6, 7, [8; 8]);
        for info in [
            RefreshInfo::remote(&objref, &template, guid, 4).unwrap(),
            RefreshInfo::non_hiperf("root\\cimv2", &template, 5).unwrap(),
            RefreshInfo::invalid(WbemStatus::WBEM_E_INVALID_CLASS),
        ] {
            let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
            orpc_that(&mut e);
            e.write_value(&info).unwrap();
            e.write_u32(SERVER_REFRESHER_VERSION);
            e.write_u32(0);
            let response = RefreshInfoResponse::decode(e.as_slice()).unwrap();
            assert_eq!(response.info, info);
            assert_eq!(response.server_version, 1);
            match response.info.kind().unwrap() {
                RefreshInfoKind::Remote {
                    refresher,
                    template: t,
                    guid: g,
                } => assert_eq!((refresher, t, g), (objref.clone(), template.clone(), guid)),
                RefreshInfoKind::NonHiperf { namespace, template: t } => {
                    assert_eq!((namespace.as_str(), t), ("root\\cimv2", template.clone()));
                }
                RefreshInfoKind::Invalid(status) => assert_eq!(status, WbemStatus::WBEM_E_INVALID_CLASS),
            }
        }
    }

    #[test]
    fn requests_carry_the_refresher_id() {
        let this = OrpcThis::new(Uuid::new(1, 0, 0, [0; 8]));
        let id = RefresherId::new("CLIENT", 42, Uuid::new(9, 9, 9, [9; 8]));
        let add = add_enum_to_refresher_request(&this, &id, "Win32_PerfRawData_PerfOS_Processor", 0, None).unwrap();
        assert!(add.windows(7).any(|w| w == b"CLIENT\0"));
        assert_eq!(add[add.len() - 4..], [2, 0, 0, 0]);
        let stop = stop_refreshing_request(&this, &[3, 4]).unwrap();
        assert_eq!(
            stop[stop.len() - 20..],
            [2, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]
        );
        let reconnect = reconnect_remote_refresher_request(
            &this,
            &id,
            0,
            &[ReconnectInfo {
                kind: RECONNECT_TYPE_ENUM,
                path: Some(WideString::from("X")),
            }],
        )
        .unwrap();
        assert!(reconnect.len() > add.len() / 2);
    }
}
