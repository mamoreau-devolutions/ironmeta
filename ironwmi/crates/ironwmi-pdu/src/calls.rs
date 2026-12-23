//! Stubs of the calls of a WQL query: `IWbemLevel1Login::NTLMLogin`, `IWbemServices::ExecQuery` and
//! `IEnumWbemClassObject::Next` ([MS-WMI] 3.1.4).
//!
//! Requests are ORPC stubs (`ORPCTHIS` then the parameters, NDR20); responses are decoded after `ORPCTHAT`.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult};
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, ObjRefKind, OrpcResponse, OrpcThis, orpc_request};
use ironmsrpc_ndr::{ConformantVaryingArray, NdrDecoder, WideString};
use ironwmi_wmio::{Decode as _, EncodingUnit, PageBudget, ReadCursor};

use crate::bstr::Bstr;
use crate::context::WbemContext;
use crate::status::WbemStatus;

/// The stub of `IWbemLevel1Login::NTLMLogin`: log in to `namespace` (such as `//./root/cimv2`), with an
/// optional preferred locale (such as `MS_409`) and no context.
pub fn ntlm_login_request(orpc_this: &OrpcThis, namespace: &str, locale: Option<&str>) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(&Some(WideString::from(namespace)))?;
        e.write_value(&locale.map(WideString::from))?;
        e.write_i32(0);
        e.write_value(&None::<MInterfacePointer>)
    })
}

/// The stub of `IWbemServices::ExecQuery`; `flags` are those of
/// [`flags`](crate::flags).
pub fn exec_query_request(
    orpc_this: &OrpcThis,
    language: &str,
    query: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        Bstr::from(language).write(e)?;
        Bstr::from(query).write(e)?;
        e.write_i32(flags);
        crate::services::write_context(e, context)
    })
}

/// The stub of `IEnumWbemClassObject::Next`: up to `count` objects, waiting at most `timeout` milliseconds
/// ([`WBEM_INFINITE`](crate::WBEM_INFINITE) for no limit).
pub fn enum_next_request(orpc_this: &OrpcThis, timeout: i32, count: u32) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_i32(timeout);
        e.write_u32(count);
        Ok(())
    })
}

/// The stub of `IEnumWbemClassObject::Reset` (the enumeration restarts) or `Clone` (a copy of the enumerator
/// at the same position; the response is an [`InterfaceResponse`]): no parameters.
pub fn enum_reset_request(orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |_| Ok(()))
}

/// The stub of `IEnumWbemClassObject::Skip`: passes over `count` objects, waiting at most `timeout`
/// milliseconds; the response is a status ([`decode_status`]), `WBEM_S_FALSE` when fewer remained.
pub fn enum_skip_request(orpc_this: &OrpcThis, timeout: i32, count: u32) -> EncodeResult<Vec<u8>> {
    enum_next_request(orpc_this, timeout, count)
}

/// The response of a call that returns only an HRESULT (`Reset`, `Skip`).
pub fn decode_status(stub: &[u8]) -> DecodeResult<WbemStatus> {
    let mut response = OrpcResponse::decode(stub)?;
    Ok(WbemStatus(response.decoder.read_u32()?))
}

/// The response of a call that returns one interface pointer and an HRESULT: `NTLMLogin` (`IWbemServices`)
/// or `ExecQuery` (`IEnumWbemClassObject`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceResponse {
    /// The returned reference; `None` on failure.
    pub interface: Option<ObjRef>,
    pub status: WbemStatus,
}

impl InterfaceResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        let pointer: Option<MInterfacePointer> = d.read_value()?;
        let status = WbemStatus(d.read_u32()?);
        let interface = pointer.map(|p| p.objref()).transpose()?;
        Ok(Self { interface, status })
    }
}

/// The response of `IEnumWbemClassObject::Next`.
#[derive(Debug, Clone, PartialEq)]
pub struct EnumNextResponse {
    /// The returned objects, decoded from their custom-marshaled `IWbemClassObject` references.
    pub objects: Vec<EncodingUnit>,
    /// `WBEM_S_FALSE` when the enumeration ended with fewer objects than requested, `WBEM_S_TIMEDOUT` when
    /// the timeout expired first.
    pub status: WbemStatus,
}

impl EnumNextResponse {
    const CTX: &'static str = "IEnumWbemClassObject::Next";

    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d: &mut NdrDecoder<'_> = &mut response.decoder;
        let pointers: ConformantVaryingArray<Option<MInterfacePointer>> = d.read_value()?;
        let returned = d.read_u32()? as usize;
        let status = WbemStatus(d.read_u32()?);
        if returned != pointers.items.len() {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "puReturned",
                format!("{returned} objects announced, {} transmitted", pointers.items.len()),
            ));
        }
        let length = pointers.items.iter().flatten().map(|p| p.data.len()).sum();
        let _budget = PageBudget::new(length);
        let objects = pointers
            .items
            .iter()
            .map(|pointer| {
                let pointer = pointer
                    .as_ref()
                    .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "apObjects", "NULL object"))?;
                class_object_from_interface(pointer)
            })
            .collect::<DecodeResult<_>>()?;
        Ok(Self { objects, status })
    }
}

/// Decodes a custom-marshaled `IWbemClassObject` reference: an `OBJREF_CUSTOM` whose object data is an
/// EncodingUnit ([MS-WMI] 2.2.4).
pub fn class_object_from_interface(pointer: &MInterfacePointer) -> DecodeResult<EncodingUnit> {
    const CTX: &str = "IWbemClassObject";
    let ObjRefKind::Custom { object_data, .. } = pointer.objref()?.kind else {
        return Err(DecodeError::unsupported(
            CTX,
            "an IWbemClassObject that is not custom-marshaled",
        ));
    };
    EncodingUnit::decode(&mut ReadCursor::new(&object_data))
        .map_err(|e| DecodeError::invalid_field(CTX, "EncodingUnit", e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironmsrpc_core::Uuid;
    use ironmsrpc_dcom::OrpcThat;
    use ironmsrpc_ndr::{NdrEncoder, NdrSyntax};
    use ironwmi_wmio::{
        CimBaseType, ClassPart, InstancePart, InstanceProperty, InstanceType, ObjectBlock, Property, encode_vec,
    };

    fn orpc_that(e: &mut NdrEncoder) {
        e.write_value(&OrpcThat {
            flags: 0,
            extensions: None,
        })
        .unwrap();
    }

    fn sample_object() -> EncodingUnit {
        EncodingUnit {
            object: ObjectBlock::instance(InstanceType {
                class: ClassPart {
                    name: Some("Win32_OperatingSystem".into()),
                    properties: vec![Property::new("Caption", CimBaseType::String.into(), 0, 0)],
                    ..ClassPart::default()
                },
                instance: InstancePart {
                    class_name: "Win32_OperatingSystem".into(),
                    values: vec![InstanceProperty::value(ironwmi_wmio::CimValue::String(
                        "Windows".into(),
                    ))],
                    ..InstancePart::default()
                },
            }),
        }
    }

    fn custom_pointer(object: &EncodingUnit) -> MInterfacePointer {
        MInterfacePointer::from_objref(&ObjRef {
            iid: crate::IID_IWBEM_CLASS_OBJECT,
            kind: ObjRefKind::Custom {
                clsid: crate::CLSID_WBEM_CLASS_OBJECT_UNMARSHALER,
                object_data: encode_vec(object).unwrap(),
            },
        })
    }

    #[test]
    fn requests_carry_parameters() {
        let this = OrpcThis::new(Uuid::new(1, 0, 0, [0; 8]));
        let login = ntlm_login_request(&this, "//./root/cimv2", None).unwrap();
        let namespace: Vec<u8> = "//./root/cimv2".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(login.windows(namespace.len()).any(|w| w == namespace));
        let query = exec_query_request(&this, "WQL", "SELECT * FROM Win32_OperatingSystem", 0x30, None).unwrap();
        assert!(query.len() > login.len());
        let next = enum_next_request(&this, -1, 10).unwrap();
        assert_eq!(next[next.len() - 8..], [0xFF, 0xFF, 0xFF, 0xFF, 10, 0, 0, 0]);
    }

    #[test]
    fn interface_response() {
        let objref = ObjRef {
            iid: crate::IID_IWBEM_SERVICES,
            kind: ObjRefKind::Custom {
                clsid: Uuid::new(2, 0, 0, [0; 8]),
                object_data: vec![1, 2, 3],
            },
        };
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        orpc_that(&mut e);
        e.write_value(&Some(MInterfacePointer::from_objref(&objref))).unwrap();
        e.write_u32(0);
        let response = InterfaceResponse::decode(e.as_slice()).unwrap();
        assert_eq!(response.interface, Some(objref));
        assert_eq!(response.status, WbemStatus::WBEM_S_NO_ERROR);

        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        orpc_that(&mut e);
        e.write_value(&None::<MInterfacePointer>).unwrap();
        e.write_u32(0x8004_100E);
        let response = InterfaceResponse::decode(e.as_slice()).unwrap();
        assert_eq!(response.interface, None);
        assert_eq!(response.status, WbemStatus::WBEM_E_INVALID_NAMESPACE);
    }

    #[test]
    fn enum_next_response() {
        let object = sample_object();
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        orpc_that(&mut e);
        let items = vec![Some(custom_pointer(&object)), Some(custom_pointer(&object))];
        e.write_value(&ConformantVaryingArray {
            max_count: 5,
            offset: 0,
            items,
        })
        .unwrap();
        e.write_u32(2);
        e.write_u32(1);
        let response = EnumNextResponse::decode(e.as_slice()).unwrap();
        assert_eq!(response.objects, [object.clone(), object]);
        assert_eq!(response.status, WbemStatus::WBEM_S_FALSE);
    }
}
