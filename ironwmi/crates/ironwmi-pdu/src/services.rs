//! Stubs of the synchronous object calls of `IWbemServices`: `GetObject`, `PutInstance`, `DeleteInstance`,
//! `CreateClassEnum`, `CreateInstanceEnum` and `ExecMethod` ([MS-WMI] 3.1.4.3).
//!
//! Calls are made with an optional context (`pCtx`) and without `IWbemCallResult` (`ppCallResult` NULL), so
//! that the server answers synchronously; do not pass [`flags::RETURN_IMMEDIATELY`](crate::flags) to them.

use ironmsrpc_core::{DecodeResult, EncodeError, EncodeResult};
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, ObjRefKind, OrpcResponse, OrpcThis, orpc_request};
use ironmsrpc_ndr::NdrEncoder;
use ironwmi_wmio::{EncodingUnit, encode_vec};

use crate::bstr::Bstr;
use crate::calls::class_object_from_interface;
use crate::context::WbemContext;
use crate::status::WbemStatus;
use crate::{CLSID_WBEM_CLASS_OBJECT_UNMARSHALER, IID_IWBEM_CLASS_OBJECT};

/// Custom-marshals `object` as an `IWbemClassObject` reference ([MS-WMI] 2.2.4), the form of input objects
/// (`PutInstance`, the input parameters of `ExecMethod`).
pub fn class_object_interface(object: &EncodingUnit) -> EncodeResult<MInterfacePointer> {
    let object_data = encode_vec(object)
        .map_err(|e| EncodeError::invalid_field("IWbemClassObject", "EncodingUnit", e.to_string()))?;
    Ok(MInterfacePointer::from_objref(&ObjRef {
        iid: IID_IWBEM_CLASS_OBJECT,
        kind: ObjRefKind::Custom {
            clsid: CLSID_WBEM_CLASS_OBJECT_UNMARSHALER,
            object_data,
        },
    }))
}

/// `[in] IWbemContext* pCtx`.
pub(crate) fn write_context(e: &mut NdrEncoder, context: Option<&WbemContext>) -> EncodeResult<()> {
    e.write_value(&context.map(WbemContext::to_interface).transpose()?)
}

/// `[in, out, unique] IWbemClassObject**` that asks for the object: a pointer to a NULL interface pointer.
fn object_out(e: &mut NdrEncoder) -> EncodeResult<()> {
    e.write_value(&Some(None::<MInterfacePointer>))
}

/// `[in, out, unique] IWbemCallResult** ppCallResult`: NULL, for a synchronous call.
fn no_call_result(e: &mut NdrEncoder) -> EncodeResult<()> {
    e.write_value(&None::<Option<MInterfacePointer>>)
}

/// The stub of `IWbemServices::GetObject`: the class or instance at `path`, such as `Win32_Process` or
/// `Win32_Process.Handle="4"`.
pub fn get_object_request(
    orpc_this: &OrpcThis,
    path: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        Bstr::from(path).write(e)?;
        e.write_i32(flags);
        write_context(e, context)?;
        object_out(e)?;
        no_call_result(e)
    })
}

/// The stub of `IWbemServices::PutInstance`: creates or updates `instance`, according to `flags`
/// ([`CREATE_OR_UPDATE`](crate::flags::CREATE_OR_UPDATE), [`UPDATE_ONLY`](crate::flags::UPDATE_ONLY),
/// [`CREATE_ONLY`](crate::flags::CREATE_ONLY)).
pub fn put_instance_request(
    orpc_this: &OrpcThis,
    instance: &EncodingUnit,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    let pointer = class_object_interface(instance)?;
    orpc_request(orpc_this, |e| {
        e.write_value(&Some(pointer))?;
        e.write_i32(flags);
        write_context(e, context)?;
        no_call_result(e)
    })
}

/// The stub of `IWbemServices::DeleteInstance`: deletes the instance at `path`.
pub fn delete_instance_request(
    orpc_this: &OrpcThis,
    path: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        Bstr::from(path).write(e)?;
        e.write_i32(flags);
        write_context(e, context)?;
        no_call_result(e)
    })
}

fn enum_request(orpc_this: &OrpcThis, class: &str, flags: i32, context: Option<&WbemContext>) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        Bstr::from(class).write(e)?;
        e.write_i32(flags);
        write_context(e, context)
    })
}

/// The stub of `IWbemServices::CreateClassEnum`: the subclasses of `superclass` (all classes when empty).
/// The response is an [`InterfaceResponse`](crate::InterfaceResponse) carrying an `IEnumWbemClassObject`.
pub fn create_class_enum_request(
    orpc_this: &OrpcThis,
    superclass: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    enum_request(orpc_this, superclass, flags, context)
}

/// The stub of `IWbemServices::CreateInstanceEnum`: the instances of `class`. The response is an
/// [`InterfaceResponse`](crate::InterfaceResponse) carrying an `IEnumWbemClassObject`.
pub fn create_instance_enum_request(
    orpc_this: &OrpcThis,
    class: &str,
    flags: i32,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    enum_request(orpc_this, class, flags, context)
}

/// The stub of `IWbemServices::ExecMethod`: calls `method` on the class or instance at `path`, with
/// `input`, an instance of the input signature of the method, or no input parameters.
pub fn exec_method_request(
    orpc_this: &OrpcThis,
    path: &str,
    method: &str,
    flags: i32,
    input: Option<&EncodingUnit>,
    context: Option<&WbemContext>,
) -> EncodeResult<Vec<u8>> {
    let input = input.map(class_object_interface).transpose()?;
    orpc_request(orpc_this, |e| {
        Bstr::from(path).write(e)?;
        Bstr::from(method).write(e)?;
        e.write_i32(flags);
        write_context(e, context)?;
        e.write_value(&input)?;
        object_out(e)?;
        no_call_result(e)
    })
}

/// The response of `GetObject` (the object) or `ExecMethod` (the output parameters).
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectResponse {
    /// The returned object; `None` on failure, or for a method without output parameters.
    pub object: Option<EncodingUnit>,
    pub status: WbemStatus,
}

impl ObjectResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        let pointer: Option<Option<MInterfacePointer>> = d.read_value()?;
        let _call_result: Option<Option<MInterfacePointer>> = d.read_value()?;
        let status = WbemStatus(d.read_u32()?);
        let object = match pointer.flatten() {
            // A failed call can leave garbage behind; only decode the object of a successful one.
            Some(pointer) if !status.is_error() => Some(class_object_from_interface(&pointer)?),
            _ => None,
        };
        Ok(Self { object, status })
    }
}

/// The response of `PutInstance` or `DeleteInstance`: only a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusResponse {
    pub status: WbemStatus,
}

impl StatusResponse {
    pub fn decode(stub: &[u8]) -> DecodeResult<Self> {
        let mut response = OrpcResponse::decode(stub)?;
        let d = &mut response.decoder;
        let _call_result: Option<Option<MInterfacePointer>> = d.read_value()?;
        Ok(Self {
            status: WbemStatus(d.read_u32()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironmsrpc_core::Uuid;
    use ironmsrpc_dcom::OrpcThat;
    use ironmsrpc_ndr::NdrSyntax;
    use ironwmi_wmio::{
        CimBaseType, CimValue, ClassPart, InstancePart, InstanceProperty, InstanceType, ObjectBlock, Property,
    };

    fn sample() -> EncodingUnit {
        EncodingUnit {
            object: ObjectBlock::instance(InstanceType {
                class: ClassPart {
                    name: Some("__PARAMETERS".into()),
                    properties: vec![Property::new("ReturnValue", CimBaseType::Uint32.into(), 0, 0)],
                    ..ClassPart::default()
                },
                instance: InstancePart {
                    class_name: "__PARAMETERS".into(),
                    values: vec![InstanceProperty::value(CimValue::Uint32(0))],
                    ..InstancePart::default()
                },
            }),
        }
    }

    fn response(write: impl FnOnce(&mut NdrEncoder)) -> Vec<u8> {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        e.write_value(&OrpcThat {
            flags: 0,
            extensions: None,
        })
        .unwrap();
        write(&mut e);
        e.as_slice().to_vec()
    }

    #[test]
    fn requests_end_with_out_pointers() {
        let this = OrpcThis::new(Uuid::new(1, 0, 0, [0; 8]));
        // pCtx NULL, ppObject -> NULL, ppCallResult NULL.
        let get = get_object_request(&this, "Win32_Process", 0, None).unwrap();
        assert_eq!(get[get.len() - 16..get.len() - 12], [0, 0, 0, 0]);
        assert_ne!(get[get.len() - 12..get.len() - 8], [0, 0, 0, 0]);
        assert_eq!(get[get.len() - 8..], [0; 8]);
        let delete = delete_instance_request(&this, "Win32_Environment.Name=\"X\"", 0, None).unwrap();
        assert_eq!(delete[delete.len() - 8..], [0; 8]);
        let method = exec_method_request(&this, "Win32_Process", "Create", 0, Some(&sample()), None).unwrap();
        let put = put_instance_request(&this, &sample(), crate::flags::CREATE_ONLY, None).unwrap();
        assert!(method.len() > put.len());
    }

    #[test]
    fn object_response() {
        let object = sample();
        let stub = response(|e| {
            e.write_value(&Some(Some(class_object_interface(&object).unwrap())))
                .unwrap();
            e.write_value(&None::<Option<MInterfacePointer>>).unwrap();
            e.write_u32(0);
        });
        let decoded = ObjectResponse::decode(&stub).unwrap();
        assert_eq!(decoded.object, Some(object));
        assert_eq!(decoded.status, WbemStatus::WBEM_S_NO_ERROR);

        let stub = response(|e| {
            e.write_value(&Some(None::<MInterfacePointer>)).unwrap();
            e.write_value(&None::<Option<MInterfacePointer>>).unwrap();
            e.write_u32(0x8004_1002);
        });
        let decoded = ObjectResponse::decode(&stub).unwrap();
        assert_eq!(decoded.object, None);
        assert_eq!(decoded.status, WbemStatus::WBEM_E_NOT_FOUND);
    }

    #[test]
    fn status_response() {
        let stub = response(|e| {
            e.write_value(&None::<Option<MInterfacePointer>>).unwrap();
            e.write_u32(0x8004_1002);
        });
        assert_eq!(
            StatusResponse::decode(&stub).unwrap().status,
            WbemStatus::WBEM_E_NOT_FOUND
        );
    }
}
