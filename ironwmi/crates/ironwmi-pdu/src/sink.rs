//! Asynchronous calls ([MS-WMI] 3.1.1.1.3): the `*Async` methods of `IWbemServices`, which take an
//! `IWbemObjectSink` that the client hosts, `IWbemServices::CancelAsyncCall`, and the calls the server makes on
//! the sink, `IWbemObjectSink::Indicate` and `SetStatus` ([MS-WMI] 3.1.4.2).
//!
//! The responses of the `*Async` methods, of `CancelAsyncCall` and of the sink's methods are a bare HRESULT
//! ([`decode_status`](crate::decode_status)).
//!
//! [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult};
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, OrpcThis, orpc_request};
use ironmsrpc_ndr::{NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType};
use ironwmi_wmio::{EncodingUnit, PageBudget};

use crate::bstr::Bstr;
use crate::calls::class_object_from_interface;
use crate::context::WbemContext;
use crate::services::{class_object_interface, write_context};
use crate::status::WbemStatus;

/// `WBEM_STATUS_COMPLETE`: `SetStatus` ends the operation.
pub const WBEM_STATUS_COMPLETE: i32 = 0;
/// `WBEM_STATUS_PROGRESS`: `SetStatus` reports progress (with `WBEM_FLAG_SEND_STATUS`).
pub const WBEM_STATUS_PROGRESS: i32 = 2;

/// A conformant array (`size_is`): its maximum count, then its elements, then their referents.
#[derive(Debug, Clone, PartialEq, Default)]
struct ConformantArray<T>(Vec<T>);

impl<T: NdrType> NdrType for ConformantArray<T> {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax).max(syntax.pointer_size())
    }
}

impl<T: NdrEncode> NdrEncode for ConformantArray<T> {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.0.len())
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.0.iter().try_for_each(|item| item.encode_inline(e))
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.0.iter().try_for_each(|item| item.encode_deferred(e))
    }
}

impl<T: NdrDecode> NdrDecode for ConformantArray<T> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let count = d.read_count()?;
        d.push_conformance(count);
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let count = d.pop_conformance()?;
        d.check_count(count)?;
        (0..count)
            .map(|_| T::decode_inline(d))
            .collect::<DecodeResult<_>>()
            .map(Self)
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.0.iter_mut().try_for_each(|item| item.decode_deferred(d))
    }
}

/// An asynchronous `IWbemServices` call: what it asks, without the flags, context and sink every one takes.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum AsyncCall<'a> {
    /// `GetObjectAsync`: the class or instance at a path.
    GetObject { path: &'a str },
    /// `PutClassAsync`: creates or updates a class.
    PutClass { class: &'a EncodingUnit },
    /// `DeleteClassAsync`.
    DeleteClass { class: &'a str },
    /// `CreateClassEnumAsync`: the subclasses of a class (every class for an empty name).
    CreateClassEnum { superclass: &'a str },
    /// `PutInstanceAsync`: creates or updates an instance.
    PutInstance { instance: &'a EncodingUnit },
    /// `DeleteInstanceAsync`: the instance at a path.
    DeleteInstance { path: &'a str },
    /// `CreateInstanceEnumAsync`: the instances of a class.
    CreateInstanceEnum { class: &'a str },
    /// `ExecQueryAsync`: a WQL query.
    ExecQuery { query: &'a str },
    /// `ExecNotificationQueryAsync`: a WQL event query; events come until the call is cancelled.
    ExecNotificationQuery { query: &'a str },
    /// `ExecMethodAsync`: a method of the class or instance at a path, with its input parameters.
    ExecMethod {
        path: &'a str,
        method: &'a str,
        input: Option<&'a EncodingUnit>,
    },
}

impl AsyncCall<'_> {
    /// The opnum on `IWbemServices`.
    pub fn opnum(&self) -> u16 {
        match self {
            Self::GetObject { .. } => crate::OPNUM_GET_OBJECT_ASYNC,
            Self::PutClass { .. } => crate::OPNUM_PUT_CLASS_ASYNC,
            Self::DeleteClass { .. } => crate::OPNUM_DELETE_CLASS_ASYNC,
            Self::CreateClassEnum { .. } => crate::OPNUM_CREATE_CLASS_ENUM_ASYNC,
            Self::PutInstance { .. } => crate::OPNUM_PUT_INSTANCE_ASYNC,
            Self::DeleteInstance { .. } => crate::OPNUM_DELETE_INSTANCE_ASYNC,
            Self::CreateInstanceEnum { .. } => crate::OPNUM_CREATE_INSTANCE_ENUM_ASYNC,
            Self::ExecQuery { .. } => crate::OPNUM_EXEC_QUERY_ASYNC,
            Self::ExecNotificationQuery { .. } => crate::OPNUM_EXEC_NOTIFICATION_QUERY_ASYNC,
            Self::ExecMethod { .. } => crate::OPNUM_EXEC_METHOD_ASYNC,
        }
    }

    /// The request stub, with `sink` (the client's `IWbemObjectSink`) as the response handler.
    pub fn request(
        &self,
        orpc_this: &OrpcThis,
        flags: i32,
        context: Option<&WbemContext>,
        sink: &ObjRef,
    ) -> EncodeResult<Vec<u8>> {
        let object = |unit: &EncodingUnit| class_object_interface(unit).map(Some);
        orpc_request(orpc_this, |e| {
            match self {
                Self::GetObject { path: text }
                | Self::DeleteClass { class: text }
                | Self::CreateClassEnum { superclass: text }
                | Self::DeleteInstance { path: text }
                | Self::CreateInstanceEnum { class: text } => Bstr::from(*text).write(e)?,
                Self::PutClass { class: unit } | Self::PutInstance { instance: unit } => {
                    e.write_value(&object(unit)?)?;
                }
                Self::ExecQuery { query } | Self::ExecNotificationQuery { query } => {
                    Bstr::from("WQL").write(e)?;
                    Bstr::from(*query).write(e)?;
                }
                Self::ExecMethod { path, method, .. } => {
                    Bstr::from(*path).write(e)?;
                    Bstr::from(*method).write(e)?;
                }
            }
            e.write_i32(flags);
            write_context(e, context)?;
            if let Self::ExecMethod { input, .. } = self {
                e.write_value(&input.map(object).transpose()?.flatten())?;
            }
            e.write_value(&Some(MInterfacePointer::from_objref(sink)))
        })
    }
}

/// The stub of `IWbemServices::CancelAsyncCall`: cancels the calls whose response handler is `sink`.
pub fn cancel_async_call_request(orpc_this: &OrpcThis, sink: &ObjRef) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_value(&Some(MInterfacePointer::from_objref(sink)))
    })
}

/// The stub of `IEnumWbemClassObject::NextAsync`: the next `count` objects of the enumerator, delivered to
/// `sink` ([MS-WMI] 3.1.4.4.3); the final status is `WBEM_S_FALSE` when the enumeration ends first.
///
/// [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
pub fn next_async_request(orpc_this: &OrpcThis, count: u32, sink: &ObjRef) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        e.write_u32(count);
        e.write_value(&Some(MInterfacePointer::from_objref(sink)))
    })
}

/// The stub of `IWbemServices::QueryObjectSink` ([MS-WMI] 3.1.4.3.3): the server's `IWbemObjectSink` for the
/// namespace, to which a client indicates event objects. The response is an [`crate::InterfaceResponse`].
///
/// [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
pub fn query_object_sink_request(orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
    orpc_request(orpc_this, |e| {
        // lFlags: must be 0.
        e.write_i32(0);
        Ok(())
    })
}

/// The sink parameter of a `*Async` request or of `CancelAsyncCall`, read after the other parameters.
pub fn read_sink(d: &mut NdrDecoder<'_>) -> DecodeResult<ObjRef> {
    let pointer: Option<MInterfacePointer> = d.read_value()?;
    pointer
        .ok_or_else(|| DecodeError::invalid_field("IWbemObjectSink", "pResponseHandler", "NULL"))?
        .objref()
}

/// `IWbemObjectSink::Indicate`: result objects.
#[derive(Debug, Clone, PartialEq)]
pub struct Indicate {
    pub objects: Vec<EncodingUnit>,
}

impl Indicate {
    const CTX: &'static str = "IWbemObjectSink::Indicate";

    /// The request stub, each object custom-marshaled.
    pub fn request(&self, orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
        let pointers = self
            .objects
            .iter()
            .map(|object| class_object_interface(object).map(Some))
            .collect::<EncodeResult<Vec<_>>>()?;
        orpc_request(orpc_this, |e| {
            e.write_i32(i32::try_from(pointers.len()).unwrap_or(i32::MAX));
            e.write_value(&ConformantArray(pointers))
        })
    }

    /// Reads the parameters, after the `ORPCTHIS`.
    pub fn decode(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let count = d.read_i32()?;
        let pointers: ConformantArray<Option<MInterfacePointer>> = d.read_value()?;
        if usize::try_from(count).ok() != Some(pointers.0.len()) {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "lObjectCount",
                format!("{count} objects announced, {} transmitted", pointers.0.len()),
            ));
        }
        let length = pointers.0.iter().flatten().map(|p| p.data.len()).sum();
        let _budget = PageBudget::new(length);
        let objects = pointers
            .0
            .iter()
            .map(|pointer| {
                let pointer = pointer
                    .as_ref()
                    .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "apObjArray", "NULL object"))?;
                class_object_from_interface(pointer)
            })
            .collect::<DecodeResult<_>>()?;
        Ok(Self { objects })
    }
}

/// `IWbemObjectSink::SetStatus`: the end of the operation, or its progress.
#[derive(Debug, Clone, PartialEq)]
pub struct SetStatus {
    /// [`WBEM_STATUS_COMPLETE`] or [`WBEM_STATUS_PROGRESS`].
    pub flags: i32,
    /// The result of the operation, as its synchronous form returns it (or the progress).
    pub status: WbemStatus,
    /// The result string (`IWbemCallResult::GetResultString`): the path of a created instance.
    pub param: Option<String>,
    /// An error object (`__ExtendedStatus`).
    pub object: Option<EncodingUnit>,
}

impl SetStatus {
    /// The final status `status`.
    pub fn complete(status: WbemStatus) -> Self {
        Self {
            flags: WBEM_STATUS_COMPLETE,
            status,
            param: None,
            object: None,
        }
    }

    /// The request stub.
    pub fn request(&self, orpc_this: &OrpcThis) -> EncodeResult<Vec<u8>> {
        let object = self.object.as_ref().map(class_object_interface).transpose()?;
        orpc_request(orpc_this, |e| {
            e.write_i32(self.flags);
            e.write_u32(self.status.0);
            match &self.param {
                Some(param) => Bstr::from(param.as_str()).write(e)?,
                None => e.write_pointer(false),
            }
            e.write_value(&object)
        })
    }

    /// Reads the parameters, after the `ORPCTHIS`.
    pub fn decode(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let flags = d.read_i32()?;
        let status = WbemStatus(d.read_u32()?);
        let param = Bstr::read_optional(d)?;
        let object: Option<MInterfacePointer> = d.read_value()?;
        Ok(Self {
            flags,
            status,
            param,
            object: object.as_ref().map(class_object_from_interface).transpose()?,
        })
    }

    /// Whether the operation is over.
    pub fn is_complete(&self) -> bool {
        self.flags == WBEM_STATUS_COMPLETE
    }
}

#[cfg(test)]
mod tests {
    use ironmsrpc_dcom::ObjRefKind;
    use ironwmi_wmio::{
        CimBaseType, CimValue, ClassPart, InstancePart, InstanceProperty, InstanceType, NdFlags, ObjectBlock, Property,
    };

    use super::*;

    fn orpc_this() -> OrpcThis {
        OrpcThis::new(ironmsrpc_core::Uuid::new(1, 0, 0, [0; 8]))
    }

    /// The parameters of a request stub, after its `ORPCTHIS`.
    fn params(stub: &[u8]) -> NdrDecoder<'_> {
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        let _: OrpcThis = d.read_value().unwrap();
        d
    }

    fn sink() -> ObjRef {
        ObjRef {
            iid: crate::IID_IWBEM_OBJECT_SINK,
            kind: ObjRefKind::Custom {
                clsid: ironmsrpc_core::Uuid::new(2, 0, 0, [0; 8]),
                object_data: vec![1, 2, 3],
            },
        }
    }

    /// A proxy reads the asynchronous calls as their synchronous forms: the same targets, the same policies.
    #[test]
    fn async_calls_are_inspected() {
        use crate::IID_IWBEM_SERVICES;
        use crate::inspect::{MethodArgument, WmiCall};

        let inspect = |call: AsyncCall<'_>| {
            let stub = call.request(&orpc_this(), 0, None, &sink()).unwrap();
            WmiCall::decode(IID_IWBEM_SERVICES, call.opnum(), &stub).unwrap()
        };
        let query = inspect(AsyncCall::ExecQuery {
            query: "SELECT * FROM Win32_Service",
        });
        assert_eq!(query.classes(), ["Win32_Service"]);
        assert!(query.is_read_only());
        let events = inspect(AsyncCall::ExecNotificationQuery {
            query: "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
        });
        assert!(!events.is_read_only());
        let method = inspect(AsyncCall::ExecMethod {
            path: "Win32_Process",
            method: "Create",
            input: None,
        });
        let expected = |arguments| WmiCall::ExecMethod {
            path: "Win32_Process".into(),
            method: "Create".into(),
            arguments,
        };
        assert_eq!(method, expected(Some(Vec::new())));
        assert!(!method.is_read_only());

        // The parameters that have a value, a default one included.
        let property = |name: &str, index, default: Option<CimValue>| Property {
            nd: if default.is_some() {
                NdFlags::empty()
            } else {
                NdFlags::NULL
            },
            default,
            ..Property::new(name, CimBaseType::String.into(), index, 0)
        };
        let mut input = InstanceType::of_class(ClassPart {
            properties: vec![
                property("CommandLine", 0, None),
                property("CurrentDirectory", 1, None),
                property("Title", 2, Some(CimValue::String("t".into()))),
            ],
            name: Some("__PARAMETERS".into()),
            ..ClassPart::default()
        });
        input.set("CommandLine", CimValue::String("secret".into())).unwrap();
        let unit = EncodingUnit::new(ObjectBlock::instance(input));
        let call = AsyncCall::ExecMethod {
            path: "Win32_Process",
            method: "Create",
            input: Some(&unit),
        };
        let argument = |name: &str, value: &str| MethodArgument {
            name: name.into(),
            value: CimValue::String(value.into()),
        };
        let method = inspect(call);
        assert_eq!(
            method,
            expected(Some(vec![argument("CommandLine", "secret"), argument("Title", "t")]))
        );
        assert!(!format!("{method:?}").contains("secret"));
        let stub = call.request(&orpc_this(), 0, None, &sink()).unwrap();
        // The object ends too early.
        let cut = WmiCall::decode(IID_IWBEM_SERVICES, call.opnum(), &stub[..stub.len() / 2]).unwrap();
        assert_eq!(cut, expected(None));
        let delete = inspect(AsyncCall::DeleteInstance {
            path: "Win32_Share.Name=\"x\"",
        });
        assert_eq!(delete.classes(), ["Win32_Share"]);
        assert!(!delete.is_read_only());
        assert!(inspect(AsyncCall::GetObject { path: "Win32_Bios" }).is_read_only());
        assert_eq!(
            inspect(AsyncCall::CreateInstanceEnum { class: "Win32_Disk" }).classes(),
            ["Win32_Disk"]
        );
    }

    #[test]
    fn async_requests() {
        let stub = AsyncCall::ExecQuery {
            query: "SELECT * FROM Win32_Process",
        }
        .request(&orpc_this(), 0, None, &sink())
        .unwrap();
        let mut d = params(&stub);
        assert_eq!(Bstr::read(&mut d).unwrap().0, "WQL");
        assert_eq!(Bstr::read(&mut d).unwrap().0, "SELECT * FROM Win32_Process");
        assert_eq!(d.read_i32().unwrap(), 0);
        let context: Option<MInterfacePointer> = d.read_value().unwrap();
        assert!(context.is_none());
        assert_eq!(read_sink(&mut d).unwrap(), sink());

        let stub = AsyncCall::ExecMethod {
            path: "Win32_Process",
            method: "Create",
            input: None,
        }
        .request(&orpc_this(), 0, None, &sink())
        .unwrap();
        let mut d = params(&stub);
        assert_eq!(Bstr::read(&mut d).unwrap().0, "Win32_Process");
        assert_eq!(Bstr::read(&mut d).unwrap().0, "Create");
        assert_eq!(d.read_i32().unwrap(), 0);
        let context: Option<MInterfacePointer> = d.read_value().unwrap();
        let input: Option<MInterfacePointer> = d.read_value().unwrap();
        assert!(context.is_none() && input.is_none());
        assert_eq!(read_sink(&mut d).unwrap(), sink());
        assert_eq!(
            AsyncCall::ExecQuery { query: "" }.opnum(),
            crate::OPNUM_EXEC_QUERY_ASYNC
        );

        let stub = cancel_async_call_request(&orpc_this(), &sink()).unwrap();
        assert_eq!(read_sink(&mut params(&stub)).unwrap(), sink());
    }

    #[test]
    fn sink_calls() {
        let unit = EncodingUnit {
            object: ObjectBlock::instance(InstanceType {
                class: ClassPart {
                    name: Some("Win32_Process".into()),
                    properties: vec![Property::new("Name", CimBaseType::String.into(), 0, 0)],
                    ..ClassPart::default()
                },
                instance: InstancePart {
                    class_name: "Win32_Process".into(),
                    values: vec![InstanceProperty::value(CimValue::String("cmd.exe".into()))],
                    ..InstancePart::default()
                },
            }),
        };
        let indicate = Indicate {
            objects: vec![unit.clone(), unit],
        };
        let stub = indicate.request(&orpc_this()).unwrap();
        assert_eq!(Indicate::decode(&mut params(&stub)).unwrap(), indicate);

        // A filter sees the classes of the objects, each once.
        let call = crate::inspect::WmiCall::decode(crate::IID_IWBEM_OBJECT_SINK, crate::OPNUM_INDICATE, &stub).unwrap();
        assert_eq!(call.classes(), ["Win32_Process"]);
        assert!(call.is_read_only());

        for status in [
            SetStatus::complete(WbemStatus(0)),
            SetStatus {
                param: Some("Win32_Process.Handle=\"4\"".into()),
                ..SetStatus::complete(WbemStatus(0x8004_1002))
            },
        ] {
            let stub = status.request(&orpc_this()).unwrap();
            assert_eq!(SetStatus::decode(&mut params(&stub)).unwrap(), status);
        }
    }
}
