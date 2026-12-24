//! Object calls of `IWbemServices`: `GetObject`, `ExecMethod`, `PutInstance`, `DeleteInstance` and
//! `CreateInstanceEnum`, all synchronous except the enumeration.

use ironmsrpc_dcom::{ObjRef, OrpcThis};
use ironwmi_pdu::{
    InterfaceResponse, OPNUM_CREATE_INSTANCE_ENUM, OPNUM_DELETE_INSTANCE, OPNUM_EXEC_METHOD, OPNUM_GET_OBJECT,
    OPNUM_PUT_INSTANCE, ObjectResponse, StatusResponse, create_instance_enum_request, delete_instance_request,
    exec_method_request, flags, get_object_request, put_instance_request,
};
use ironwmi_pdu::{NamespaceResponse, OPNUM_OPEN_NAMESPACE, open_namespace_request};
use ironwmi_pdu::{OPNUM_CREATE_CLASS_ENUM, create_class_enum_request};
use ironwmi_pdu::{OPNUM_DELETE_CLASS, OPNUM_PUT_CLASS, delete_class_request, put_class_request};
use ironwmi_wmio::{ClassType, Encoding, EncodingUnit, InstanceType, ObjectBlock};

use crate::call_result::{object_call_result, status_call_result};
use crate::error::{Error, Result, check};
use ironwmi_pdu::WbemContext;

/// `IWbemServices::GetObject`: a class (`Win32_Process`) or an instance (`Win32_Process.Handle="4"`).
#[derive(Debug, Clone, PartialEq)]
pub struct GetObject {
    pub path: String,
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl GetObject {
    pub const OPNUM: u16 = OPNUM_GET_OBJECT;

    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            flags: 0,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(get_object_request(
            orpc_this,
            &self.path,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// Makes the call semisynchronous: its response carries an `IWbemCallResult` (see
    /// [`Self::call_result`] and [`CallResult`](crate::CallResult)).
    #[must_use]
    pub fn semisync(mut self) -> Self {
        self.flags |= flags::RETURN_IMMEDIATELY;
        self
    }

    /// The `IWbemCallResult` of the response of a semisynchronous call; the caller owns its references.
    pub fn call_result(stub: &[u8]) -> Result<ObjRef> {
        object_call_result("IWbemServices::GetObject", stub)
    }

    pub fn response(stub: &[u8]) -> Result<EncodingUnit> {
        let response = ObjectResponse::decode(stub)?;
        check("IWbemServices::GetObject", response.status)?;
        response
            .object
            .ok_or_else(|| Error::Protocol("GetObject succeeded without an object".into()))
    }
}

/// `IWbemServices::ExecMethod`: calls a method of a class (static methods such as `Win32_Process.Create`)
/// or of an instance.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecMethod {
    /// Path of the class or instance.
    pub path: String,
    pub method: String,
    /// The input parameters: an instance of the input signature of the method (see
    /// [`Method::input_parameters`](ironwmi_wmio::Method::input_parameters)).
    pub input: Option<EncodingUnit>,
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl ExecMethod {
    pub const OPNUM: u16 = OPNUM_EXEC_METHOD;

    pub fn new(path: impl Into<String>, method: impl Into<String>, input: Option<InstanceType>) -> Self {
        Self {
            path: path.into(),
            method: method.into(),
            input: input.map(EncodingUnit::from),
            flags: 0,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(exec_method_request(
            orpc_this,
            &self.path,
            &self.method,
            self.flags,
            self.input.as_ref(),
            self.context.as_ref(),
        )?)
    }

    /// Makes the call semisynchronous: its response carries an `IWbemCallResult` (see
    /// [`Self::call_result`] and [`CallResult`](crate::CallResult)).
    #[must_use]
    pub fn semisync(mut self) -> Self {
        self.flags |= flags::RETURN_IMMEDIATELY;
        self
    }

    /// The `IWbemCallResult` of the response of a semisynchronous call; the caller owns its references.
    pub fn call_result(stub: &[u8]) -> Result<ObjRef> {
        object_call_result("IWbemServices::ExecMethod", stub)
    }

    /// The output parameters (with the `ReturnValue`), `None` for a method without output.
    pub fn response(stub: &[u8]) -> Result<Option<InstanceType>> {
        let response = ObjectResponse::decode(stub)?;
        check("IWbemServices::ExecMethod", response.status)?;
        Ok(response.object.map(Self::output))
    }

    /// The output parameters in an object: that of a method is an instance, or a class whose default values they are, as the
    /// providers of the Windows Management Infrastructure give it.
    pub fn output(unit: EncodingUnit) -> InstanceType {
        match unit.object.encoding {
            Encoding::Instance(instance) => instance,
            Encoding::Class(class) => class.spawn_instance(),
        }
    }
}

/// `IWbemServices::PutInstance`: creates or updates an instance.
#[derive(Debug, Clone, PartialEq)]
pub struct PutInstance {
    pub instance: EncodingUnit,
    /// [`flags::CREATE_OR_UPDATE`] by default.
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl PutInstance {
    pub const OPNUM: u16 = OPNUM_PUT_INSTANCE;

    pub fn new(instance: InstanceType) -> Self {
        Self {
            instance: instance.into(),
            flags: flags::CREATE_OR_UPDATE,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(put_instance_request(
            orpc_this,
            &self.instance,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// Makes the call semisynchronous: its response carries an `IWbemCallResult` (see
    /// [`Self::call_result`] and [`CallResult`](crate::CallResult)).
    #[must_use]
    pub fn semisync(mut self) -> Self {
        self.flags |= flags::RETURN_IMMEDIATELY;
        self
    }

    /// The `IWbemCallResult` of the response of a semisynchronous call; the caller owns its references.
    pub fn call_result(stub: &[u8]) -> Result<ObjRef> {
        status_call_result("IWbemServices::PutInstance", stub)
    }

    pub fn response(stub: &[u8]) -> Result<()> {
        check("IWbemServices::PutInstance", StatusResponse::decode(stub)?.status)
    }
}

/// `IWbemServices::DeleteInstance`: deletes the instance at a path.
#[derive(Debug, Clone, PartialEq)]
pub struct DeleteInstance {
    pub path: String,
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl DeleteInstance {
    pub const OPNUM: u16 = OPNUM_DELETE_INSTANCE;

    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            flags: 0,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(delete_instance_request(
            orpc_this,
            &self.path,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// Makes the call semisynchronous: its response carries an `IWbemCallResult` (see
    /// [`Self::call_result`] and [`CallResult`](crate::CallResult)).
    #[must_use]
    pub fn semisync(mut self) -> Self {
        self.flags |= flags::RETURN_IMMEDIATELY;
        self
    }

    /// The `IWbemCallResult` of the response of a semisynchronous call; the caller owns its references.
    pub fn call_result(stub: &[u8]) -> Result<ObjRef> {
        status_call_result("IWbemServices::DeleteInstance", stub)
    }

    pub fn response(stub: &[u8]) -> Result<()> {
        check("IWbemServices::DeleteInstance", StatusResponse::decode(stub)?.status)
    }
}

/// `IWbemServices::CreateInstanceEnum`: the instances of a class (and of its subclasses unless
/// [`flags::SHALLOW`]), read with a [`QueryEnumeration`](crate::QueryEnumeration).
#[derive(Debug, Clone, PartialEq)]
pub struct InstanceEnum {
    pub class: String,
    /// `RETURN_IMMEDIATELY | FORWARD_ONLY` by default.
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl InstanceEnum {
    pub const OPNUM: u16 = OPNUM_CREATE_INSTANCE_ENUM;

    pub fn new(class: impl Into<String>) -> Self {
        Self {
            class: class.into(),
            flags: flags::RETURN_IMMEDIATELY | flags::FORWARD_ONLY,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(create_instance_enum_request(
            orpc_this,
            &self.class,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// The `IEnumWbemClassObject` reference of the response; the caller owns its references.
    pub fn response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IWbemServices::CreateInstanceEnum", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("CreateInstanceEnum succeeded without IEnumWbemClassObject".into()))
    }
}

/// `IWbemServices::PutClass`: creates or updates a class.
#[derive(Debug, Clone, PartialEq)]
pub struct PutClass {
    pub class: EncodingUnit,
    /// [`flags::CREATE_OR_UPDATE`] by default.
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl PutClass {
    pub const OPNUM: u16 = OPNUM_PUT_CLASS;

    pub fn new(class: ClassType) -> Self {
        Self {
            class: EncodingUnit::new(ObjectBlock::class(class)),
            flags: flags::CREATE_OR_UPDATE,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(put_class_request(
            orpc_this,
            &self.class,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    pub fn response(stub: &[u8]) -> Result<()> {
        check("IWbemServices::PutClass", StatusResponse::decode(stub)?.status)
    }
}

/// `IWbemServices::DeleteClass`: deletes a class, its subclasses and their instances.
#[derive(Debug, Clone, PartialEq)]
pub struct DeleteClass {
    pub class: String,
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl DeleteClass {
    pub const OPNUM: u16 = OPNUM_DELETE_CLASS;

    pub fn new(class: impl Into<String>) -> Self {
        Self {
            class: class.into(),
            flags: 0,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(delete_class_request(
            orpc_this,
            &self.class,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    pub fn response(stub: &[u8]) -> Result<()> {
        check("IWbemServices::DeleteClass", StatusResponse::decode(stub)?.status)
    }
}

/// `IWbemServices::OpenNamespace`: a namespace relative to the current one, as a new `IWbemServices`.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenNamespace {
    /// Relative path of the namespace, such as `subnamespace` or `a\b`.
    pub namespace: String,
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl OpenNamespace {
    pub const OPNUM: u16 = OPNUM_OPEN_NAMESPACE;

    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            flags: 0,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(open_namespace_request(
            orpc_this,
            &self.namespace,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// Returns at once with an `IWbemCallResult` (`WBEM_FLAG_RETURN_IMMEDIATELY`), whose
    /// `GetResultServices` gives the `IWbemServices` ([`CallResult::services_response`](crate::CallResult)).
    pub fn semisync(mut self) -> Self {
        self.flags |= flags::RETURN_IMMEDIATELY;
        self
    }

    /// The `IWbemCallResult` of the response of a semisynchronous call; the caller owns its references.
    pub fn call_result(stub: &[u8]) -> Result<ObjRef> {
        crate::call_result::namespace_call_result(stub)
    }

    /// The `IWbemServices` reference of the namespace; the caller owns its references.
    pub fn response(stub: &[u8]) -> Result<ObjRef> {
        let response = NamespaceResponse::decode(stub)?;
        check("IWbemServices::OpenNamespace", response.status)?;
        response
            .services
            .ok_or_else(|| Error::Protocol("OpenNamespace succeeded without IWbemServices".into()))
    }
}

/// `IWbemServices::CreateClassEnum`: the subclasses of a class (all classes for an empty name; only the
/// immediate subclasses with [`flags::SHALLOW`]), read with a [`QueryEnumeration`](crate::QueryEnumeration).
#[derive(Debug, Clone, PartialEq)]
pub struct ClassEnum {
    /// The superclass; empty for all classes.
    pub class: String,
    /// `RETURN_IMMEDIATELY | FORWARD_ONLY` by default.
    pub flags: i32,
    /// The `IWbemContext` sent with the call.
    pub context: Option<WbemContext>,
}

impl ClassEnum {
    pub const OPNUM: u16 = OPNUM_CREATE_CLASS_ENUM;

    pub fn new(class: impl Into<String>) -> Self {
        Self {
            class: class.into(),
            flags: flags::RETURN_IMMEDIATELY | flags::FORWARD_ONLY,
            context: None,
        }
    }

    pub fn request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(create_class_enum_request(
            orpc_this,
            &self.class,
            self.flags,
            self.context.as_ref(),
        )?)
    }

    /// The `IEnumWbemClassObject` reference of the response; the caller owns its references.
    pub fn response(stub: &[u8]) -> Result<ObjRef> {
        let response = InterfaceResponse::decode(stub)?;
        check("IWbemServices::CreateClassEnum", response.status)?;
        response
            .interface
            .ok_or_else(|| Error::Protocol("CreateClassEnum succeeded without IEnumWbemClassObject".into()))
    }
}

#[cfg(test)]
mod tests {
    use ironwmi_wmio::{CimBaseType, CimType, CimValue, Property};

    use super::*;

    #[test]
    fn output_parameters_of_a_class() {
        let mut class = ClassType::default();
        class.current.class.name = Some("__PARAMETERS".to_owned());
        let result = Property {
            default: Some(CimValue::Uint32(5)),
            ..Property::new("ReturnValue", CimType::scalar(CimBaseType::Uint32), 0, 0)
        };
        class.current.class.properties = vec![
            Property::new("Output", CimType::scalar(CimBaseType::String), 1, 0),
            result,
        ];
        let output = ExecMethod::output(EncodingUnit::new(ObjectBlock::class(class)));
        assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(5)));
        assert_eq!(output.get("Output"), None);
    }
}
