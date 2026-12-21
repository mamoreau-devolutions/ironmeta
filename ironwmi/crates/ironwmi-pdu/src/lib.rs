#![doc = include_str!("../README.md")]

mod bstr;
mod calls;
mod constants;
mod context;
pub mod inspect;
mod services;
mod smart_enum;
mod status;

pub use bstr::Bstr;
pub use calls::{
    EnumNextResponse, InterfaceResponse, class_object_from_interface, decode_status, enum_next_request,
    enum_reset_request, enum_skip_request, exec_query_request, ntlm_login_request,
};
pub use constants::*;
pub use context::{ContextValue, WbemContext};
pub use ironmsrpc_core::Uuid;
pub use services::{NamespaceResponse, open_namespace_request};
pub use services::{
    ObjectResponse, StatusResponse, call_result_request, class_object_interface, create_class_enum_request,
    create_instance_enum_request, decode_call_status, decode_result_object, decode_result_string, delete_class_request,
    delete_instance_request, exec_method_request, get_object_request, put_class_request, put_instance_request,
};
pub use smart_enum::{
    ObjectArrayDecoder, ObjectArrayEncoder, SmartNextResponse, get_smart_enum_request, smart_next_request,
};
pub use status::WbemStatus;
