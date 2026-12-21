#![doc = include_str!("../README.md")]

pub mod activation;
mod constants;
pub mod exporter;
mod objref;
mod orpc;
pub mod remunknown;
pub mod serialization;
pub mod server;
mod types;

pub use constants::*;
pub use objref::{DataElement, DualStringArray, ObjRef, ObjRefKind, SecurityBinding, StringBinding, tower_id};
pub use orpc::{OrpcResponse, orpc_request};
pub use types::{
    ComVersion, DualStringArrayNdr, MInterfacePointer, OrpcExtent, OrpcExtentArray, OrpcThat, OrpcThis,
    RemInterfaceRef, RemQiResult, StdObjRef,
};

#[cfg(test)]
mod tests;
