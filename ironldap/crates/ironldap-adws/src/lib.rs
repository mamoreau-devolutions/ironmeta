#![doc = include_str!("../README.md")]

pub mod actions;
pub mod binary;
mod dictionary;
mod error;
pub mod framing;
pub mod negotiate;
pub mod operations;
pub mod proxy;
pub mod requests;
pub mod session;
mod shape;
pub mod soap;
mod value;
pub mod xml;

pub use error::{AdwsError, AdwsResult};
pub use ironldap_core::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};
