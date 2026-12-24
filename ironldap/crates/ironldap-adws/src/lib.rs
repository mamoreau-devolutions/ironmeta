#![doc = include_str!("../README.md")]

pub mod binary;
mod dictionary;
pub mod framing;
pub mod negotiate;
mod value;
pub mod xml;

pub use ironldap_core::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};
