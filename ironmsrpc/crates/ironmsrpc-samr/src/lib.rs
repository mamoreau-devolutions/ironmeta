#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod password;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::SamClient;
pub use ironmsrpc_ndr::{RpcSid, RpcUnicodeString};
pub use password::{EncryptedPassword, UserPassword};
pub use stubs::*;
