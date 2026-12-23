#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod password;
#[cfg(feature = "tokio")]
mod search;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::{DisplayPages, SamClient};
pub use ironmsrpc_ndr::{RpcSid, RpcUnicodeString};
pub use password::{EncryptedPassword, UserPassword};
#[cfg(feature = "tokio")]
pub use search::{AccountKinds, AccountSearch, AccountSearchFailure, FoundAccount};
pub use stubs::*;
