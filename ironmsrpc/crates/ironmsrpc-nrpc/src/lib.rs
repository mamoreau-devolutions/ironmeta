#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::NetlogonClient;
pub use ironmsrpc_ndr::RpcSid;
pub use stubs::*;
