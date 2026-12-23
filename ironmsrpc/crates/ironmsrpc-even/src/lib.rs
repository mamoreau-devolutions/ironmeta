#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod operations;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::EventLogClient;
pub use ironmsrpc_ndr::RpcSid;
pub use operations::*;
pub use stubs::*;
