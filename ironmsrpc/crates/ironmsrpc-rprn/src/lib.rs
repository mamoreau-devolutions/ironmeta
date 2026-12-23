#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod operations;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::PrintClient;
pub use ironmsrpc_ndr::WideString;
pub use operations::{SPOOLSS_ACTIONS, SPOOLSS_READS};
pub use stubs::*;
