#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod channel;
#[cfg(feature = "tokio")]
mod client;
mod logon;
pub mod secure_channel;
#[cfg(any(feature = "tokio", feature = "server"))]
mod security;
#[cfg(feature = "server")]
pub mod server;
mod stubs;

#[cfg(all(test, feature = "tokio"))]
mod security_tests;
#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use channel::{ComputerAccount, LoggedIn, SecureChannel, SecureNetlogonClient};
#[cfg(feature = "tokio")]
pub use client::NetlogonClient;
pub use ironmsrpc_ndr::RpcSid;
pub use logon::*;
#[cfg(any(feature = "tokio", feature = "server"))]
pub use security::NetlogonSecurity;
pub use stubs::*;
