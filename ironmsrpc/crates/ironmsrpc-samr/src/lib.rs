#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod change;
#[cfg(feature = "tokio")]
mod client;
#[cfg(feature = "tokio")]
mod logon;
mod old_password;
mod password;
#[cfg(feature = "tokio")]
mod search;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use change::{OlderServers, PasswordChange, PasswordChangeError};
#[cfg(feature = "tokio")]
pub use client::{DisplayPages, SamClient};
pub use ironmsrpc_ndr::{RpcSid, RpcUnicodeString};
#[cfg(feature = "tokio")]
pub use logon::AccountGroups;
pub use old_password::{EncryptedUserPassword, LegacyEncryptedPassword, password_hash};
pub use password::{EncryptedPassword, UserPassword};
#[cfg(feature = "tokio")]
pub use search::{AccountKinds, AccountSearch, AccountSearchFailure, FoundAccount};
pub use stubs::*;
