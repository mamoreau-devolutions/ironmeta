#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod operations;
mod password;
#[cfg(feature = "tokio")]
mod restart;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::ScmClient;
pub use operations::*;
pub use password::{ServicePassword, decrypt_secret, encrypt_secret};
pub use stubs::*;
