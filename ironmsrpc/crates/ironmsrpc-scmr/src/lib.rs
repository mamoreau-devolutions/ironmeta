#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod password;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::ScmClient;
pub use password::{ServicePassword, decrypt_secret, encrypt_secret};
pub use stubs::*;
