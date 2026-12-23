#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod operations;
mod stubs;

#[cfg(test)]
mod tests;
#[cfg(feature = "tokio")]
mod tree;

#[cfg(feature = "tokio")]
pub use client::RegistryClient;
pub use operations::*;
pub use stubs::*;
