#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod replication;
mod stubs;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::{DrsBinding, DrsClient};
pub use replication::*;
pub use stubs::*;
