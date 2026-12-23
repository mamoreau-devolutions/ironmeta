#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod message;
mod operations;
mod records;
mod structures;
mod text;
#[cfg(feature = "tokio")]
mod walk;
mod zone;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::DnsClient;
pub use message::*;
pub use operations::*;
pub use records::*;
pub use structures::*;
pub use text::DnsText;
#[cfg(feature = "tokio")]
pub use walk::{RecordPages, RecordQuery, RecordScope, ZoneNode};
pub use zone::{NewZone, Partition, ZoneKind, ZoneStorage};
