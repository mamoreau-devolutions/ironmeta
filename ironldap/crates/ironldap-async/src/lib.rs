#![doc = include_str!("../README.md")]

mod client;
mod error;
mod mux;
#[cfg(feature = "rustls")]
pub mod tls;

pub use client::{Client, NoNetwork, SearchResult};
pub use error::{Error, Result};
pub use ironldap_connector::{LimitExceeded, ResultLimits};
pub use mux::MAX_UNREAD_BYTES;
pub use {ironldap_connector as connector, ironldap_pdu as pdu};
