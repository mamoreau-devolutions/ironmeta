#![doc = include_str!("../README.md")]

mod client;
mod error;

pub use client::{Client, NoNetwork, SearchResult};
pub use error::{Error, Result};
pub use {ironldap_connector as connector, ironldap_pdu as pdu};
