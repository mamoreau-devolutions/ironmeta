#![doc = include_str!("../README.md")]

mod client;
mod config;
mod connection;
mod error;
mod referral;
mod tls;

pub use client::{Client, PagedSearch, Response, Search, SearchItem};
pub use config::{Auth, ClientCertificate, ClientConfig, TlsMode, TlsOptions};
pub use error::{Error, Result};
pub use referral::{AddressMap, FollowedSearch, ReferralFollower};
pub use tls::certificate_hash;
pub use {ironldap_connector as connector, ironldap_pdu as pdu};
