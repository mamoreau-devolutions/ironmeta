#![doc = include_str!("../README.md")]

mod client;
mod config;
mod connection;
mod error;
mod kdc_proxy;
pub mod proxy;
mod referral;
mod tls;

pub use client::{Client, Exchange, PagedSearch, Response, Search, SearchItem};
pub use config::{Auth, ClientCertificate, ClientConfig, KdcProxyOptions, TlsMode, TlsOptions};
pub use error::{Error, Result};
pub use referral::{AddressMap, FollowedSearch, ReferralFollower};
pub use tls::{certificate_hash, server_tls_config, server_tls_config_with_client_ca};
pub use {ironldap_connector as connector, ironldap_pdu as pdu};
