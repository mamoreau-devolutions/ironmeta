#![doc = include_str!("../README.md")]

mod client;
mod config;
mod connection;
mod discovery;
mod error;
mod kdc_proxy;
mod last_writes;
pub mod proxy;
mod referral;
mod short_name;
mod srv;
mod tls;
mod transport;

pub use client::{Client, Exchange, FoundPrincipals, PagedSearch, Response, Search, SearchItem};
pub use config::{
    Auth, CertificateCheck, ClientCertificate, ClientConfig, KdcProxyOptions, PresentedCertificate, TlsMode, TlsOptions,
};
pub use discovery::{DomainController, DomainControllerLocator};
pub use error::{Error, Result};
pub use ironldap_connector::{LimitExceeded, ResultLimits};
pub use referral::{AddressMap, FollowedSearch, ReferralFollower};
pub use short_name::{ResolvingName, ShortNameResolver, SystemShortNames};
pub use srv::{DnsResolver, Resolving, SrvResolver};
pub use tls::{certificate_hash, server_tls_config, server_tls_config_with_client_ca};
pub use transport::Connector;
pub use {ironldap_connector as connector, ironldap_pdu as pdu};
