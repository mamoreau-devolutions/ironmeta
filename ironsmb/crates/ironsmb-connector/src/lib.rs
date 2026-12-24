#![doc = include_str!("../README.md")]

mod anonymous;
pub mod codec;
mod config;
mod copy;
mod error;
mod negotiate;
mod network;
pub mod open;
mod session;
pub mod sspi_auth;
mod unc;

pub use config::{ClientConfig, Credentials, CurrentLogon, EncryptionMode, SspiBackend, SspiPackage};
pub use copy::ServerCopy;
pub use error::{ConnectorError, ConnectorResult};
pub use ironsmb_crypto as crypto;
pub use ironsmb_pdu as pdu;
pub use negotiate::{ConnectionInfo, Negotiator};
pub use network::{AsyncNetworkClient, LocalBoxFuture, NoNetwork, url_host};
pub use open::{DirectoryChanges, Metadata, OpenOptions, new_lease_key};
pub use session::{SessionInfo, SessionSetup, SessionStep};
pub use sspi;
pub use sspi_auth::KdcClient;
pub use unc::{UncPath, normalize_share_path};
