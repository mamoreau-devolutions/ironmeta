#![doc = include_str!("../README.md")]

pub mod bulk;
pub mod certificate;
pub mod column_encryption;
pub mod config;
pub mod connector;
pub mod entra;
mod error;
pub mod mars;
pub mod network;
mod recovery;
pub mod relay;
pub mod sspi_auth;
pub mod statement;
#[cfg(windows)]
mod system_sspi;
mod windows_user;

pub use config::{
    ApplicationIntent, Config, Credentials, EncryptionMode, Features, SqlTransport, SspiBackend, SspiCredentials,
    SspiPackage, connection_string_pairs,
};
pub use connector::{ClientConnector, ConnectionResult, NegotiatedEncryption, OutgoingMessage, Step};
pub use error::{ConnectorError, ConnectorResult};
pub use ironsql_pdu as pdu;
pub use recovery::SessionRecovery;
pub use sspi;
pub use windows_user::WindowsUser;

#[cfg(test)]
use expect_test as _;
