use core::fmt;
use std::io;

use ironsql_connector::ConnectorError;
use ironsql_pdu::EncodeError;

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// A proxy failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    /// The relay could not follow the traffic (malformed TDS, a message too large, opaque traffic refused).
    Relay(ConnectorError),
    /// The client-facing side (the proxy acting as the server) failed.
    Accept(ironsql_server::Error),
    /// The connection to the server failed.
    Upstream(ironsql_tokio::Error),
    Encode(EncodeError),
    /// The configuration cannot work.
    Config(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Relay(e) => write!(f, "relay: {e}"),
            Self::Accept(e) => write!(f, "client side: {e}"),
            Self::Upstream(e) => write!(f, "server side: {e}"),
            Self::Encode(e) => write!(f, "encoding: {e}"),
            Self::Config(reason) => write!(f, "configuration: {reason}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Relay(e) => Some(e),
            Self::Accept(e) => Some(e),
            Self::Upstream(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Config(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ConnectorError> for Error {
    fn from(e: ConnectorError) -> Self {
        Self::Relay(e)
    }
}

impl From<ironsql_server::Error> for Error {
    fn from(e: ironsql_server::Error) -> Self {
        Self::Accept(e)
    }
}

impl From<ironsql_tokio::Error> for Error {
    fn from(e: ironsql_tokio::Error) -> Self {
        Self::Upstream(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}
