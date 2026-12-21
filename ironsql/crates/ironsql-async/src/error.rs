use core::fmt;
use std::io;

use ironsql_connector::ConnectorError;
use ironsql_connector::column_encryption::ColumnEncryptionError;
use ironsql_pdu::row::ValueError;
use ironsql_pdu::token::{RoutingInfo, ServerMessage};
use ironsql_pdu::{DecodeError, EncodeError};

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Errors returned by the client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(io::Error),
    /// Connection establishment failed.
    Connector(ConnectorError),
    Decode(DecodeError),
    Encode(EncodeError),
    /// The server reported an error (ERROR token).
    Server(ServerMessage),
    /// The server sent something unexpected.
    Protocol(String),
    /// A value could not be converted to the requested Rust type.
    Conversion(String),
    /// The connection is closed or broken.
    Closed,
    /// Invalid arguments or usage.
    Usage(String),
    /// Always Encrypted: a column encryption key could not be decrypted, a value did not authenticate, ...
    ColumnEncryption(ColumnEncryptionError),
    /// The server routed the client to another server (Azure SQL redirection, read-only routing): log in there,
    /// over a stream to that server, with [`Config::follow_routing`](ironsql_connector::Config::follow_routing).
    /// [`Client::connect_following`](crate::Client::connect_following) does it.
    Routed(RoutingInfo),
}

impl Error {
    /// The server error message, for [`Error::Server`] and login failures.
    pub fn server_message(&self) -> Option<&ServerMessage> {
        match self {
            Self::Server(message) | Self::Connector(ConnectorError::Login(message)) => Some(message),
            _ => None,
        }
    }

    /// The SQL Server error number, if this is a server error.
    pub fn code(&self) -> Option<i32> {
        self.server_message().map(|m| m.number)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => write!(f, "connection failed: {e}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Server(message) => write!(f, "{message}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
            Self::Conversion(reason) => write!(f, "conversion error: {reason}"),
            Self::Closed => f.write_str("connection closed"),
            Self::Usage(reason) => f.write_str(reason),
            Self::ColumnEncryption(e) => write!(f, "{e}"),
            Self::Routed(routing) => write!(
                f,
                "the server routes the client to {}:{}, which needs a connection of its own",
                routing.host, routing.port
            ),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connector(e) => Some(e),
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::ColumnEncryption(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ColumnEncryptionError> for Error {
    fn from(e: ColumnEncryptionError) -> Self {
        Self::ColumnEncryption(e)
    }
}

impl From<ConnectorError> for Error {
    fn from(e: ConnectorError) -> Self {
        Self::Connector(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<ValueError> for Error {
    fn from(e: ValueError) -> Self {
        match e {
            ValueError::NoColumn(reason) => Self::Usage(reason),
            ValueError::Conversion(reason) => Self::Conversion(reason),
        }
    }
}
