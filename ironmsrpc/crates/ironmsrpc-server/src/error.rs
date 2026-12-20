use core::fmt;

use ironmsrpc_pdu::{DecodeError, EncodeError};

/// Result type of the server.
pub type ServerResult<T> = Result<T, ServerError>;

/// An error that ends a connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerError {
    /// A PDU from the client could not be decoded.
    Decode(DecodeError),
    /// A PDU could not be encoded.
    Encode(EncodeError),
    /// The security package failed, or a PDU failed its integrity check.
    Sspi(sspi::Error),
    /// The client broke the protocol.
    Protocol(String),
    /// The transport failed.
    Io(std::io::Error),
}

impl ServerError {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Sspi(e) => write!(f, "SSPI error: {e}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl core::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Sspi(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Protocol(_) => None,
        }
    }
}

impl From<DecodeError> for ServerError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for ServerError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<sspi::Error> for ServerError {
    fn from(e: sspi::Error) -> Self {
        Self::Sspi(e)
    }
}

impl From<std::io::Error> for ServerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
