use core::fmt;

use ironldap_connector::ConnectorError;
use ironldap_core::{DecodeError, EncodeError};

use crate::soap::Fault;

/// Result type of a session and of its operations.
pub type AdwsResult<T> = Result<T, AdwsError>;

/// Why a session or an operation failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum AdwsError {
    /// A message could not be decoded.
    Decode(DecodeError),
    /// A message could not be encoded.
    Encode(EncodeError),
    /// The authentication, or the protection of the messages, failed on this side.
    Connector(ConnectorError),
    /// The server refused the authentication, with this HRESULT; 0 when it closed the connection during the
    /// authentication and gave none. A domain controller closes it so fast that its answer may be lost.
    Refused(u32),
    /// The server ended the session with this framing fault, a URI such as
    /// `http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound`.
    Framing(String),
    /// The server refused the operation. The session goes on.
    Fault(Box<Fault>),
    /// The server sent something that does not follow the protocol.
    Protocol(String),
}

impl AdwsError {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }

    /// The fault of an operation that the server refused.
    pub fn fault(&self) -> Option<&Fault> {
        match self {
            Self::Fault(fault) => Some(fault),
            _ => None,
        }
    }
}

impl fmt::Display for AdwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Connector(e) => e.fmt(f),
            Self::Refused(0) => f.write_str("the server closed the connection during the authentication"),
            Self::Refused(code) => write!(f, "the server refused the authentication: 0x{code:08X}"),
            Self::Framing(uri) => write!(f, "the server ended the session: {uri}"),
            Self::Fault(fault) => fault.fmt(f),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
        }
    }
}

impl core::error::Error for AdwsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Connector(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for AdwsError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for AdwsError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<ConnectorError> for AdwsError {
    fn from(e: ConnectorError) -> Self {
        Self::Connector(e)
    }
}
