//! Errors of the async client.

use core::fmt;
use std::io;

use ironldap_connector::{ConnectorError, LimitExceeded};
use ironldap_pdu::{Control, DecodeError, EncodeError, LdapResult, ResultCode};

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The transport failed.
    Io(io::Error),
    /// The bind or the SASL security layer failed.
    Connector(ConnectorError),
    /// The server answered an operation with a result other than success.
    Operation {
        operation: &'static str,
        result: LdapResult,
        controls: Vec<Control>,
    },
    /// A message could not be decoded.
    Decode(DecodeError),
    /// A message could not be encoded.
    Encode(EncodeError),
    /// The server sent something that does not follow the protocol.
    Protocol(String),
    /// The results are more than the [`ResultLimits`](ironldap_connector::ResultLimits) of the client.
    LimitExceeded(LimitExceeded),
    /// The connection is closed; the reason, such as the server's Notice of Disconnection.
    Closed(String),
}

impl Error {
    /// The result code of a refused operation or bind.
    pub fn result_code(&self) -> Option<ResultCode> {
        match self {
            Self::Operation { result, .. } => Some(result.result_code),
            Self::Connector(e) => e.result_code(),
            _ => None,
        }
    }

    /// Why Active Directory refused the bind, as a Win32 error: see [`ad::logon_error`](ironldap_pdu::ad::logon_error).
    /// `None` for another failure, and for Kerberos, whose errors come from the KDC before the bind.
    pub fn logon_error(&self) -> Option<u32> {
        match self {
            Self::Connector(ConnectorError::Refused { result, .. })
                if result.result_code == ResultCode::INVALID_CREDENTIALS =>
            {
                ironldap_pdu::ad::logon_error(&result.diagnostic_message)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => e.fmt(f),
            Self::Operation { operation, result, .. } => {
                write!(f, "{operation} failed: {}", result.result_code)?;
                let message = result.diagnostic_message.trim_end_matches('\0');
                if !message.is_empty() {
                    write!(f, " ({message})")?;
                }
                Ok(())
            }
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::LimitExceeded(e) => e.fmt(f),
            Self::Closed(reason) => write!(f, "connection closed: {reason}"),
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
            Self::LimitExceeded(e) => Some(e),
            _ => None,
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
        Self::Connector(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<LimitExceeded> for Error {
    fn from(e: LimitExceeded) -> Self {
        Self::LimitExceeded(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}
