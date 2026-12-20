use core::fmt;

use ironmsrpc_core::{DecodeError, EncodeError};
use ironwmi_pdu::WbemStatus;

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the WMI client sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A response could not be decoded.
    Decode(DecodeError),
    /// A request could not be encoded.
    Encode(EncodeError),
    /// A call returned a failure `WBEMSTATUS`.
    Wbem {
        operation: &'static str,
        status: WbemStatus,
    },
    /// The server answered something unexpected.
    Protocol(String),
}

impl Error {
    /// The `WBEMSTATUS` of a failed call.
    pub fn status(&self) -> Option<WbemStatus> {
        match self {
            Self::Wbem { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decoding: {e}"),
            Self::Encode(e) => write!(f, "encoding: {e}"),
            Self::Wbem { operation, status } => write!(f, "{operation} failed: {status}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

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

/// Fails with [`Error::Wbem`] when `status` is a failure.
pub(crate) fn check(operation: &'static str, status: WbemStatus) -> Result<()> {
    if status.is_error() {
        Err(Error::Wbem { operation, status })
    } else {
        Ok(())
    }
}
