use core::fmt;
use std::io;

use ironmsrpc_connector::ConnectorError;
use ironmsrpc_core::{DecodeError, EncodeError};

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the Tokio driver.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The transport failed.
    Io(io::Error),
    /// Binding, authentication or packet protection failed, or the server broke the protocol.
    Connector(ConnectorError),
    /// A stub could not be decoded.
    Decode(DecodeError),
    /// A stub could not be encoded.
    Encode(EncodeError),
    /// The SMB transport failed.
    #[cfg(feature = "smb")]
    Smb(ironsmb_tokio::Error),
    /// The call failed with an RPC fault.
    Fault { opnum: u16, status: u32 },
    /// A call returned a failure status (Win32 error, `error_status_t` or HRESULT).
    Status { operation: &'static str, status: u32 },
    /// The server closed the connection or asked to.
    Closed,
    /// The endpoint mapper knows no endpoint for the interface.
    EndpointNotFound,
    /// The interface has no presentation context on the association.
    InterfaceNotBound,
    /// Something else went wrong: a missing binding, an unexpected answer.
    Protocol(String),
}

/// The most entries that the clients of the interface crates take from an enumeration.
pub const MAX_ENTRIES: usize = 1 << 20;

/// Fails when an enumeration has more than [`MAX_ENTRIES`]: a server could otherwise go on for ever.
pub fn check_entries(operation: &str, count: usize) -> Result<()> {
    if count > MAX_ENTRIES {
        return Err(Error::protocol(format!(
            "{operation} did not end after {MAX_ENTRIES} entries"
        )));
    }
    Ok(())
}

impl Error {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => write!(f, "{e}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            #[cfg(feature = "smb")]
            Self::Smb(e) => write!(f, "SMB error: {e}"),
            Self::Fault { opnum, status } => match ironmsrpc_pdu::status::name(*status) {
                Some(name) => write!(f, "opnum {opnum} failed: {name} (0x{status:08X})"),
                None => write!(f, "opnum {opnum} failed with fault 0x{status:08X}"),
            },
            Self::Status { operation, status } => write!(f, "{operation} failed with status 0x{status:08X}"),
            Self::Closed => write!(f, "the connection is closed"),
            Self::EndpointNotFound => write!(f, "the endpoint mapper knows no endpoint for the interface"),
            Self::InterfaceNotBound => write!(f, "the interface is not bound on the association"),
            Self::Protocol(reason) => write!(f, "{reason}"),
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
            #[cfg(feature = "smb")]
            Self::Smb(e) => Some(e),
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

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

#[cfg(feature = "smb")]
impl From<ironsmb_tokio::Error> for Error {
    fn from(e: ironsmb_tokio::Error) -> Self {
        Self::Smb(e)
    }
}
