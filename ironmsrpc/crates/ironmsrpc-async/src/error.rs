use core::fmt;
use std::io;

use ironmsrpc_connector::ConnectorError;
use ironmsrpc_core::{DecodeError, EncodeError};

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The stream failed.
    Io(io::Error),
    /// Binding, authentication or packet protection failed, or the server broke the protocol.
    Connector(ConnectorError),
    /// A stub could not be decoded.
    Decode(DecodeError),
    /// A stub could not be encoded.
    Encode(EncodeError),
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
    /// Something else went wrong.
    Protocol(String),
    /// The SMB connection of a named pipe failed (feature `smb`).
    #[cfg(feature = "smb")]
    Smb(ironsmb_async::Error),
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
            Self::Fault { opnum, status } => match ironmsrpc_pdu::status::name(*status) {
                Some(name) => write!(f, "opnum {opnum} failed: {name} (0x{status:08X})"),
                None => write!(f, "opnum {opnum} failed with fault 0x{status:08X}"),
            },
            Self::Status { operation, status } => write!(f, "{operation} failed with status 0x{status:08X}"),
            Self::Closed => write!(f, "the connection is closed"),
            Self::EndpointNotFound => write!(f, "the endpoint mapper knows no endpoint for the interface"),
            Self::InterfaceNotBound => write!(f, "the interface is not bound on the association"),
            Self::Protocol(reason) => write!(f, "{reason}"),
            #[cfg(feature = "smb")]
            Self::Smb(e) => write!(f, "SMB: {e}"),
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
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e)
        }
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
impl From<ironsmb_async::Error> for Error {
    fn from(e: ironsmb_async::Error) -> Self {
        Self::Smb(e)
    }
}
