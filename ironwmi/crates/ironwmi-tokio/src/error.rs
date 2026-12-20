use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the WMI client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// DCOM or MS-RPC failed: connection, authentication, activation, or a fault.
    Rpc(ironmsrpc_tokio::Error),
    /// A WMI call failed or answered something unexpected.
    Wmi(ironwmi_connector::Error),
    /// A property of an object to send could not be set.
    Property(ironwmi_wmio::PropertyError),
}

impl Error {
    /// The `WBEMSTATUS` of a failed WMI call.
    pub fn status(&self) -> Option<ironwmi_pdu::WbemStatus> {
        match self {
            Self::Wmi(e) => e.status(),
            Self::Rpc(_) | Self::Property(_) => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpc(e) => write!(f, "DCOM: {e}"),
            Self::Wmi(e) => write!(f, "WMI: {e}"),
            Self::Property(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rpc(e) => Some(e),
            Self::Wmi(e) => Some(e),
            Self::Property(e) => Some(e),
        }
    }
}

impl From<ironmsrpc_tokio::Error> for Error {
    fn from(e: ironmsrpc_tokio::Error) -> Self {
        Self::Rpc(e)
    }
}

impl From<ironwmi_wmio::PropertyError> for Error {
    fn from(e: ironwmi_wmio::PropertyError) -> Self {
        Self::Property(e)
    }
}

impl From<ironwmi_connector::Error> for Error {
    fn from(e: ironwmi_connector::Error) -> Self {
        Self::Wmi(e)
    }
}
