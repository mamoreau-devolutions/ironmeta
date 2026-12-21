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
    /// A socket failed (WinRM).
    Io(std::io::Error),
    /// An unexpected HTTP exchange (WinRM).
    Http(String),
    /// A WS-Management message was malformed, or the server answered with a fault (WinRM).
    #[cfg(feature = "winrm")]
    WsMan(ironwmi_wsman::Error),
}

impl Error {
    /// The `WBEMSTATUS` of a failed WMI call.
    pub fn status(&self) -> Option<ironwmi_pdu::WbemStatus> {
        match self {
            Self::Wmi(e) => e.status(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpc(e) => write!(f, "DCOM: {e}"),
            Self::Wmi(e) => write!(f, "WMI: {e}"),
            Self::Property(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O: {e}"),
            Self::Http(e) => write!(f, "HTTP: {e}"),
            #[cfg(feature = "winrm")]
            Self::WsMan(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rpc(e) => Some(e),
            Self::Wmi(e) => Some(e),
            Self::Property(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Http(_) => None,
            #[cfg(feature = "winrm")]
            Self::WsMan(e) => Some(e),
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

#[cfg(feature = "winrm")]
impl From<ironwmi_winrm::Error> for Error {
    fn from(e: ironwmi_winrm::Error) -> Self {
        match e {
            ironwmi_winrm::Error::Io(e) => Self::Io(e),
            ironwmi_winrm::Error::WsMan(e) => Self::WsMan(e),
            other => Self::Http(other.to_string().trim_start_matches("HTTP: ").to_owned()),
        }
    }
}
