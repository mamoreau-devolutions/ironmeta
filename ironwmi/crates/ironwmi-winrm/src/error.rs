use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the WinRM client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The stream failed.
    Io(std::io::Error),
    /// An unexpected HTTP exchange, or authentication failed.
    Http(String),
    /// A WS-Management message was malformed, or the server answered with a fault.
    WsMan(ironwmi_wsman::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O: {e}"),
            Self::Http(e) => write!(f, "HTTP: {e}"),
            Self::WsMan(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Http(_) => None,
            Self::WsMan(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ironwmi_wsman::Error> for Error {
    fn from(e: ironwmi_wsman::Error) -> Self {
        Self::WsMan(e)
    }
}

pub(crate) fn http_error(message: impl Into<String>) -> Error {
    Error::Http(message.into())
}
