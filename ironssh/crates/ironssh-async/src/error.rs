//! Errors.

use core::fmt;

use ironssh_connector::ConnectorError;
use ironssh_sftp::StatusCode;

/// What went wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Io(std::io::Error),
    Connector(ConnectorError),
    /// The connection is closed (with why, when known).
    Closed {
        reason: Option<String>,
    },
    /// The server refused to open a channel.
    ChannelOpenFailed {
        reason: u32,
        description: String,
    },
    /// The server refused a channel request or a forwarding request.
    RequestRefused,
    /// An SFTP status other than OK.
    Sftp {
        code: StatusCode,
        message: String,
    },
}

/// `Result` with [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

impl Error {
    pub(crate) fn closed() -> Self {
        Self::Closed { reason: None }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => e.fmt(f),
            Self::Closed { reason: Some(reason) } => write!(f, "the connection is closed: {reason}"),
            Self::Closed { reason: None } => f.write_str("the connection is closed"),
            Self::ChannelOpenFailed { reason, description } => {
                write!(f, "the server refused the channel (reason {reason}): {description}")
            }
            Self::RequestRefused => f.write_str("the server refused the request"),
            Self::Sftp { code, message } => write!(f, "SFTP status {}: {message}", code.0),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connector(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ConnectorError> for Error {
    fn from(e: ConnectorError) -> Self {
        Self::Connector(e)
    }
}
