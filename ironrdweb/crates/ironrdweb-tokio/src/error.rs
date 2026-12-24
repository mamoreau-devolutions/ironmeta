use core::fmt;
use std::io;

pub type Result<T> = core::result::Result<T, HttpError>;

/// Why there is no answer of the server.
#[derive(Debug)]
#[non_exhaustive]
pub enum HttpError {
    Io(io::Error),
    /// The TLS settings cannot be used.
    Tls(io::Error),
    /// The answer is no HTTP, or the login failed on this side: no ticket, say.
    Http(ironwmi_winrm::Error),
    /// The server ends or goes on with the login in another way than the package.
    Login {
        reason: &'static str,
    },
    TooLarge {
        max: usize,
    },
    TimedOut,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Tls(error) => write!(f, "TLS settings: {error}"),
            Self::Http(error) => error.fmt(f),
            Self::Login { reason } => write!(f, "the login failed: {reason}"),
            Self::TooLarge { max } => write!(f, "the answer is longer than {max} bytes"),
            Self::TimedOut => f.write_str("the server did not answer in time"),
        }
    }
}

impl core::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(error) | Self::Tls(error) => Some(error),
            Self::Http(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for HttpError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ironwmi_winrm::Error> for HttpError {
    fn from(error: ironwmi_winrm::Error) -> Self {
        Self::Http(error)
    }
}
