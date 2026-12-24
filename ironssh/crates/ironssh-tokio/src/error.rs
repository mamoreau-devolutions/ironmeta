use core::fmt;

use ironssh_connector::ConnectorError;

/// An error of the Tokio client.
#[derive(Debug)]
#[non_exhaustive]
pub enum TokioError {
    Io(std::io::Error),
    /// The SSH connection failed (protocol, authentication, host key, ...).
    Connector(ConnectorError),
    /// Connecting and logging in took longer than [`ConnectOptions::timeout`](crate::ConnectOptions::timeout).
    Timeout {
        limit: core::time::Duration,
    },
    /// The connection is closed; `reason` is the error that closed it, if any.
    Closed {
        reason: Option<String>,
    },
    /// The server refused a channel request.
    RequestRefused,
    /// The server refused to open a channel.
    ChannelOpenFailed {
        reason: u32,
        description: String,
    },
    /// The SFTP server answered with an error status (no such file, permission denied, ...).
    Sftp {
        code: ironssh_sftp::StatusCode,
        message: String,
    },
    /// The server's `scp` could not do something, or a file cannot be copied.
    Scp {
        message: String,
    },
    /// The SSH agent could not be reached, refused, or answered badly.
    Agent {
        reason: String,
    },
    /// An [`OutboundProxy`](crate::OutboundProxy) or [`ProxyCommand`](crate::ProxyCommand) did not connect to the server:
    /// its answer, or why it was not asked.
    Proxy {
        reason: String,
    },
}

impl TokioError {
    pub(crate) fn closed() -> Self {
        Self::Closed { reason: None }
    }
}

impl fmt::Display for TokioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => e.fmt(f),
            Self::Timeout { limit } => write!(f, "no connection within {} s", limit.as_secs_f32()),
            Self::Closed { reason: Some(reason) } => write!(f, "connection closed: {reason}"),
            Self::Closed { reason: None } => f.write_str("connection closed"),
            Self::RequestRefused => f.write_str("the server refused the channel request"),
            Self::ChannelOpenFailed { reason, description } => {
                write!(f, "the server refused to open the channel ({reason}): {description}")
            }
            Self::Sftp { code, message } if message.is_empty() => write!(f, "SFTP: {code}"),
            Self::Sftp { code, message } => write!(f, "SFTP: {code}: {message}"),
            Self::Scp { message } => write!(f, "scp: {message}"),
            Self::Agent { reason } => write!(f, "SSH agent: {reason}"),
            Self::Proxy { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for TokioError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connector(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TokioError {
    fn from(e: std::io::Error) -> Self {
        // One of a stream of this crate.
        e.downcast().unwrap_or_else(Self::Io)
    }
}

impl From<ConnectorError> for TokioError {
    fn from(e: ConnectorError) -> Self {
        Self::Connector(e)
    }
}

pub type TokioResult<T> = Result<T, TokioError>;
