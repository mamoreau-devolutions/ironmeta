use core::fmt;

use ironssh_crypto::{CryptoError, HostKey};
use ironssh_pdu::{DecodeError, DisconnectReason, EncodeError};

use crate::KnownHostStatus;

/// An error that ends the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectorError {
    Decode(DecodeError),
    Encode(EncodeError),
    Crypto(CryptoError),
    /// The peer broke the protocol.
    Protocol {
        reason: String,
    },
    /// No algorithm in common for a negotiated category.
    NoCommonAlgorithm {
        category: &'static str,
    },
    /// The host key policy, or the application, rejected the server's key.
    HostKeyRejected {
        key: Box<HostKey>,
        /// What the known hosts say of it, when the policy has any.
        status: Option<KnownHostStatus>,
        /// The line of the `known_hosts` file behind that, from 1 (see [`KnownHosts::line_number`]).
        ///
        /// [`KnownHosts::line_number`]: crate::KnownHosts::line_number
        line: Option<usize>,
    },
    /// Every authentication method the client could try failed.
    AuthenticationFailed {
        methods_that_can_continue: Vec<String>,
    },
    /// The server disconnected.
    Disconnected {
        reason: DisconnectReason,
        description: String,
    },
    /// Too many connections are not logged in yet ([`ServerConfig::login_slots`](crate::ServerConfig::login_slots)).
    TooManyLogins,
    /// The GSS-API (Kerberos) context failed.
    Gssapi {
        reason: String,
    },
    /// The call is not valid in the current state (such as opening a channel before authentication).
    InvalidState {
        reason: &'static str,
    },
}

impl ConnectorError {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol { reason: reason.into() }
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => e.fmt(f),
            Self::Encode(e) => e.fmt(f),
            Self::Crypto(e) => e.fmt(f),
            Self::Protocol { reason } => write!(f, "protocol error: {reason}"),
            Self::NoCommonAlgorithm { category } => write!(f, "no {category} algorithm in common with the server"),
            Self::HostKeyRejected { key, status, line } => {
                write!(
                    f,
                    "the server's host key was rejected ({} {})",
                    key.key_type(),
                    key.fingerprint()
                )?;
                match status {
                    Some(KnownHostStatus::Changed) => f.write_str(": the known hosts list another one")?,
                    Some(KnownHostStatus::Unknown) => f.write_str(": the host is not known")?,
                    Some(KnownHostStatus::Revoked) => f.write_str(": it is revoked")?,
                    Some(KnownHostStatus::InvalidCertificate) => {
                        f.write_str(": its certificate is not valid for the host")?
                    }
                    Some(KnownHostStatus::Trusted) | None => {}
                }
                line.map_or(Ok(()), |line| write!(f, " (line {line})"))
            }
            Self::AuthenticationFailed {
                methods_that_can_continue,
            } => write!(
                f,
                "authentication failed (the server accepts: {})",
                methods_that_can_continue.join(",")
            ),
            Self::Disconnected { reason, description } => {
                write!(f, "disconnected by the server ({reason:?}): {description}")
            }
            Self::TooManyLogins => f.write_str("too many connections are not logged in yet"),
            Self::InvalidState { reason } => write!(f, "invalid state: {reason}"),
            Self::Gssapi { reason } => write!(f, "GSS-API: {reason}"),
        }
    }
}

impl std::error::Error for ConnectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for ConnectorError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for ConnectorError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<CryptoError> for ConnectorError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

pub type ConnectorResult<T> = Result<T, ConnectorError>;
