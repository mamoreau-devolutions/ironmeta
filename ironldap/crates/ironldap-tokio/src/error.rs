use core::fmt;
use std::io;

use ironldap_adws::AdwsError;
use ironldap_connector::{ConnectorError, LimitExceeded};
use ironldap_pdu::{Control, DecodeError, EncodeError, LdapResult, ResultCode};

/// Result type of the client.
pub type Result<T> = core::result::Result<T, Error>;

/// An error of the LDAP client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The transport or the TLS handshake failed.
    Io(io::Error),
    /// The bind, StartTLS or the SASL security layer failed.
    Connector(ConnectorError),
    /// The server answered an operation with a result other than success.
    Operation {
        operation: &'static str,
        result: LdapResult,
        controls: Vec<Control>,
    },
    /// A message could not be decoded.
    Decode(DecodeError),
    /// A message could not be encoded.
    Encode(EncodeError),
    /// The server sent something that does not follow the protocol.
    Protocol(String),
    /// The results are more than the [`ResultLimits`](ironldap_connector::ResultLimits) of the client.
    LimitExceeded(LimitExceeded),
    /// The connection is closed; the reason, such as the server's Notice of Disconnection.
    Closed(String),
    /// The operation did not complete in time.
    Timeout,
    /// No server could be connected to, or DNS has none
    /// ([`DomainControllerLocator`](crate::DomainControllerLocator)).
    NoServer {
        /// The domain, or the host of the configuration.
        wanted: String,
        /// The servers tried, in order, and why each was not used.
        failures: Vec<(String, Error)>,
    },
    /// Active Directory Web Services refused an operation or a session, or did not follow the protocol.
    Adws(AdwsError),
    /// The configuration is invalid.
    Config(String),
}

impl Error {
    /// The result code of a refused operation or bind.
    pub fn result_code(&self) -> Option<ResultCode> {
        match self {
            Self::Operation { result, .. } => Some(result.result_code),
            Self::Connector(e) => e.result_code(),
            _ => None,
        }
    }

    /// Why Active Directory refused the bind, as a Win32 error: see [`ad::logon_error`](ironldap_pdu::ad::logon_error).
    /// `None` for another failure, and for Kerberos, whose errors come from the KDC before the bind.
    pub fn logon_error(&self) -> Option<u32> {
        match self {
            Self::Connector(ConnectorError::Refused { result, .. })
                if result.result_code == ResultCode::INVALID_CREDENTIALS =>
            {
                ironldap_pdu::ad::logon_error(&result.diagnostic_message)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => e.fmt(f),
            Self::Operation { operation, result, .. } => {
                write!(f, "{operation} failed: {}", result.result_code)?;
                let message = result.diagnostic_message.trim_end_matches('\0');
                if !message.is_empty() {
                    write!(f, " ({message})")?;
                }
                Ok(())
            }
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::LimitExceeded(e) => e.fmt(f),
            Self::Closed(reason) => write!(f, "connection closed: {reason}"),
            Self::Timeout => f.write_str("the operation timed out"),
            Self::NoServer { wanted, failures } if failures.is_empty() && !wanted.contains('.') => {
                write!(
                    f,
                    "no domain with the short name {wanted} is known here: use its DNS name"
                )
            }
            Self::NoServer { wanted, failures } if failures.is_empty() => {
                write!(f, "DNS has no domain controller for {wanted}")
            }
            Self::NoServer { wanted, failures } => {
                write!(f, "no usable server for {wanted}")?;
                for (index, (server, error)) in failures.iter().enumerate() {
                    write!(f, "{} {server}: {error}", if index == 0 { ':' } else { ';' })?;
                }
                Ok(())
            }
            Self::Adws(e) => e.fmt(f),
            Self::Config(reason) => write!(f, "invalid configuration: {reason}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connector(e) => Some(e),
            Self::Adws(e) => Some(e),
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::LimitExceeded(e) => Some(e),
            Self::NoServer { failures, .. } => failures.first().map(|(_, e)| e as _),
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

impl From<LimitExceeded> for Error {
    fn from(e: LimitExceeded) -> Self {
        Self::LimitExceeded(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}
