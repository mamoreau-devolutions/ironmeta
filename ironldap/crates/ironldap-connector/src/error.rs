use core::fmt;

use ironldap_pdu::{DecodeError, EncodeError, LdapResult, ResultCode};

/// Result type of the connector.
pub type ConnectorResult<T> = Result<T, ConnectorError>;

/// An error raised while binding, negotiating StartTLS or protecting messages.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectorError {
    /// A message from the server could not be decoded.
    Decode(DecodeError),
    /// A message for the server could not be encoded.
    Encode(EncodeError),
    /// The server refused the operation (a bind or StartTLS) with this result.
    Refused {
        operation: &'static str,
        result: LdapResult,
    },
    /// The SSPI provider (Negotiate, NTLM, Kerberos) failed.
    Sspi(sspi::Error),
    /// A function of the system SSPI library failed with this status.
    SystemSspi { function: &'static str, status: i32 },
    /// The configuration is invalid.
    Config(String),
    /// The server sent something that does not follow the protocol.
    Protocol(String),
    /// The state machine was used in a way its state does not allow.
    InvalidState(&'static str),
}

impl ConnectorError {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }

    pub(crate) fn config(reason: impl Into<String>) -> Self {
        Self::Config(reason.into())
    }

    /// The result code of a [`ConnectorError::Refused`] error.
    pub fn result_code(&self) -> Option<ResultCode> {
        match self {
            Self::Refused { result, .. } => Some(result.result_code),
            _ => None,
        }
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Refused { operation, result } => {
                write!(f, "{operation} failed: {}", result.result_code)?;
                if !result.diagnostic_message.is_empty() {
                    write!(f, " ({})", result.diagnostic_message.trim_end_matches('\0'))?;
                }
                Ok(())
            }
            Self::Sspi(e) => write!(f, "SSPI error: {e}"),
            Self::SystemSspi { function, status } => {
                let text = std::io::Error::from_raw_os_error(*status).to_string();
                let text = text.split(" (os error").next().unwrap_or(&text);
                write!(f, "{function} failed with 0x{status:08X}: {text}")
            }
            Self::Config(reason) => write!(f, "invalid configuration: {reason}"),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::InvalidState(reason) => write!(f, "invalid connector state: {reason}"),
        }
    }
}

impl core::error::Error for ConnectorError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Sspi(e) => Some(e),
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

#[cfg(windows)]
impl From<system_sspi::Error> for ConnectorError {
    fn from(e: system_sspi::Error) -> Self {
        match e {
            system_sspi::Error::Windows { function, status } => Self::SystemSspi { function, status },
            system_sspi::Error::NotEstablished => Self::InvalidState("the security context is not established"),
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<sspi::Error> for ConnectorError {
    fn from(e: sspi::Error) -> Self {
        Self::Sspi(e)
    }
}
