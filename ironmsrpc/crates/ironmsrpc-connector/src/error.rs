use core::fmt;

use ironmsrpc_pdu::{DecodeError, EncodeError, RejectReason, status};

/// Result type of the connector.
pub type ConnectorResult<T> = Result<T, ConnectorError>;

/// An error raised while binding or while protecting, sending or receiving calls.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectorError {
    /// A PDU from the server could not be decoded.
    Decode(DecodeError),
    /// A PDU or stub could not be encoded.
    Encode(EncodeError),
    /// The SSPI provider (NTLM, Kerberos, Negotiate) failed, or a PDU failed its integrity check.
    Sspi(sspi::Error),
    /// Windows' own SSPI failed ([`SspiBackend::System`](crate::SspiBackend::System)).
    SystemSspi {
        /// The function, such as `InitializeSecurityContextW`.
        function: &'static str,
        /// Its status, such as `SEC_E_LOGON_DENIED` (0x8009030C).
        status: i32,
    },
    /// The server refused the association (bind_nak).
    BindNak(RejectReason),
    /// The server accepted none of the presentation contexts.
    NoContextAccepted,
    /// The server answered an alter_context or a call with a fault.
    Fault { call_id: u32, status: u32 },
    /// The configuration is invalid.
    Config(String),
    /// The server sent something that does not follow the protocol, or that could be a downgrade attack.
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
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Sspi(e) => write!(f, "SSPI error: {e}"),
            Self::SystemSspi { function, status } => write!(
                f,
                "{function} failed with 0x{status:08X}: {}",
                std::io::Error::from_raw_os_error(*status)
            ),
            Self::BindNak(reason) => write!(f, "bind rejected (reason {})", reason.0),
            Self::NoContextAccepted => write!(f, "the server accepted none of the presentation contexts"),
            Self::Fault { call_id, status } => match status::name(*status) {
                Some(name) => write!(f, "call {call_id} failed: {name} (0x{status:08X})"),
                None => write!(f, "call {call_id} failed with status 0x{status:08X}"),
            },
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

impl From<sspi::Error> for ConnectorError {
    fn from(e: sspi::Error) -> Self {
        Self::Sspi(e)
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
