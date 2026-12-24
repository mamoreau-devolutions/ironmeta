use core::fmt;

use ironwmi_pdu::hresult;

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the WMI client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// DCOM or MS-RPC failed: connection, authentication, activation, or a fault.
    Rpc(ironmsrpc_async::Error),
    /// A WMI call failed or answered something unexpected.
    Wmi(ironwmi_connector::Error),
    /// A property of an object to send could not be set.
    Property(ironwmi_wmio::PropertyError),
    /// A method returned an error, its job failed, or something cannot be done with a virtual machine.
    Row(ironwmi_connector::RowError),
}

impl Error {
    /// The `WBEMSTATUS` of a failed WMI call.
    pub fn status(&self) -> Option<ironwmi_pdu::WbemStatus> {
        match self {
            Self::Wmi(e) => e.status(),
            _ => None,
        }
    }

    /// The `HRESULT` of the failure: the server's own when it gave one, otherwise the one that Windows' client gives, such
    /// as `0x800706BA` when the server cannot be reached.
    pub fn hresult(&self) -> u32 {
        match self {
            Self::Rpc(e) => rpc_hresult(e),
            Self::Wmi(ironwmi_connector::Error::Wbem { status, .. }) => status.0,
            Self::Wmi(_) => hresult::INVALID_DATA,
            Self::Property(_) => hresult::INVALID_ARGUMENT,
            Self::Row(e) => e.hresult(),
        }
    }
}

fn rpc_hresult(error: &ironmsrpc_async::Error) -> u32 {
    use ironmsrpc_async::Error;

    match error {
        Error::Io(e) => hresult::from_io(e),
        Error::Connector(e) => connector_hresult(e),
        Error::Fault { status, .. } => hresult::from_rpc_status(*status),
        Error::Status { status, .. } => hresult::from_win32(*status),
        Error::Decode(_) | Error::Encode(_) => hresult::BAD_STUB_DATA,
        Error::Closed => hresult::CALL_FAILED,
        Error::EndpointNotFound => hresult::ENDPOINT_NOT_REGISTERED,
        Error::InterfaceNotBound => hresult::UNKNOWN_INTERFACE,
        _ => hresult::PROTOCOL_ERROR,
    }
}

fn connector_hresult(error: &ironmsrpc_async::connector::ConnectorError) -> u32 {
    use ironmsrpc_async::connector::ConnectorError;

    match error {
        ConnectorError::Decode(_) | ConnectorError::Encode(_) => hresult::BAD_STUB_DATA,
        ConnectorError::Sspi(e) => hresult::from_security_status(e.error_type as u32),
        ConnectorError::NoContextAccepted => hresult::UNKNOWN_INTERFACE,
        ConnectorError::Fault { status, .. } => hresult::from_rpc_status(*status),
        ConnectorError::Config(_) | ConnectorError::InvalidState(_) => hresult::INVALID_ARGUMENT,
        _ => hresult::PROTOCOL_ERROR,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpc(e) => write!(f, "DCOM: {e}"),
            Self::Wmi(e) => write!(f, "WMI: {e}"),
            Self::Property(e) => write!(f, "{e}"),
            Self::Row(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rpc(e) => Some(e),
            Self::Wmi(e) => Some(e),
            Self::Property(e) => Some(e),
            Self::Row(e) => e.source(),
        }
    }
}

impl From<ironmsrpc_async::Error> for Error {
    fn from(e: ironmsrpc_async::Error) -> Self {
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
