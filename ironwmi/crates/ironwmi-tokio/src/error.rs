use core::fmt;

use ironwmi_pdu::{CimStatus, hresult};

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
    /// A method ran and returned an error: `code` is its `ReturnValue`.
    Method { method: String, code: u32 },
    /// A job that a method started failed, or was cancelled.
    Job(ironwmi_connector::JobStatus),
    /// The system of a virtual machine cannot be shut down or restarted.
    Machine(ironwmi_connector::MachineError),
    /// A socket failed (WinRM).
    Io(std::io::Error),
    /// The server did not answer a request in time.
    Timeout(String),
    /// An unexpected HTTP exchange, or an authentication that failed (WinRM).
    #[cfg(feature = "winrm")]
    Http(ironwmi_winrm::HttpError),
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

    /// The `HRESULT` of the failure: the server's own when it gave one, otherwise the one that Windows' client gives, such
    /// as `0x800706BA` when the server cannot be reached.
    pub fn hresult(&self) -> u32 {
        match self {
            Self::Rpc(e) => rpc_hresult(e),
            Self::Wmi(ironwmi_connector::Error::Wbem { status, .. }) => status.0,
            Self::Wmi(_) => hresult::INVALID_DATA,
            Self::Property(_) => hresult::INVALID_ARGUMENT,
            Self::Method { code, .. } => hresult::from_win32(*code),
            Self::Job(job) if job.error_code != 0 => hresult::from_win32(u32::from(job.error_code)),
            Self::Job(_) => 0x8000_4005,
            Self::Machine(e) => hresult::from_win32(e.code()),
            Self::Io(e) => io_hresult(e),
            Self::Timeout(_) => hresult::TIMEOUT,
            #[cfg(feature = "winrm")]
            Self::Http(e) => e.hresult(),
            #[cfg(feature = "winrm")]
            Self::WsMan(e) => ironwmi_winrm::wsman_hresult(e),
        }
    }
}

impl Error {
    /// The CIM status of the failure (`StatusCode` of Windows' `CimException`), such as [`CimStatus::INVALID_CLASS`]: the
    /// server's own when it gave one, otherwise the one that Windows' client gives for the `HRESULT`.
    pub fn cim_status(&self) -> CimStatus {
        match self {
            #[cfg(feature = "winrm")]
            Self::WsMan(e) => ironwmi_winrm::wsman_cim_status(e),
            _ => CimStatus::from_hresult(self.hresult()),
        }
    }

    /// The `MessageId` of Windows' `CimException`, such as `HRESULT 0x80041010`. Over WinRM the codes are others than over
    /// DCOM: [`Error::cim_status`] is the same for both.
    pub fn message_id(&self) -> String {
        match self {
            #[cfg(feature = "winrm")]
            Self::WsMan(e) => ironwmi_winrm::wsman_message_id(e),
            _ => hresult::message_id(self.hresult()),
        }
    }
}

fn rpc_hresult(error: &ironmsrpc_tokio::Error) -> u32 {
    use ironmsrpc_tokio::Error;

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

fn connector_hresult(error: &ironmsrpc_tokio::connector::ConnectorError) -> u32 {
    use ironmsrpc_tokio::connector::ConnectorError;

    match error {
        ConnectorError::Decode(_) | ConnectorError::Encode(_) => hresult::BAD_STUB_DATA,
        ConnectorError::Sspi(e) => hresult::from_security_status(e.error_type as u32),
        ConnectorError::SystemSspi { status, .. } => hresult::from_security_status(status.cast_unsigned()),
        ConnectorError::NoContextAccepted => hresult::UNKNOWN_INTERFACE,
        ConnectorError::Fault { status, .. } => hresult::from_rpc_status(*status),
        ConnectorError::Config(_) | ConnectorError::InvalidState(_) => hresult::INVALID_ARGUMENT,
        _ => hresult::PROTOCOL_ERROR,
    }
}

fn io_hresult(error: &std::io::Error) -> u32 {
    #[cfg(feature = "winrm-tls")]
    if let Some(rustls::Error::InvalidCertificate(_)) = error.get_ref().and_then(|e| e.downcast_ref()) {
        return hresult::CERTIFICATE_REFUSED;
    }
    hresult::from_io(error)
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpc(e) => write!(f, "DCOM: {e}"),
            Self::Wmi(e) => write!(f, "WMI: {e}"),
            Self::Property(e) => write!(f, "{e}"),
            Self::Method { method, code } => write!(f, "{method} returned {code}"),
            Self::Job(job) => write!(f, "{job}"),
            Self::Machine(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O: {e}"),
            Self::Timeout(e) => write!(f, "I/O: {e}"),
            #[cfg(feature = "winrm")]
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
            Self::Method { .. } | Self::Job(_) | Self::Machine(_) => None,
            Self::Io(e) => Some(e),
            Self::Timeout(_) => None,
            #[cfg(feature = "winrm")]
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
        let hresult = e.hresult();
        match e {
            ironwmi_winrm::Error::Io(e) => Self::Io(e),
            ironwmi_winrm::Error::WsMan(e) => Self::WsMan(e),
            ironwmi_winrm::Error::Http(e) => Self::Http(e),
            other => Self::Http(ironwmi_winrm::HttpError::with_hresult(other.to_string(), hresult)),
        }
    }
}

impl From<ironwmi_connector::RowError> for Error {
    fn from(e: ironwmi_connector::RowError) -> Self {
        use ironwmi_connector::RowError;

        match e {
            RowError::Wmi(e) => Self::Wmi(e),
            RowError::Property(e) => Self::Property(e),
            RowError::Method { method, code } => Self::Method { method, code },
            RowError::Job(e) => Self::Job(e),
            RowError::Machine(e) => Self::Machine(e),
            RowError::Timeout(e) => Self::Timeout(e),
            e => crate::admin::protocol(&e.to_string()),
        }
    }
}
