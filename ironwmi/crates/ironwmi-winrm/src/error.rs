use core::fmt;

use ironmsrpc_connector::sspi;
use ironwmi_pdu::hresult;

pub type Result<T> = core::result::Result<T, Error>;

/// An error of the WinRM client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The stream failed.
    Io(std::io::Error),
    /// An unexpected HTTP exchange, or authentication failed.
    Http(HttpError),
    /// A WS-Management message was malformed, or the server answered with a fault.
    WsMan(ironwmi_wsman::Error),
}

/// An unexpected HTTP exchange, or an authentication that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    message: String,
    hresult: u32,
}

impl HttpError {
    /// An error whose `HRESULT` is `hresult`.
    pub fn with_hresult(message: impl Into<String>, hresult: u32) -> Self {
        Self {
            message: message.into(),
            hresult,
        }
    }

    /// The security package failed at `what`.
    pub fn security(what: &str, error: &sspi::Error) -> Self {
        Self::with_hresult(
            format!("{what}: {error}"),
            hresult::from_security_status(error.error_type as u32),
        )
    }

    pub fn hresult(&self) -> u32 {
        self.hresult
    }
}

impl From<String> for HttpError {
    /// The server answered something else than what it should.
    fn from(message: String) -> Self {
        Self::with_hresult(message, hresult::INVALID_DATA)
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error {
    /// The `HRESULT` of the failure: the server's own when it gave one, otherwise the one that Windows' client gives, such
    /// as `0x800706BA` when the server cannot be reached.
    pub fn hresult(&self) -> u32 {
        match self {
            Self::Io(e) => hresult::from_io(e),
            Self::Http(e) => e.hresult(),
            Self::WsMan(e) => wsman_hresult(e),
        }
    }
}

/// The `HRESULT` of a WS-Management failure.
pub fn wsman_hresult(error: &ironwmi_wsman::Error) -> u32 {
    let ironwmi_wsman::Error::Fault(fault) = error else {
        return hresult::INVALID_DATA;
    };
    let subcode = fault.subcode.as_deref().and_then(|s| s.rsplit(':').next());
    match (fault.wsman_code, subcode) {
        (Some(code), _) if code != 0 => hresult::from_win32(code),
        (_, Some("AccessDenied")) => hresult::ACCESS_DENIED,
        (_, Some("TimedOut")) => hresult::TIMEOUT,
        _ => hresult::FAIL,
    }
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
    Error::Http(message.into().into())
}

pub(crate) fn denied(message: &str) -> Error {
    Error::Http(HttpError::with_hresult(message, hresult::ACCESS_DENIED))
}

pub(crate) fn lost(message: &str) -> Error {
    Error::Http(HttpError::with_hresult(message, hresult::CALL_FAILED))
}

/// An HTTP status where a message was expected, as `HTTP_E_STATUS_*`.
pub(crate) fn unexpected_status(status: u16) -> Error {
    Error::Http(status_error(status))
}

/// See [`Error::Http`]: the server answered `status` without an encrypted message.
pub fn status_error(status: u16) -> HttpError {
    HttpError::with_hresult(format!("unencrypted HTTP {status} response"), status_hresult(status))
}

pub(crate) fn no_message(status: u16) -> HttpError {
    HttpError::with_hresult(
        format!("HTTP {status} without a WS-Management message"),
        status_hresult(status),
    )
}

fn status_hresult(status: u16) -> u32 {
    match status {
        401 | 403 => hresult::ACCESS_DENIED,
        300..=599 => 0x8019_0000 | u32::from(status),
        _ => hresult::INVALID_DATA,
    }
}
