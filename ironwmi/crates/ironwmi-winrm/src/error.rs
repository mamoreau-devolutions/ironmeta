use core::fmt;

use ironmsrpc_connector::sspi;
use ironwmi_pdu::{CimStatus, hresult};
use ironwmi_wsman::Fault;

/// `ERROR_WSMAN_DESTINATION_UNREACHABLE`: no such resource.
const DESTINATION_UNREACHABLE: u32 = 0x8033_8000;
/// `ERROR_WSMAN_ALREADY_EXISTS`.
const ALREADY_EXISTS: u32 = 0x8033_8033;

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

    /// The SSPI of Windows failed.
    #[cfg(windows)]
    pub(crate) fn system_security(error: &system_sspi::Error) -> Self {
        use system_sspi::Error;

        let code = match (error.status(), error) {
            (Some(status), _) => hresult::from_security_status(status.cast_unsigned()),
            // The client's own refusals, one of them of a server that did not prove what it is: not a sign that the server has
            // no WinRM.
            (_, Error::IdentificationOnly | Error::NotGranted(_) | Error::NotEncrypted | Error::UnknownPackage(_)) => {
                hresult::ACCESS_DENIED
            }
            _ => hresult::FAIL,
        };
        Self::with_hresult(format!("SSPI of Windows: {error}"), code)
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

/// The CIM status of a WS-Management failure: the server's own when it gave one.
///
/// For an instance that does not exist, or exists already, Windows' server gives none, and its client 0: here they have the
/// status that they have over DCOM.
pub fn wsman_cim_status(error: &ironwmi_wsman::Error) -> CimStatus {
    if let ironwmi_wsman::Error::Fault(fault) = error {
        match (&fault.cim_error, fault.wsman_code) {
            (Some(cim_error), _) if cim_error.status != 0 => return CimStatus(cim_error.status),
            (_, Some(DESTINATION_UNREACHABLE)) => return CimStatus::NOT_FOUND,
            (_, Some(ALREADY_EXISTS)) => return CimStatus::ALREADY_EXISTS,
            _ => {}
        }
    }
    CimStatus::from_hresult(wsman_hresult(error))
}

/// The `MessageID` of a WS-Management failure, such as `HRESULT 0x80338000`: the server's own when it gave one.
pub fn wsman_message_id(error: &ironwmi_wsman::Error) -> String {
    match error {
        ironwmi_wsman::Error::Fault(Fault {
            cim_error: Some(cim_error),
            ..
        }) if !cim_error.message_id.is_empty() => cim_error.message_id.clone(),
        _ => hresult::message_id(wsman_hresult(error)),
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_by_the_client_is_an_access_denied() {
        use system_sspi::Error;

        for error in [
            Error::IdentificationOnly,
            Error::NotGranted("mutual authentication"),
            Error::NotEncrypted,
            Error::UnknownPackage("Other".to_owned()),
        ] {
            assert_eq!(
                HttpError::system_security(&error).hresult(),
                hresult::ACCESS_DENIED,
                "{error}"
            );
        }
        assert_eq!(
            HttpError::system_security(&Error::NotEstablished).hresult(),
            hresult::FAIL
        );
        let denied = Error::Windows {
            function: "InitializeSecurityContextW",
            status: 0x8009_030C_u32.cast_signed(),
        };
        assert_eq!(
            HttpError::system_security(&denied).hresult(),
            hresult::from_security_status(0x8009_030C)
        );
    }
}
