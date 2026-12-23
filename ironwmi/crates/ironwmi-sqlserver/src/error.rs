use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

/// An error of a [`ManagedComputer`](crate::ManagedComputer).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The connection or a WMI call failed.
    Wmi(ironwmi_tokio::Error),
    /// The server has no namespace of SQL Server that answers.
    NotInstalled,
    /// A method ran and returned another value than 0.
    Method {
        /// The class and the method, such as `SqlService.StartService`.
        method: String,
        code: u32,
    },
    /// The server does not have this service, instance, protocol, property or alias.
    NotFound(String),
    /// The alias to create exists.
    AlreadyExists(String),
    /// The value is not one that the property or the method takes.
    Invalid(String),
    /// The service did not get into the state in time.
    Timeout(String),
    /// The server answered something unexpected.
    Protocol(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wmi(e) => write!(f, "{e}"),
            Self::NotInstalled => write!(f, "the server has no WMI provider of SQL Server"),
            Self::Method { method, code } => {
                write!(f, "{method} returned ")?;
                if *code > 0xFFFF {
                    write!(f, "0x{code:08X}")?;
                } else {
                    write!(f, "{code}")?;
                }
                match service_code(method, *code) {
                    Some(text) => write!(f, ": {text}"),
                    None => Ok(()),
                }
            }
            Self::NotFound(what) => write!(f, "{what} does not exist"),
            Self::AlreadyExists(what) => write!(f, "{what} already exists"),
            Self::Invalid(message) | Self::Timeout(message) | Self::Protocol(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wmi(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ironwmi_tokio::Error> for Error {
    fn from(e: ironwmi_tokio::Error) -> Self {
        Self::Wmi(e)
    }
}

/// The codes that the methods of services share with those of `Win32_Service`.
fn service_code(method: &str, code: u32) -> Option<&'static str> {
    const TEXTS: [&str; 24] = [
        "the request is not supported",
        "access denied",
        "services that depend on it are running",
        "the service does not take this control",
        "the service cannot take the control in its state",
        "the service is not running",
        "the service did not answer in time",
        "unknown failure",
        "the path of the service was not found",
        "the service is already running",
        "the database of services is locked",
        "a service that it depends on is gone",
        "a service that it depends on did not start",
        "the service is disabled",
        "the service could not log on",
        "the service is marked for deletion",
        "the service has no thread",
        "the dependencies are circular",
        "the name exists",
        "the name is invalid",
        "a parameter is invalid",
        "the account is invalid or may not run the service",
        "the service exists",
        "the service is already paused",
    ];
    let index = usize::try_from(code).ok()?.checked_sub(1)?;
    TEXTS.get(index).copied().filter(|_| method.starts_with("SqlService."))
}
