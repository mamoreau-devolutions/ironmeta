use core::fmt;

/// Why Windows, or this crate, refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A call to Windows failed.
    Windows {
        /// The function, such as `InitializeSecurityContextW`.
        function: &'static str,
        /// What it returned: a `SEC_E_...` status, or the code of `GetLastError`.
        status: i32,
    },
    /// The login is not complete.
    NotEstablished,
    /// A buffer is longer than Windows takes.
    TooLarge,
    /// A status that is neither an error nor a known success.
    UnexpectedStatus(i32),
    /// Negotiate chose another package than Kerberos and NTLM.
    UnknownPackage(String),
    /// The login ended without this, which [`Options`](crate::Options) asked for.
    NotGranted(&'static str),
    /// The message is only signed, where [`Options`](crate::Options) asked for encryption.
    NotEncrypted,
    /// The KDC proxy cannot be used, for this reason.
    KdcProxy(&'static str),
    /// The thread impersonates a user whom it may only identify, not log in as.
    IdentificationOnly,
}

impl Error {
    /// The status of Windows, if it is what failed.
    pub fn status(&self) -> Option<i32> {
        match self {
            Self::Windows { status, .. } | Self::UnexpectedStatus(status) => Some(*status),
            _ => None,
        }
    }

    /// The error of the last call, which says so with `GetLastError`.
    pub(crate) fn last(function: &'static str) -> Self {
        Self::Windows {
            function,
            status: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The text of Windows has the code in decimal; the SSPI ones are known in hexadecimal.
            Self::Windows { function, status } => write!(
                f,
                "{function} failed with 0x{status:08X}: {}",
                std::io::Error::from_raw_os_error(*status)
            ),
            Self::NotEstablished => f.write_str("the security context is not established"),
            Self::TooLarge => f.write_str("the buffer is too large for SSPI"),
            Self::UnexpectedStatus(status) => write!(f, "unexpected SSPI status 0x{status:08X}"),
            Self::UnknownPackage(name) => write!(f, "Negotiate chose the unknown package `{name}`"),
            Self::NotGranted(missing) => write!(f, "the login did not give what was asked for: {missing}"),
            Self::KdcProxy(reason) => write!(f, "the KDC proxy cannot be used: {reason}"),
            Self::NotEncrypted => f.write_str("the message is not encrypted"),
            Self::IdentificationOnly => f.write_str("the thread may only identify the user it impersonates"),
        }
    }
}

impl core::error::Error for Error {}
