use core::fmt;

use crate::Code;

pub type Result<T> = core::result::Result<T, Error>;

/// Why a packet is refused, or cannot be made. The receiver of a packet drops it: RADIUS has no answer that says why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The packet breaks the format.
    Malformed {
        what: &'static str,
        reason: String,
    },
    /// A value that does not fit a packet.
    TooLong {
        what: &'static str,
        len: usize,
        max: usize,
    },
    /// The authenticator does not match: another shared secret, or a forged packet.
    WrongAuthenticator,
    /// The `Message-Authenticator` does not match.
    WrongMessageAuthenticator,
    /// There is no `Message-Authenticator`, and it is required (CVE-2024-3596).
    MissingMessageAuthenticator,
    /// The answer is to another request.
    WrongIdentifier {
        expected: u8,
        found: u8,
    },
    /// The code is not one that belongs here.
    UnexpectedCode {
        code: Code,
    },
    /// The answer has a `Proxy-State` that the request did not have: a sign of a forged answer (CVE-2024-3596).
    UnexpectedProxyState,
    /// The server did not prove with MS-CHAPv2 that it knows the password.
    ServerNotAuthenticated {
        reason: &'static str,
    },
    /// An empty shared secret protects nothing.
    EmptySecret,
    Random {
        reason: String,
    },
}

impl Error {
    pub(crate) fn malformed(what: &'static str, reason: impl Into<String>) -> Self {
        Self::Malformed {
            what,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { what, reason } => write!(f, "malformed {what}: {reason}"),
            Self::TooLong { what, len, max } => write!(f, "{what} of {len} bytes is longer than {max}"),
            Self::WrongAuthenticator => f.write_str("wrong authenticator: the shared secrets differ, or it is forged"),
            Self::WrongMessageAuthenticator => {
                f.write_str("wrong Message-Authenticator: the shared secrets differ, or it is forged")
            }
            Self::MissingMessageAuthenticator => f.write_str("no Message-Authenticator, which is required"),
            Self::WrongIdentifier { expected, found } => {
                write!(f, "the answer is to request {found}, not {expected}")
            }
            Self::UnexpectedCode { code } => write!(f, "unexpected {code}"),
            Self::UnexpectedProxyState => f.write_str("the answer has a Proxy-State that the request did not have"),
            Self::ServerNotAuthenticated { reason } => {
                write!(f, "the server did not prove that it knows the password: {reason}")
            }
            Self::EmptySecret => f.write_str("the shared secret is empty"),
            Self::Random { reason } => write!(f, "no random bytes: {reason}"),
        }
    }
}

impl core::error::Error for Error {}
