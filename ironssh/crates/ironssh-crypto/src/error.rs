use core::fmt;

use ironssh_core::{DecodeError, EncodeError};

/// An error raised by a key exchange, a key derivation or a signature check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The algorithm is not implemented.
    Unsupported {
        what: String,
    },
    /// The peer's ephemeral public key is malformed.
    InvalidPublicKey {
        reason: String,
    },
    /// The key agreement gave the all-zero value: the peer sent a low-order point ([RFC 8731] section 3).
    ///
    /// [RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731#section-3
    NonContributory,
    /// The host key blob is malformed or too weak.
    InvalidHostKey {
        reason: String,
    },
    /// A user private key could not be parsed or decrypted.
    InvalidUserKey {
        reason: String,
    },
    /// Signing failed.
    Sign {
        reason: String,
    },
    /// The signature blob is malformed or does not match the host key algorithm.
    InvalidSignature {
        reason: String,
    },
    /// The signature does not verify.
    BadSignature,
    /// A packet could not be encrypted.
    Seal,
    /// A packet failed authentication (or could not be decrypted).
    Open,
    /// The operating system random number generator failed.
    Random {
        reason: String,
    },
    Decode(DecodeError),
    Encode(EncodeError),
}

impl CryptoError {
    pub(crate) fn unsupported(what: impl Into<String>) -> Self {
        Self::Unsupported { what: what.into() }
    }

    pub(crate) fn invalid_host_key(reason: impl Into<String>) -> Self {
        Self::InvalidHostKey { reason: reason.into() }
    }

    pub(crate) fn invalid_signature(reason: impl Into<String>) -> Self {
        Self::InvalidSignature { reason: reason.into() }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported { what } => write!(f, "unsupported: {what}"),
            Self::InvalidPublicKey { reason } => write!(f, "invalid ephemeral public key: {reason}"),
            Self::NonContributory => f.write_str("the key agreement gave the all-zero shared secret"),
            Self::InvalidHostKey { reason } => write!(f, "invalid host key: {reason}"),
            Self::InvalidUserKey { reason } => write!(f, "invalid user key: {reason}"),
            Self::Sign { reason } => write!(f, "signing failed: {reason}"),
            Self::InvalidSignature { reason } => write!(f, "invalid signature: {reason}"),
            Self::BadSignature => f.write_str("the signature does not verify"),
            Self::Seal => f.write_str("cannot encrypt the packet"),
            Self::Open => f.write_str("packet authentication failed"),
            Self::Random { reason } => write!(f, "random number generator failure: {reason}"),
            Self::Decode(e) => e.fmt(f),
            Self::Encode(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for CryptoError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for CryptoError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

/// Result of a crypto operation.
pub type CryptoResult<T> = Result<T, CryptoError>;
