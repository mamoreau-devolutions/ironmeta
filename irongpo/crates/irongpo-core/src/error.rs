use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// What was read is not what it should be. Nothing of it was used.
    Malformed { what: &'static str, reason: String },
    /// A value cannot be written so that it is read back as it is.
    NotWritable { what: &'static str, reason: String },
}

impl Error {
    pub(crate) fn malformed(what: &'static str, reason: impl Into<String>) -> Self {
        Self::Malformed {
            what,
            reason: reason.into(),
        }
    }

    pub(crate) fn not_writable(what: &'static str, reason: impl Into<String>) -> Self {
        Self::NotWritable {
            what,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { what, reason } => write!(f, "malformed {what}: {reason}"),
            Self::NotWritable { what, reason } => write!(f, "cannot write {what}: {reason}"),
        }
    }
}

impl std::error::Error for Error {}
