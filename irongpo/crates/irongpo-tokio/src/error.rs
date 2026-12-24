use std::{fmt, io};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The directory.
    Ldap(ironldap_tokio::Error),
    /// SYSVOL.
    Smb(ironsmb_tokio::Error),
    /// Something that was read is not what it should be.
    Format(irongpo_core::Error),
    /// The folder of a backup.
    Io(io::Error),
    /// The directory has no such object, or does not show it to this account.
    NotFound(String),
    /// The domain controller cannot be used: what it said about itself is not enough, or it has no SYSVOL.
    Controller(String),
    /// The files of the policy cannot be read, for this reason.
    NoFiles(String),
    /// A policy with more files, or larger ones, than are read.
    TooLarge(String),
    /// Somebody else changed this object since the plan was made: make another one.
    Changed(String),
    /// It is not done without more, for this reason.
    Refused(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ldap(e) => write!(f, "directory: {e}"),
            Self::Smb(e) => write!(f, "SYSVOL: {e}"),
            Self::Format(e) => e.fmt(f),
            Self::Io(e) => write!(f, "backup folder: {e}"),
            Self::NotFound(what) => write!(f, "the directory has no {what}"),
            Self::Controller(reason) => write!(f, "domain controller: {reason}"),
            Self::NoFiles(reason) => write!(f, "the files of the policy cannot be read: {reason}"),
            Self::TooLarge(what) => write!(f, "too large: {what}"),
            Self::Changed(dn) => write!(f, "{dn} was changed by somebody else"),
            Self::Refused(reason) => write!(f, "refused: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ldap(e) => Some(e),
            Self::Smb(e) => Some(e),
            Self::Format(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ironldap_tokio::Error> for Error {
    fn from(e: ironldap_tokio::Error) -> Self {
        Self::Ldap(e)
    }
}

impl From<ironsmb_tokio::Error> for Error {
    fn from(e: ironsmb_tokio::Error) -> Self {
        Self::Smb(e)
    }
}

impl From<irongpo_core::Error> for Error {
    fn from(e: irongpo_core::Error) -> Self {
        Self::Format(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
