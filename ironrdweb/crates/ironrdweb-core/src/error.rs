use core::fmt;

use url::Url;

pub type Result<T> = core::result::Result<T, Error>;

/// Why a feed or one of its files cannot be had.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// It is not XML, or XML that no feed needs: a DTD, entities, or too much of it.
    Xml {
        reason: String,
    },
    /// Something breaks its format.
    Malformed {
        what: &'static str,
        reason: String,
    },
    /// It is longer than this side reads.
    TooLarge {
        what: &'static str,
        max: usize,
    },
    /// Not a URL, or not one of HTTPS.
    InvalidUrl {
        reason: String,
    },
    /// The URL is one of HTTP, and [`Options::allow_http`](crate::Options::allow_http) is not set.
    NotEncrypted {
        url: Url,
    },
    /// A link or a redirect leads to another host than that of the feed. The credentials and the cookies are not for it:
    /// see [`OtherHosts`](crate::OtherHosts). Where a redirect of the feed itself is to be followed, make a new client
    /// with this URL, once the user agrees to log in there.
    OtherHost {
        url: Url,
    },
    TooManyRedirects,
    /// The server refused the credentials (401).
    Unauthorized,
    /// The server asks to log in again after it gave its cookie.
    LoginLoop,
    /// The server answered with a page for a browser, most likely one to log in with a form or somewhere else.
    WebPage {
        url: Url,
    },
    /// There is no such feed or file (404).
    NotFound {
        url: Url,
    },
    Status {
        status: u16,
        url: Url,
    },
    /// Only `.rdp` files are for downloading: others could be programs.
    UnsafeFile {
        extension: String,
    },
}

impl Error {
    pub(crate) fn malformed(what: &'static str, reason: impl Into<String>) -> Self {
        Self::Malformed {
            what,
            reason: reason.into(),
        }
    }

    pub(crate) fn xml(reason: impl fmt::Display) -> Self {
        Self::Xml {
            reason: reason.to_string(),
        }
    }
}

/// Without the query: it may hold a token.
struct Shown<'a>(&'a Url);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.0.origin().ascii_serialization(), self.0.path())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml { reason } => write!(f, "the feed cannot be read as XML: {reason}"),
            Self::Malformed { what, reason } => write!(f, "malformed {what}: {reason}"),
            Self::TooLarge { what, max } => write!(f, "{what} is longer than {max} bytes"),
            Self::InvalidUrl { reason } => write!(f, "invalid URL: {reason}"),
            Self::NotEncrypted { url } => write!(f, "{} is not HTTPS", Shown(url)),
            Self::OtherHost { url } => write!(f, "{} is on another host than the feed", Shown(url)),
            Self::TooManyRedirects => f.write_str("too many redirects"),
            Self::Unauthorized => f.write_str("the server refused the credentials"),
            Self::LoginLoop => f.write_str("the server asks to log in again after the login"),
            Self::WebPage { url } => write!(f, "{} is a page for a browser, not a feed", Shown(url)),
            Self::NotFound { url } => write!(f, "there is no {}", Shown(url)),
            Self::Status { status, url } => write!(f, "{} answered with the status {status}", Shown(url)),
            Self::UnsafeFile { extension } => write!(f, "a file `{extension}` is not downloaded, only .rdp files are"),
        }
    }
}

impl core::error::Error for Error {}
