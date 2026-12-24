use core::fmt;
use std::io;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A request that cannot be made, or an accepted login whose server did not prove itself.
    Radius(ironradius_core::Error),
    /// The configuration has no servers, or no server of this number.
    NoServer,
    /// The TLS settings cannot be used.
    Tls(io::Error),
    /// No server answered. For each one that was tried, its name and what is known of the reason.
    NoAnswer { attempts: Vec<(String, String)> },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Radius(error) => error.fmt(f),
            Self::NoServer => f.write_str("there is no such RADIUS server in the configuration"),
            Self::Tls(error) => write!(f, "TLS settings: {error}"),
            Self::NoAnswer { attempts } => {
                f.write_str("no RADIUS server answered")?;
                for (index, (server, reason)) in attempts.iter().enumerate() {
                    write!(f, "{}{server}: {reason}", if index == 0 { ": " } else { "; " })?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Radius(error) => Some(error),
            Self::Tls(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ironradius_core::Error> for Error {
    fn from(error: ironradius_core::Error) -> Self {
        Self::Radius(error)
    }
}
