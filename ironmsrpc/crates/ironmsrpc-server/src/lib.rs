#![doc = include_str!("../README.md")]

mod connection;
pub mod dcom;
#[cfg(feature = "tokio")]
mod driver;
pub mod epm;
mod error;
mod security;
mod service;

pub use connection::{ConnectionConfig, Event, IncomingCall, ServerConnection};
#[cfg(feature = "tokio")]
pub use driver::Server;
pub use error::{ServerError, ServerResult};
pub use security::{Authenticator, KerberosService, ServerSecurityProvider, SspiAcceptor, SspiAuthenticator, User};
pub use service::{CallInfo, Service, Services};
