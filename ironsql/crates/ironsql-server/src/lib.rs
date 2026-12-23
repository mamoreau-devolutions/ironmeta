#![doc = include_str!("../README.md")]

pub mod acceptor;
mod close;
mod error;
mod framing;
mod mars;
pub mod request;
pub mod response;
mod server;
#[cfg(feature = "sspi")]
mod sspi_auth;

pub use acceptor::{
    AcceptorConfig, AuthMethod, Authenticator, ClientIdentity, LoginCredentials, LoginDecision, LoginInfo,
    LoginRequest, NegotiatedEncryption, ServerAcceptor, ServerEncryption,
};
pub use close::close;
pub use error::{Error, Result};
pub use ironsql_pdu as pdu;
pub use ironsql_tls::server::ServerTlsConfig;
pub use request::{BulkLoad, Request};
pub use response::{Reply, ResponseWriter, Scope, message_with};
pub use server::{
    Handler, Prepared, Procedure, Query, QuerySource, Server, ServerConfig, ServerHandle, Session, serve_stream,
};
#[cfg(feature = "sspi")]
pub use sspi_auth::{KerberosService, LoginAuthenticator};
