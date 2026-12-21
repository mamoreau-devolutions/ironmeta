#![doc = include_str!("../README.md")]

mod error;
mod framing;
mod relay;
mod terminate;

pub use error::{Error, Result};
pub use ironsql_connector::relay::{
    Content, DEFAULT_MAX_MESSAGE_LEN, Direction, ForwardAll, Message, MessageFilter, Output, Relay, RelayOptions,
    Verdict, decode_request, decode_tokens,
};
pub use ironsql_connector::statement::{Decision, Statement, StatementFilter, Via, procedure_name, statements};
pub use ironsql_server::{
    AcceptorConfig, AuthMethod, ClientIdentity, KerberosService, LoginAuthenticator, LoginCredentials, LoginDecision,
    LoginRequest, ServerEncryption, ServerTlsConfig,
};
pub use relay::{relay, relay_streams};
pub use terminate::{Authenticator, CredentialsFor, TerminateConfig, terminate, terminate_streams};
pub use {ironsql_connector as connector, ironsql_pdu as pdu};
