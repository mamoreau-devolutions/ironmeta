#![doc = include_str!("../README.md")]

pub mod acceptor;
mod bind;
mod buffer;
mod config;
mod error;
mod limits;
mod logon;
mod negotiation;
mod network;
mod policy;
mod relay;
mod root_dse;
mod sasl;
mod sspi_auth;
mod start_tls;

pub use bind::{Bind, BindStep, Bound, EXTERNAL, GSS_SPNEGO, GSSAPI, SICILY_NTLM};
pub use buffer::ReceiveBuffer;
pub use config::{
    Credentials, SaslMechanism, SaslOptions, SecurityLayer, SspiBackend, SspiPackage, tls_server_end_point,
};
pub use error::{ConnectorError, ConnectorResult};
pub use limits::{LimitExceeded, ResultLimits, ResultTally};
pub use logon::CurrentLogon;
pub use negotiation::Negotiation;
pub use network::{AsyncNetworkClient, LocalBoxFuture};
pub use policy::{LINKED_ATTRIBUTES, Operation, Policy, normalize_dn};
pub use relay::{
    DEFAULT_MAX_MESSAGE_LEN, Direction, MessageFilter, Output, Relay, RelayOptions, StartTlsMode, Verdict,
    request_refusal, response_to, result_mut,
};
pub use root_dse::RootDse;
pub use sasl::{DEFAULT_MAX_BUFFER, SASL_HEADER_LEN, SaslLayer, sasl_buffer_len};
pub use sspi;
pub use sspi_auth::KdcClient;
pub use start_tls::{check_start_tls_response, start_tls_request};
