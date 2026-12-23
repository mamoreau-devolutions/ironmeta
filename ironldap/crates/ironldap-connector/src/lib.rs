#![doc = include_str!("../README.md")]

pub mod acceptor;
mod bind;
mod buffer;
mod config;
mod error;
mod network;
mod policy;
mod relay;
mod root_dse;
mod sasl;
mod sspi_auth;
mod start_tls;
#[cfg(windows)]
mod system_sspi;

pub use bind::{Bind, BindStep, Bound, EXTERNAL, GSS_SPNEGO, GSSAPI, SICILY_NTLM};
pub use buffer::ReceiveBuffer;
pub use config::{
    Credentials, SaslMechanism, SaslOptions, SecurityLayer, SspiBackend, SspiPackage, tls_server_end_point,
};
pub use error::{ConnectorError, ConnectorResult};
pub use network::{AsyncNetworkClient, LocalBoxFuture};
pub use policy::{LINKED_ATTRIBUTES, Operation, Policy};
pub use relay::{
    DEFAULT_MAX_MESSAGE_LEN, Direction, MessageFilter, Output, Relay, RelayOptions, StartTlsMode, Verdict,
    request_refusal, response_to, result_mut,
};
pub use root_dse::RootDse;
pub use sasl::{DEFAULT_MAX_BUFFER, SASL_HEADER_LEN, SaslLayer, sasl_buffer_len};
pub use sspi;
pub use sspi_auth::KdcClient;
pub use start_tls::{check_start_tls_response, start_tls_request};

/// The logon session that the calling thread runs in, where threads can impersonate other users; `None` elsewhere. A
/// connection of [`Credentials::current_user`] must not go from one to another.
pub fn current_logon() -> ConnectorResult<Option<u64>> {
    #[cfg(windows)]
    let logon = Some(system_sspi::current_logon()?);
    #[cfg(not(windows))]
    let logon = None;
    Ok(logon)
}
