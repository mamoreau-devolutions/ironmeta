#![doc = include_str!("../README.md")]

mod bind;
mod config;
mod error;
mod root_dse;
mod sasl;
mod sspi_auth;
mod start_tls;
#[cfg(windows)]
mod system_sspi;

pub use bind::{Bind, BindStep, Bound, EXTERNAL, GSS_SPNEGO, GSSAPI, SICILY_NTLM};
pub use config::{
    Credentials, SaslMechanism, SaslOptions, SecurityLayer, SspiBackend, SspiPackage, tls_server_end_point,
};
pub use error::{ConnectorError, ConnectorResult};
pub use root_dse::RootDse;
pub use sasl::{DEFAULT_MAX_BUFFER, SASL_HEADER_LEN, SaslLayer, sasl_buffer_len};
pub use sspi;
pub use sspi_auth::KdcClient;
pub use start_tls::{check_start_tls_response, start_tls_request};
