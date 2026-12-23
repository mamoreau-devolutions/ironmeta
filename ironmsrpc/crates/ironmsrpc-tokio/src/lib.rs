#![doc = include_str!("../README.md")]

mod client;
pub mod dcom;
pub mod epm;
mod error;
mod flow;
pub mod http;
mod http_auth;
mod http_proxy;
mod http_server;
#[cfg(feature = "kdc-proxy")]
pub mod kdc_proxy;
#[cfg(feature = "smb")]
mod np;
mod pending;
mod transport;

pub use client::{RpcClient, StreamingCall, StreamingResponse, default_network_client, sspi_binder, sspi_binder_with};
pub use error::{Error, MAX_ENTRIES, Result, check_entries};
#[cfg(feature = "smb")]
pub use ironsmb_tokio as smb;
#[cfg(feature = "smb")]
pub use np::smb_credentials;
pub use transport::{
    ByteStream, Connecting, Connector, SessionKey, StreamReader, StreamTransport, StreamWriter, TcpConnector,
    TcpTransport, Transport, TransportReader, TransportWriter,
};
#[cfg(feature = "smb")]
pub use transport::{PipeReader, PipeTransport, PipeWriter};
pub use {ironmsrpc_connector as connector, ironmsrpc_dcom as dcom_pdu, ironmsrpc_ndr as ndr, ironmsrpc_pdu as pdu};
