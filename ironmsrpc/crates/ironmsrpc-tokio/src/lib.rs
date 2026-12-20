#![doc = include_str!("../README.md")]

mod client;
pub mod dcom;
pub mod epm;
mod error;
pub mod http;
mod transport;

pub use client::{RpcClient, sspi_binder};
pub use error::{Error, Result};
#[cfg(feature = "smb")]
pub use ironsmb_tokio as smb;
#[cfg(feature = "smb")]
pub use transport::{PipeReader, PipeTransport, PipeWriter};
pub use transport::{
    StreamReader, StreamTransport, StreamWriter, TcpTransport, Transport, TransportReader, TransportWriter,
};
pub use {ironmsrpc_connector as connector, ironmsrpc_dcom as dcom_pdu, ironmsrpc_ndr as ndr, ironmsrpc_pdu as pdu};
