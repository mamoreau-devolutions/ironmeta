#![doc = include_str!("../README.md")]

mod client;
pub mod dcom;
pub mod epm;
mod error;
pub mod http;
pub mod jmux;
#[cfg(feature = "smb")]
pub mod np;

pub use client::{AsyncRpcClient, AsyncStreamingCall, AsyncStreamingResponse, read_pdu};
pub use error::{Error, Result};
pub use {ironmsrpc_connector as connector, ironmsrpc_dcom as dcom_pdu, ironmsrpc_ndr as ndr, ironmsrpc_pdu as pdu};
