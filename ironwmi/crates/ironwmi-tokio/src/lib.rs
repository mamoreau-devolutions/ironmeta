#![doc = include_str!("../README.md")]

mod client;
mod error;

pub use client::{EventSubscription, PendingCall, QueryResults, WmiClient};
pub use error::{Error, Result};
pub use ironmsrpc_tokio::connector::Credentials;
pub use ironmsrpc_tokio::dcom::DcomClient;
pub use ironwmi_pdu::{ContextValue, WbemContext};
pub use {ironwmi_connector as connector, ironwmi_pdu as pdu, ironwmi_wmio as wmio};
