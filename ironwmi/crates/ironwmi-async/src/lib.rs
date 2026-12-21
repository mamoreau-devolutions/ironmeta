#![doc = include_str!("../README.md")]

mod client;
mod error;

pub use client::{EventSubscription, PendingCall, QueryResults, WmiClient};
pub use error::{Error, Result};
pub use ironmsrpc_async::dcom::{Connect, DcomClient, JmuxConnect, MakeBinder};
pub use {ironmsrpc_async, ironwmi_connector as connector, ironwmi_pdu as pdu, ironwmi_wmio as wmio};
