#![doc = include_str!("../README.md")]

mod association;
mod bind;
mod config;
pub mod epm;
mod error;
mod security;

pub use association::{Association, Call, MAX_STUB_SIZE, PresentationContext, Received};
pub use bind::{BindStep, Binder};
pub use config::{AuthPackage, BindConfig, Credentials};
pub use error::{ConnectorError, ConnectorResult};
pub use security::{KdcClient, ProtectedPdu, SecurityProvider, SecurityToken, SspiProvider};
pub use {ironmsrpc_ndr as ndr, ironmsrpc_pdu as pdu, sspi};

#[cfg(test)]
mod tests;
