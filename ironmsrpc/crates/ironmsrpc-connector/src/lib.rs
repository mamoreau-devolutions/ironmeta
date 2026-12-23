#![doc = include_str!("../README.md")]

use core::future::Future;

mod association;
mod bind;
mod config;
pub mod epm;
mod error;
mod security;
#[cfg(windows)]
mod system;

pub use association::{Association, Call, MAX_STUB_SIZE, PresentationContext, Received, RequestStream};
pub use bind::{BindStep, Binder};
pub use config::{AuthPackage, BindConfig, Credentials, CurrentLogon, SspiBackend, url_host};
pub use error::{ConnectorError, ConnectorResult};
pub use security::{
    AsyncNetworkClient, KERBEROS_MIC_SIZE, KdcClient, LocalBoxFuture, ProtectedPdu, SecurityProvider, SecurityToken,
    SecurityUse, SspiProvider, security_provider, tls_server_end_point_bindings,
};
pub use {ironmsrpc_ndr as ndr, ironmsrpc_pdu as pdu, sspi};

#[cfg(test)]
mod tests;

/// Polls `future` once: its output if it is ready. The synchronous entry points run their asynchronous
/// counterparts with network clients whose futures are always ready.
pub(crate) fn now<F: Future>(future: F) -> Option<F::Output> {
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        core::task::Poll::Ready(output) => Some(output),
        core::task::Poll::Pending => None,
    }
}
