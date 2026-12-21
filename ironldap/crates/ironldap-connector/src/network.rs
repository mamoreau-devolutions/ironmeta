//! sspi-rs's network requests (Kerberos to the KDC, or to a KDC proxy), sent asynchronously.

use core::future::Future;
use core::pin::Pin;

use sspi::NetworkRequest;
use sspi::network_client::NetworkClient;

/// A future that borrows, and need not be `Send` (browser futures are not).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Sends sspi-rs's network requests without blocking a thread: an HTTP client on a runtime, `fetch` in a
/// browser. [`Bind::start_async`](crate::Bind::start_async) and
/// [`Bind::handle_response_async`](crate::Bind::handle_response_async) use it.
pub trait AsyncNetworkClient {
    /// The reply to `request`.
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>>;
}

/// A blocking [`NetworkClient`] as an [`AsyncNetworkClient`] whose futures are ready at once.
pub(crate) struct Blocking<'a>(pub(crate) &'a dyn NetworkClient);

impl AsyncNetworkClient for Blocking<'_> {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(core::future::ready(self.0.send(request)))
    }
}

/// The output of a future that is ready at its first poll (one whose network requests are blocking); `None`
/// if it is not.
pub(crate) fn now<F: Future>(future: F) -> Option<F::Output> {
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        core::task::Poll::Ready(output) => Some(output),
        core::task::Poll::Pending => None,
    }
}
