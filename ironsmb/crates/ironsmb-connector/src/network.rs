//! Asynchronous network requests for sspi-rs (Kerberos to a KDC or a KDC proxy), so that authentication can run
//! without blocking a thread: on an async runtime, or in a browser with `fetch`.

use core::future::Future;
use core::pin::Pin;

use sspi::NetworkRequest;
use sspi::network_client::NetworkClient;

/// A future that borrows, and need not be `Send` (browser futures are not).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Sends sspi-rs's network requests (Kerberos to the KDC, or to a KDC proxy) asynchronously: an HTTP client in a
/// runtime, `fetch` in a browser.
pub trait AsyncNetworkClient {
    /// The reply to `request`.
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>>;
}

/// An [`AsyncNetworkClient`] for authentications that never reach a KDC (NTLM): every request fails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNetwork;

impl AsyncNetworkClient for NoNetwork {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        let error = sspi::Error::new(
            sspi::ErrorKind::NoAuthenticatingAuthority,
            format!("no network client to reach {}", request.url),
        );
        Box::pin(core::future::ready(Err(error)))
    }
}

/// A blocking [`NetworkClient`] seen as an [`AsyncNetworkClient`] whose futures are ready at once.
pub(crate) struct Blocking<'a>(pub(crate) &'a (dyn NetworkClient + Send + Sync));

impl AsyncNetworkClient for Blocking<'_> {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(core::future::ready(self.0.send(request)))
    }
}

/// Polls `future` once: the output of a future made only of ready futures (a [`Blocking`] network client).
pub(crate) fn now<F: Future>(future: F) -> Option<F::Output> {
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        core::task::Poll::Ready(output) => Some(output),
        core::task::Poll::Pending => None,
    }
}
