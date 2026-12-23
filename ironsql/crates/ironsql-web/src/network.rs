//! sspi-rs's network requests from the browser: Kerberos only through a KDC proxy ([MS-KKDCP]), with `fetch`.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

use ironsql_async::connector::config::without_path;
use ironsql_async::connector::sspi::generator::NetworkRequest;
use ironsql_async::connector::sspi::{self, NetworkProtocol};
use ironsql_async::{AsyncNetworkClient, LocalBoxFuture};

/// The largest KDC proxy reply accepted; Kerberos replies are a few kilobytes.
const MAX_REPLY: usize = 1024 * 1024;

fn error(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message.into())
}

/// Posts `KDC-PROXY-MESSAGE`s to a KDC proxy (`https://gateway/jet/KdcProxy/{token}`) with `fetch`; refuses
/// `tcp://` and `udp://` KDCs, which a browser cannot reach.
#[derive(Debug, Clone, Copy, Default)]
pub struct FetchNetworkClient;

impl AsyncNetworkClient for FetchNetworkClient {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(async move {
            match request.protocol {
                NetworkProtocol::Http | NetworkProtocol::Https => {}
                other => {
                    return Err(error(format!(
                        "{other:?} KDC URLs cannot be reached from a browser: use a KDC proxy (https://.../KdcProxy)"
                    )));
                }
            }
            let proxy = without_path(request.url.as_str());
            tracing::debug!(url = %proxy, len = request.data.len(), "KDC proxy request");
            let body = js_sys::Uint8Array::from(request.data.as_slice());
            let response = gloo_net::http::Request::post(request.url.as_str())
                .header("Content-Type", "application/kerberos")
                .body(body)
                // Not the browser's reason, which quotes the URL.
                .map_err(|_| error(format!("KDC proxy {proxy}: the browser does not accept the URL")))?
                .send()
                .await
                .map_err(|e| error(format!("KDC proxy {proxy}: {e}")))?;
            if !response.ok() {
                return Err(error(format!(
                    "KDC proxy {proxy} answered {} {}",
                    response.status(),
                    response.status_text()
                )));
            }
            let reply = response
                .binary()
                .await
                .map_err(|e| error(format!("KDC proxy reply: {e}")))?;
            if reply.len() > MAX_REPLY {
                return Err(error("the KDC proxy reply is too large"));
            }
            Ok(reply)
        })
    }
}
