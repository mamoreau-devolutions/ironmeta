//! sspi-rs's network requests from the browser: Kerberos only through a KDC proxy ([MS-KKDCP]), with `fetch`.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

use ironldap_connector::sspi::network_client::NetworkClient;
use ironldap_connector::sspi::{self, NetworkProtocol, NetworkRequest};
use ironldap_connector::{AsyncNetworkClient, LocalBoxFuture};

/// The largest KDC proxy reply accepted; Kerberos replies are a few kilobytes.
const MAX_REPLY: usize = 1024 * 1024;

fn error(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message.into())
}

/// Why `fetch` failed. Only the kind of error when its text may quote the URL, as that of a gateway has a token.
fn reason(error: &gloo_net::Error) -> String {
    match error {
        gloo_net::Error::JsError(error) if error.message.contains('/') => error.name.clone(),
        error => error.to_string(),
    }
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
            // Not the path: a gateway's holds a token.
            let proxy = request.url.host_str().unwrap_or_default();
            tracing::debug!(proxy, len = request.data.len(), "KDC proxy request");
            let body = js_sys::Uint8Array::from(request.data.as_slice());
            let response = gloo_net::http::Request::post(request.url.as_str())
                .header("Content-Type", "application/kerberos")
                .body(body)
                .map_err(|e| error(format!("KDC proxy {proxy}: {}", reason(&e))))?
                .send()
                .await
                .map_err(|e| error(format!("KDC proxy {proxy}: {}", reason(&e))))?;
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
                .map_err(|e| error(format!("KDC proxy {proxy}, reply: {}", reason(&e))))?;
            if reply.len() > MAX_REPLY {
                return Err(error("the KDC proxy reply is too large"));
            }
            Ok(reply)
        })
    }
}

/// The blocking client the bind holds: never used, since the browser binds asynchronously.
#[derive(Debug)]
pub(crate) struct NoBlockingNetwork;

impl NetworkClient for NoBlockingNetwork {
    fn send(&self, _request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        Err(error(
            "the browser reaches the KDC only asynchronously, through a KDC proxy",
        ))
    }
}
