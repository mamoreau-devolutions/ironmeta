//! sspi-rs's network requests from the browser: Kerberos only through a KDC proxy ([MS-KKDCP]), with `fetch`.

use ironsmb_connector::sspi::{self, NetworkProtocol, NetworkRequest};
use ironsmb_connector::{AsyncNetworkClient, LocalBoxFuture, url_host};

/// The largest KDC proxy reply accepted; Kerberos replies are a few kilobytes.
const MAX_REPLY: usize = 1024 * 1024;

fn error(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message.into())
}

/// The text of an error, with only the host of `url`: a browser may name the whole URL, and that of a gateway has a token.
pub(crate) fn without_url(error: impl core::fmt::Display, url: &str) -> String {
    let text = error.to_string();
    if url.is_empty() {
        return text;
    }
    text.replace(url, url_host(url))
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
            let url = request.url.as_str();
            let host = url_host(url);
            tracing::debug!(host, len = request.data.len(), "KDC proxy request");
            let body = js_sys::Uint8Array::from(request.data.as_slice());
            let response = gloo_net::http::Request::post(url)
                .header("Content-Type", "application/kerberos")
                .body(body)
                .map_err(|e| error(format!("KDC proxy request: {}", without_url(e, url))))?
                .send()
                .await
                .map_err(|e| error(format!("KDC proxy {host}: {}", without_url(e, url))))?;
            if !response.ok() {
                return Err(error(format!(
                    "KDC proxy {host} answered {} {}",
                    response.status(),
                    response.status_text()
                )));
            }
            let reply = response
                .binary()
                .await
                .map_err(|e| error(format!("KDC proxy reply: {}", without_url(e, url))))?;
            if reply.len() > MAX_REPLY {
                return Err(error("the KDC proxy reply is too large"));
            }
            Ok(reply)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_do_not_name_the_url() {
        let url = "https://gateway/jet/KdcProxy/the-token";
        let error = format!("TypeError: Failed to parse URL from {url}");
        assert_eq!(without_url(error, url), "TypeError: Failed to parse URL from gateway");
        assert_eq!(
            without_url("TypeError: Failed to fetch", url),
            "TypeError: Failed to fetch"
        );
        assert_eq!(without_url("empty", ""), "empty");
    }
}
