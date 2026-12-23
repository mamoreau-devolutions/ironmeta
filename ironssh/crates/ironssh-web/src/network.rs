//! sspi-rs's network requests from the browser: Kerberos only through a KDC proxy ([MS-KKDCP]), with `fetch`.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp

use ironssh_connector::sspi::{self, NetworkProtocol, NetworkRequest};
use ironssh_connector::{AsyncNetworkClient, LocalBoxFuture};

/// The largest KDC proxy reply accepted; Kerberos replies are a few kilobytes.
const MAX_REPLY: usize = 1024 * 1024;

fn error(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message.into())
}

/// The text of a browser's `error` about `url`, which may quote it, in full or as the browser reads it: only its scheme, host
/// and port are left, for the rest may hold the gateway's token.
pub(crate) fn without_token(error: impl core::fmt::Display, url: &str) -> String {
    let origin = ironssh_connector::url_origin(url);
    let error = error.to_string().replace(url, &origin);
    error
        .split_inclusive(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '<' | '>' | '(' | ')'))
        .map(|word| {
            let end = word
                .trim_end_matches(|c: char| c.is_whitespace() || c.is_ascii_punctuation())
                .len();
            let (text, rest) = word.split_at(end);
            if text.contains("://") {
                format!("{}{rest}", ironssh_connector::url_origin(text))
            } else {
                word.to_owned()
            }
        })
        .collect()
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
            // Without the path, which holds the gateway's token.
            let url = request.url.as_str();
            let origin = ironssh_connector::url_origin(url);
            let body = js_sys::Uint8Array::from(request.data.as_slice());
            let response = gloo_net::http::Request::post(url)
                .header("Content-Type", "application/kerberos")
                .body(body)
                .map_err(|e| error(format!("KDC proxy request: {}", without_token(e, url))))?
                .send()
                .await
                .map_err(|e| error(format!("KDC proxy {origin}: {}", without_token(e, url))))?;
            if !response.ok() {
                return Err(error(format!(
                    "KDC proxy {origin} answered {} {}",
                    response.status(),
                    response.status_text()
                )));
            }
            let reply = response
                .binary()
                .await
                .map_err(|e| error(format!("KDC proxy reply: {}", without_token(e, url))))?;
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

    /// Browsers quote the URL in the errors of `fetch` and of a WebSocket, some as they were given it, some as they read it.
    #[test]
    fn errors_of_the_browser_hide_the_token() {
        const URL: &str = "https://user:s3cr3t@gateway.test:7171/jet/KdcProxy/s3cr3t-token?key=s3cr3t";

        for (error, shown) in [
            (
                format!("Failed to parse URL from {URL}"),
                "from https://gateway.test:7171",
            ),
            (
                format!("The URL '{URL}' is invalid."),
                "The URL 'https://gateway.test:7171' is invalid.",
            ),
            (
                "(wss://gateway.test/jet/fwd/tcp/1?token=s3cr3t#x), refused".to_owned(),
                "(wss://gateway.test), refused",
            ),
            ("Failed to fetch".to_owned(), "Failed to fetch"),
        ] {
            let error = without_token(error, URL);
            assert!(!error.contains("s3cr3t"), "{error}");
            assert!(error.contains(shown), "{error}");
        }
    }
}
