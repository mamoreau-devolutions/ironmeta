#![doc = include_str!("../README.md")]

#[cfg(target_arch = "wasm32")]
mod dcom;
#[cfg_attr(
    not(any(target_arch = "wasm32", test)),
    expect(dead_code, reason = "used by the DCOM session, which only builds for WebAssembly")
)]
mod values;
#[cfg(target_arch = "wasm32")]
mod web;

#[cfg(target_arch = "wasm32")]
pub use dcom::{DcomConnectOptions, WmiDcomEvents, WmiDcomSession};
#[cfg(target_arch = "wasm32")]
pub use web::{ConnectOptions, WinRmEvents, WinRmSession};

use ironwmi_winrm::AuthPackage;

/// The authentication package named `name` (`negotiate`, `kerberos` or `ntlm`, case ignored).
pub fn auth_package(name: &str) -> Option<AuthPackage> {
    match name.to_ascii_lowercase().as_str() {
        "negotiate" => Some(AuthPackage::Negotiate),
        "kerberos" => Some(AuthPackage::Kerberos),
        "ntlm" => Some(AuthPackage::Ntlm),
        _ => None,
    }
}

/// Checks that a KDC URL can be used from a browser: only a KDC proxy (`https://` or `http://`, such as the
/// gateway's `https://gateway/jet/KdcProxy/{token}`), never `tcp://` or `udp://`.
pub fn check_kdc_url(url: &str) -> Result<(), String> {
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    match scheme.as_deref() {
        Some("https" | "http") => Ok(()),
        _ => Err(format!(
            "a browser reaches the KDC only through a KDC proxy (https://...), not {url}"
        )),
    }
}

/// Checks a gateway WebSocket URL: `wss://` (or `ws://`) and a `/jet/fwd/tcp/` or `/jet/fwd/tls/` route.
/// Returns whether the gateway does TLS to the server (`/jet/fwd/tls`).
pub fn gateway_route(url: &str) -> Result<bool, String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("wss://") || lower.starts_with("ws://")) {
        return Err(format!("not a WebSocket URL: {url}"));
    }
    if lower.contains("/jet/fwd/tls/") {
        Ok(true)
    } else if lower.contains("/jet/fwd/tcp/") {
        Ok(false)
    } else {
        Err(format!("not a /jet/fwd/tcp or /jet/fwd/tls route: {url}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        assert_eq!(auth_package("Kerberos"), Some(AuthPackage::Kerberos));
        assert!(auth_package("basic").is_none());
        assert!(check_kdc_url("https://gw/jet/KdcProxy/t").is_ok());
        assert!(check_kdc_url("tcp://dc:88").is_err());
        assert!(check_kdc_url("dc:88").is_err());
        assert_eq!(gateway_route("wss://gw/jet/fwd/tls/1?token=t"), Ok(true));
        assert_eq!(gateway_route("wss://gw/jet/fwd/tcp/1?token=t"), Ok(false));
        assert!(gateway_route("https://gw/jet/fwd/tcp/1").is_err());
        assert!(gateway_route("wss://gw/jet/rdp").is_err());
    }
}
