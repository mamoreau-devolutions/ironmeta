#![doc = include_str!("../README.md")]

#[cfg(target_arch = "wasm32")]
mod context;
#[cfg(target_arch = "wasm32")]
mod dcom;
#[cfg(target_arch = "wasm32")]
mod hyperv;
#[cfg(target_arch = "wasm32")]
mod schema;
#[cfg_attr(
    not(any(target_arch = "wasm32", test)),
    expect(dead_code, reason = "used by the DCOM session, which only builds for WebAssembly")
)]
mod values;
#[cfg(target_arch = "wasm32")]
mod web;

#[cfg(target_arch = "wasm32")]
pub use dcom::{
    DcomConnectOptions, WmiDcomBackupRestore, WmiDcomEvents, WmiDcomPendingCall, WmiDcomRefresher, WmiDcomSession,
};
#[cfg(target_arch = "wasm32")]
pub use hyperv::WmiHyperV;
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

/// The host and port of `url`, to name it in an error: the rest of a gateway's URL has a token.
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.rsplit_once('@').map_or(authority, |(_, host)| host)
}

/// What the browser says about `url`, which it may repeat, with only the host of it.
#[cfg_attr(
    not(any(target_arch = "wasm32", test)),
    expect(dead_code, reason = "used by the sessions, which only build for WebAssembly")
)]
fn without_token(message: &impl core::fmt::Display, url: &str) -> String {
    let host = host_of(url);
    let mut message = message.to_string().replace(url, host);
    // The browser may write the scheme and the host in another way.
    if let Some((_, target)) = url.split_once(host).filter(|(_, target)| target.len() > 1) {
        message = message.replace(target, "/...");
    }
    message
}

/// Checks that a KDC URL can be used from a browser: only a KDC proxy (`https://` or `http://`, such as the
/// gateway's `https://gateway/jet/KdcProxy/{token}`), never `tcp://` or `udp://`.
pub fn check_kdc_url(url: &str) -> Result<(), String> {
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase());
    match scheme.as_deref() {
        Some("https" | "http") => Ok(()),
        _ => Err(format!(
            "a browser reaches the KDC only through a KDC proxy (https://...), not {}",
            host_of(url)
        )),
    }
}

/// Checks a gateway WebSocket URL: `wss://` (or `ws://`) and a `/jet/fwd/tcp/` or `/jet/fwd/tls/` route.
/// Returns whether the gateway does TLS to the server (`/jet/fwd/tls`).
pub fn gateway_route(url: &str) -> Result<bool, String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("wss://") || lower.starts_with("ws://")) {
        return Err(format!("not a WebSocket URL: that of {}", host_of(url)));
    }
    if lower.contains("/jet/fwd/tls/") {
        Ok(true)
    } else if lower.contains("/jet/fwd/tcp/") {
        Ok(false)
    } else {
        Err(format!(
            "not a /jet/fwd/tcp or /jet/fwd/tls route: the URL of {}",
            host_of(url)
        ))
    }
}

/// Parses a `tls-server-end-point` hash given in hexadecimal (such as a token's `cert_thumb256`; colons and
/// spaces are ignored): 32, 48 or 64 bytes, for SHA-256, SHA-384 or SHA-512.
pub fn end_point_hash(hex: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = hex
        .bytes()
        .filter(|b| !matches!(b, b':' | b' ' | b'-'))
        .map(|b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("not a hexadecimal hash: {hex}")),
        })
        .collect::<Result<_, _>>()?;
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|pair| pair.iter().fold(0, |acc, d| acc << 4 | d))
        .collect();
    if !digits.len().is_multiple_of(2) || ![32, 48, 64].contains(&bytes.len()) {
        return Err(format!("a tls-server-end-point hash has 32, 48 or 64 bytes: {hex}"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_name_only_the_host() {
        let url = "https://user:made-up@gw:7171/jet/KdcProxy/made-up-token?token=made-up-too";
        for error in [
            check_kdc_url("tcp://gw:7171/made-up-token").unwrap_err(),
            check_kdc_url("gw:7171/jet/KdcProxy/made-up-token").unwrap_err(),
            gateway_route(url).unwrap_err(),
            gateway_route("wss://gw:7171/jet/rdp?token=made-up-token").unwrap_err(),
            without_token(&format!("Failed to parse URL from {url}"), url),
            without_token(
                &"cannot fetch https://GW:7171/jet/KdcProxy/made-up-token",
                "https://gw:7171/jet/KdcProxy/made-up-token",
            ),
        ] {
            assert!(error.to_lowercase().contains("gw:7171"), "{error}");
            assert!(!error.contains("made-up"), "{error}");
        }
        assert_eq!(without_token(&"Failed to fetch", url), "Failed to fetch");
        assert_eq!(without_token(&"a/b", "https://gw/"), "a/b");
    }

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
        let hash = end_point_hash(&"0A".repeat(32)).unwrap();
        assert_eq!(hash, vec![0x0A; 32]);
        assert_eq!(end_point_hash(&"ab:".repeat(48)).unwrap(), vec![0xAB; 48]);
        assert!(end_point_hash("abcd").is_err());
        assert!(end_point_hash(&"zz".repeat(32)).is_err());
    }
}
