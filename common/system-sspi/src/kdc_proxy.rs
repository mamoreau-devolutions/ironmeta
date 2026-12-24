use core::fmt;

use windows_sys::Win32::Security::Authentication::Identity::{
    KDC_PROXY_SETTINGS_FLAGS_FORCEPROXY, KDC_PROXY_SETTINGS_V1, SECPKG_CRED_ATTR_KDC_PROXY_SETTINGS,
    SecPkgCredentials_KdcProxySettingsW, SetCredentialsAttributesW,
};
use windows_sys::Win32::Security::Credentials::SecHandle;

use crate::Error;
use crate::buffer::to_u32;
use crate::context::check;

/// The lengths of Windows have 16 bits: this leaves room for the header, in units of UTF-16.
const MAX_NAME: usize = 32_000;

const HEADER: u16 = 16;
const _: () = assert!(size_of::<SecPkgCredentials_KdcProxySettingsW>() == HEADER as usize);

/// A KDC proxy (MS-KKDCP), which Windows asks for the Kerberos tickets of a login instead of a KDC.
///
/// The machine must trust its certificate. Windows remembers for a while, and for the whole machine, which proxy it reached
/// a realm through, and asks that one instead of another given meanwhile.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KdcProxy {
    /// `host:port:path`, as Windows takes it.
    name: String,
    /// The path may have a token in it.
    path: usize,
}

impl KdcProxy {
    /// From its URL, such as `https://gateway.example.com/KdcProxy`.
    ///
    /// Windows takes a host, a port and a path, so a URL without a path, with a user, a query or a fragment, or of an IPv6
    /// address is an error, as is one that is not `https://`.
    pub fn from_url(url: &str) -> Result<Self, Error> {
        const SCHEME: &str = "https://";
        let rest = match url.split_at_checked(SCHEME.len()) {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case(SCHEME) => rest,
            _ => return Err(Error::KdcProxy("its URL is not https://")),
        };
        if rest.contains(['?', '#', '@', '[', '\\']) || rest.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return Err(Error::KdcProxy(
                "Windows takes only the host, the port and the path of its URL, and no IPv6 address",
            ));
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let path = path.trim_start_matches('/');
        // Windows has a default of its own, which is not that of such a URL.
        if path.is_empty() {
            return Err(Error::KdcProxy("its URL has no path, such as /KdcProxy"));
        }
        let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
        let port: u16 = port.parse().map_err(|_| Error::KdcProxy("its URL has no valid port"))?;
        if host.is_empty() {
            return Err(Error::KdcProxy("its URL has no host"));
        }
        let mut name = format!("{host}:{port}:");
        let start = name.len();
        name.push_str(path);
        if name.len() > MAX_NAME {
            return Err(Error::KdcProxy("its URL is too long"));
        }
        Ok(Self { name, path: start })
    }

    /// Has Windows ask the proxy for the tickets of these credentials.
    pub(crate) fn set(&self, credentials: &SecHandle) -> Result<(), Error> {
        let name: Vec<u16> = self.name.encode_utf16().collect();
        let length = u16::try_from(name.len() * 2).map_err(|_| Error::TooLarge)?;
        let version = KDC_PROXY_SETTINGS_V1.to_ne_bytes();
        // Without this flag, Windows only does what it does without a proxy.
        let flags = KDC_PROXY_SETTINGS_FLAGS_FORCEPROXY.to_ne_bytes();
        // `SecPkgCredentials_KdcProxySettingsW`, without a client certificate. The name follows it.
        let mut settings = Vec::with_capacity(usize::from(HEADER) + name.len() * 2);
        settings.extend(version);
        settings.extend(flags);
        settings.extend([HEADER, length, 0, 0].into_iter().flat_map(u16::to_ne_bytes));
        settings.extend(name.into_iter().flat_map(u16::to_ne_bytes));
        // In units of the alignment that the structure needs.
        let aligned: Vec<u32> = settings
            .chunks(4)
            .map(|chunk| {
                let mut word = [0; 4];
                word[..chunk.len()].copy_from_slice(chunk);
                u32::from_ne_bytes(word)
            })
            .collect();
        // SAFETY: the handle came from AcquireCredentialsHandleW, and the buffer has the structure of this attribute, with its
        // offsets inside of the length. Windows copies it.
        let status = unsafe {
            SetCredentialsAttributesW(
                credentials,
                SECPKG_CRED_ATTR_KDC_PROXY_SETTINGS,
                aligned.as_ptr().cast(),
                to_u32(settings.len())?,
            )
        };
        check("SetCredentialsAttributesW", status)
    }
}

impl fmt::Debug for KdcProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KdcProxy")
            .field(&self.name.get(..self.path).unwrap_or_default().trim_end_matches(':'))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_proxies() {
        for (url, name) in [
            ("https://gw.example.com/KdcProxy", "gw.example.com:443:KdcProxy"),
            (
                "HTTPS://gw.example.com:7171/jet/KdcProxy/a.b-c_d",
                "gw.example.com:7171:jet/KdcProxy/a.b-c_d",
            ),
            ("https://192.0.2.1/KdcProxy/", "192.0.2.1:443:KdcProxy/"),
        ] {
            assert_eq!(KdcProxy::from_url(url).unwrap().name, name);
        }
        let shown = format!(
            "{:?}",
            KdcProxy::from_url("https://gw.example.com/jet/KdcProxy/token").unwrap()
        );
        assert_eq!(shown, r#"KdcProxy("gw.example.com:443")"#);
    }

    #[test]
    fn what_windows_cannot_ask_is_an_error() {
        let long = format!("https://gw.example.com/{}", "a".repeat(MAX_NAME));
        for (url, expected) in [
            ("http://gw.example.com/KdcProxy", "not https"),
            ("tcp://dc.example.com:88", "not https"),
            ("gw", "not https"),
            ("https://gw.example.com", "no path"),
            ("https://gw.example.com/", "no path"),
            ("https:///KdcProxy", "no host"),
            ("https://gw.example.com:/KdcProxy", "port"),
            ("https://gw.example.com:99999/KdcProxy", "port"),
            ("https://gw.example.com/KdcProxy?token=1", "only the host"),
            ("https://user@gw.example.com/KdcProxy", "only the host"),
            ("https://[2001:db8::1]/KdcProxy", "only the host"),
            (long.as_str(), "too long"),
        ] {
            let error = KdcProxy::from_url(url).unwrap_err().to_string();
            assert!(error.contains(expected), "{url}: {error}");
        }
    }
}
