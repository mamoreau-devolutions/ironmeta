//! HTTP authentication to an RPC over HTTP proxy ([MS-RPCH] 1.5, [MS-NTHT]): NTLM, Negotiate (SPNEGO or
//! Kerberos) or Basic, for both sides.
//!
//! NTLM and Negotiate authenticate the HTTP connection, not a request. The client runs the token exchange on
//! echo requests ([MS-RPCH] 2.1.2.1.5: `RPC_IN_DATA` or `RPC_OUT_DATA` with a 4-byte body), each
//! answered by `401` with the proxy's next token until the proxy answers the echo response, then sends the
//! channel's request on the same connection, which is authenticated. Basic goes in the `Authorization` header of
//! every request ([`ProxyOptions::authorization`](crate::http::ProxyOptions)).

use std::sync::Arc;

use ironmsrpc_connector::sspi::network_client::NetworkClient;
use ironmsrpc_connector::{
    AuthPackage, ConnectorResult, Credentials, SecurityProvider, SecurityUse, security_provider,
};
use ironmsrpc_pdu::AuthType;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{Error, Result};

/// The longest HTTP header the client and the proxy read.
const MAX_HEAD: usize = 16 * 1024;

/// Makes the client's security context of one HTTP connection to the proxy (each channel has its own), bound to
/// the connection's `SEC_CHANNEL_BINDINGS` when it is TLS.
pub type ProxyAuthFactory = dyn Fn(Option<&[u8]>) -> ConnectorResult<Box<dyn SecurityProvider>> + Send + Sync;

/// The `SEC_CHANNEL_BINDINGS` of a TLS connection whose server certificate is `certificate` (DER):
/// `tls-server-end-point` (RFC 5929), the certificate hashed with the hash of its signature algorithm, or
/// SHA-256 when that is MD5 or SHA-1 or unknown.
pub fn tls_server_end_point(certificate: &[u8]) -> Vec<u8> {
    use picky::hash::HashAlgorithm;
    use picky::signature::SignatureAlgorithm;

    let signature = picky::x509::Cert::from_der(certificate)
        .ok()
        .and_then(|cert| SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm()).ok());
    let hash = match signature.map(|signature| signature.hash_algorithm()) {
        None | Some(HashAlgorithm::MD5 | HashAlgorithm::SHA1) => HashAlgorithm::SHA2_256,
        Some(hash) => hash,
    };
    ironmsrpc_connector::tls_server_end_point_bindings(&hash.digest(certificate))
}

/// NTLM or Negotiate authentication of the client to the RPC proxy.
#[derive(Clone)]
pub struct ProxyAuth {
    scheme: String,
    make: Arc<ProxyAuthFactory>,
}

impl core::fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl ProxyAuth {
    /// Authentication with the `scheme` of the `Authorization` header (`NTLM` or `Negotiate`), with a new context
    /// from `make` for each connection. Its contexts are not bound to TLS connections: see [`bound`](Self::bound).
    pub fn new(
        scheme: impl Into<String>,
        make: impl Fn() -> ConnectorResult<Box<dyn SecurityProvider>> + Send + Sync + 'static,
    ) -> Self {
        Self::bound(scheme, move |_| make())
    }

    /// Authentication with contexts from `make`, which binds them to the `SEC_CHANNEL_BINDINGS` it is given (the
    /// TLS connection's, see [`SspiProvider::with_channel_bindings`](ironmsrpc_connector::SspiProvider::with_channel_bindings)).
    pub fn bound(
        scheme: impl Into<String>,
        make: impl Fn(Option<&[u8]>) -> ConnectorResult<Box<dyn SecurityProvider>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            scheme: scheme.into(),
            make: Arc::new(make),
        }
    }

    /// Authentication with sspi-rs contexts from `make`: the scheme follows their package (`NTLM` for NTLM,
    /// `Negotiate` for SPNEGO and Kerberos). Their target is the proxy's SPN, `HTTP/proxy`, and they are made
    /// [`for_http`](ironmsrpc_connector::SspiProvider::for_http).
    pub fn sspi(
        package: AuthType,
        make: impl Fn() -> ConnectorResult<Box<dyn SecurityProvider>> + Send + Sync + 'static,
    ) -> Self {
        let scheme = if package == AuthType::WINNT {
            "NTLM"
        } else {
            "Negotiate"
        };
        Self::new(scheme, make)
    }

    /// Authentication with `credentials` (NTLM, Kerberos or SPNEGO, after their package) to the proxy's SPN
    /// (`HTTP/proxy.example.com`), the KDC reached through `network` (such as
    /// [`default_network_client`](crate::default_network_client)), with the library of [`Credentials::backend`]. The current
    /// user is that of the calling thread, for every connection.
    pub fn with_credentials(
        credentials: Credentials,
        spn: impl Into<String>,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> Self {
        let scheme = if credentials.package == AuthPackage::Ntlm {
            "NTLM"
        } else {
            "Negotiate"
        };
        let spn = spn.into();
        let credentials = credentials.with_current_logon();
        Self::bound(scheme, move |bindings| {
            let usage = SecurityUse::Http {
                channel_bindings: bindings.map(<[u8]>::to_vec),
            };
            security_provider(&credentials, &spn, Arc::clone(&network), usage)
        })
    }

    /// The scheme of the `Authorization` header.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Authenticates the connection `stream` with echo requests built by `echo` (the request line and headers,
    /// to which the `Authorization` header and the blank line are added), bound to the connection's
    /// `SEC_CHANNEL_BINDINGS` if it has some.
    pub(crate) async fn authenticate<S>(
        &self,
        stream: &mut S,
        bindings: Option<&[u8]>,
        echo: impl Fn(&str) -> Vec<u8>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut provider = (self.make)(bindings)?;
        let mut server_token: Option<Vec<u8>> = None;
        // Bounds the exchange: NTLM takes two legs, SPNEGO a few more.
        for _ in 0..8 {
            let (back, step) = tokio::task::spawn_blocking(move || {
                let step = provider.step(server_token.as_deref());
                (provider, step)
            })
            .await
            .map_err(|e| Error::protocol(format!("the security context task failed: {e}")))?;
            provider = back;
            let step = step?;
            let authorization = format!("{} {}", self.scheme, base64::encode(&step.token));
            stream.write_all(&echo(&authorization)).await?;
            stream.flush().await?;
            let head = HttpHead::read(stream).await?;
            head.skip_body(stream).await?;
            tracing::debug!(
                status = head.status,
                complete = step.complete,
                schemes = ?head.values("WWW-Authenticate").map(|v| v.split(' ').next().unwrap_or_default()).collect::<Vec<_>>(),
                "RPC proxy authentication leg"
            );
            let token = head.challenge(&self.scheme)?;
            match head.status {
                401 => {
                    let Some(token) = token else {
                        return Err(Error::protocol(format!(
                            "the RPC proxy refused the {} authentication",
                            self.scheme
                        )));
                    };
                    server_token = Some(token);
                }
                200 => {
                    // The last token of a mutual authentication (Kerberos), if the context wants it: it proves who the
                    // proxy is.
                    let mut complete = step.complete;
                    if let Some(token) = token
                        && !complete
                    {
                        let last = tokio::task::spawn_blocking(move || provider.step(Some(&token)))
                            .await
                            .map_err(|e| Error::protocol(format!("the security context task failed: {e}")))??;
                        complete = last.complete;
                    }
                    if !complete {
                        return Err(Error::protocol("the RPC proxy did not complete the authentication"));
                    }
                    return Ok(());
                }
                status => {
                    return Err(Error::protocol(format!(
                        "the RPC proxy answered the echo request with {status}"
                    )));
                }
            }
        }
        Err(Error::protocol("the proxy authentication does not complete"))
    }
}

/// One step of the proxy's side of an authentication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpAuthStep {
    /// The token for the client, in the `WWW-Authenticate` header; may be empty.
    pub token: Vec<u8>,
    /// The connection is authenticated.
    pub complete: bool,
    /// The authenticated user, once complete.
    pub user: Option<String>,
    /// Once complete, with channel bindings ([`HttpAcceptor::bind_channel`]): whether the client bound its
    /// authentication to the channel (`None`: the context cannot tell). A client bound to another channel fails
    /// the step instead.
    pub channel_bound: Option<bool>,
}

/// The proxy's side of the authentication of one connection.
pub trait HttpAcceptor: Send {
    /// Runs a step with the client's token.
    fn accept(&mut self, token: &[u8]) -> Result<HttpAuthStep>;

    /// Gives the context the connection's `SEC_CHANNEL_BINDINGS` before the first step, to check the client's
    /// channel binding against. Returns whether it can; by default it cannot.
    fn bind_channel(&mut self, sec_channel_bindings: &[u8]) -> bool {
        let _ = sec_channel_bindings;
        false
    }
}

/// What an RPC proxy requires of its clients' channel binding (Extended Protection for Authentication), on a
/// TLS endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChannelBinding {
    /// Not checked.
    #[default]
    None,
    /// A client that sends a binding must be bound to this channel; one that sends none is let in (IIS
    /// "Accept").
    WhenSupported,
    /// The client must be bound to this channel (IIS "Require"). Contexts that cannot tell whether a client
    /// sent a binding (sspi-rs Kerberos) are held to `WhenSupported`.
    Required,
}

/// Authenticates the clients of an RPC proxy ([`RpcProxyChannels`](crate::http::RpcProxyChannels)).
pub trait HttpAuthenticator: Send + Sync {
    /// The schemes offered in the `WWW-Authenticate` headers of a `401`, such as `Negotiate` and `NTLM`.
    fn schemes(&self) -> Vec<String>;

    /// A context for `scheme` (as the client spelled it), or `None` if it is not offered.
    fn acceptor(&self, scheme: &str) -> Option<Box<dyn HttpAcceptor>>;
}

/// The status line and headers of an HTTP request or response.
#[derive(Debug, Clone)]
pub(crate) struct HttpHead {
    /// The request line or the status line.
    pub first_line: String,
    /// The status code of a response (0 for a request).
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl HttpHead {
    /// Reads a head, byte by byte so that nothing past it is consumed.
    pub(crate) async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Self> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > MAX_HEAD {
                return Err(Error::protocol("HTTP header too long"));
            }
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        let mut lines = head.split("\r\n");
        let first_line = lines.next().unwrap_or_default().to_owned();
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect();
        let status = if first_line.starts_with("HTTP/") {
            first_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::protocol(format!("a malformed HTTP status line: {first_line}")))?
        } else {
            0
        };
        Ok(Self {
            first_line,
            status,
            headers,
        })
    }

    /// The values of a header, in order.
    pub(crate) fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn content_length(&self) -> Result<u64> {
        match self.values("Content-Length").next() {
            Some(value) => value
                .parse()
                .map_err(|_| Error::protocol(format!("a malformed Content-Length: {value}"))),
            None => Ok(0),
        }
    }

    /// Reads and drops the body (bounded: echo and authentication messages are short).
    pub(crate) async fn skip_body<R: AsyncRead + Unpin>(&self, stream: &mut R) -> Result<()> {
        let len = self.content_length()?;
        if len > MAX_HEAD as u64 {
            return Err(Error::protocol("an HTTP body too long for an authentication leg"));
        }
        let mut body = vec![0; usize::try_from(len).unwrap_or(0)];
        stream.read_exact(&mut body).await?;
        Ok(())
    }

    /// The token of `scheme` in a `WWW-Authenticate` header.
    fn challenge(&self, scheme: &str) -> Result<Option<Vec<u8>>> {
        scheme_token(self.values("WWW-Authenticate"), scheme)
    }

    /// The scheme and token of the `Authorization` header.
    pub(crate) fn authorization(&self) -> Result<Option<(String, Vec<u8>)>> {
        let Some(value) = self.values("Authorization").next() else {
            return Ok(None);
        };
        let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
        let token = base64::decode(token.trim()).ok_or_else(|| Error::protocol("a malformed Authorization token"))?;
        Ok(Some((scheme.to_owned(), token)))
    }
}

fn scheme_token<'a>(values: impl Iterator<Item = &'a str>, scheme: &str) -> Result<Option<Vec<u8>>> {
    for value in values {
        let (name, token) = value.split_once(' ').unwrap_or((value, ""));
        if name.eq_ignore_ascii_case(scheme) {
            let token = token.trim();
            if token.is_empty() {
                return Ok(None);
            }
            return base64::decode(token)
                .map(Some)
                .ok_or_else(|| Error::protocol("a malformed WWW-Authenticate token"));
        }
    }
    Ok(None)
}

/// Base64 (RFC 4648, with padding) for the HTTP authentication headers.
pub(crate) mod base64 {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(crate) fn encode(data: &[u8]) -> String {
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3F) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
        let text = text.trim_end_matches('=').as_bytes();
        let mut out = Vec::with_capacity(text.len() * 3 / 4);
        let mut acc = 0u32;
        let mut bits = 0;
        for &c in text {
            let v = ALPHABET.iter().position(|&a| a == c)?;
            acc = (acc << 6) | u32::try_from(v).ok()?;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use ironmsrpc_connector::{AuthPackage, Credentials, KdcClient};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{ProxyAuth, base64};

    /// A proxy that lets the client in before it proved who it is, as one that cannot would.
    #[tokio::test]
    async fn a_proxy_that_does_not_complete_the_authentication() {
        let credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!").with_package(AuthPackage::Ntlm);
        let auth = ProxyAuth::with_credentials(credentials, "HTTP/proxy.example.com", Arc::new(KdcClient));
        let (mut client, mut proxy) = tokio::io::duplex(8192);
        let answer = async {
            let mut byte = [0];
            proxy.read_exact(&mut byte).await.unwrap();
            let response = b"HTTP/1.1 200 Success\r\nContent-Length: 0\r\n\r\n";
            proxy.write_all(response).await.unwrap();
        };
        let request = |authorization: &str| authorization.as_bytes().to_vec();
        let (result, ()) = tokio::join!(auth.authenticate(&mut client, None, request), answer);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("did not complete the authentication"), "{error}");
    }

    #[test]
    fn base64_round_trips() {
        for (data, text) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"user:pass", "dXNlcjpwYXNz"),
        ] {
            assert_eq!(base64::encode(data), text);
            assert_eq!(base64::decode(text).unwrap(), data);
        }
        assert!(base64::decode("a*b").is_none());
    }
}
