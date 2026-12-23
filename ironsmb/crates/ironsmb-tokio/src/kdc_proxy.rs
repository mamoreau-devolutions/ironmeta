//! Kerberos through a KDC proxy ([MS-KKDCP]): `https://` (and `http://`) KDC URLs.
//!
//! sspi-rs wraps each Kerberos message in a `KDC-PROXY-MESSAGE` and asks its network client to POST it to the
//! proxy. It calls the client synchronously, from the blocking thread that runs the authentication step, so
//! [`KdcNetworkClient`] makes the request on the Tokio runtime and waits for it there. As an
//! [`AsyncNetworkClient`] (for `ironsmb-async` on Tokio) it awaits the request instead. `tcp://` and `udp://` URLs
//! go to the connector's blocking [`KdcClient`].
//!
//! The proxy's certificate is checked against the system's trusted roots and an optional extra CA; TLS is
//! rustls with the aws-lc-rs provider.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

use core::fmt;
use std::io;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use ironsmb_connector::sspi::network_client::NetworkClient;
use ironsmb_connector::sspi::{self, ErrorKind, NetworkProtocol, NetworkRequest};
use ironsmb_connector::{AsyncNetworkClient, KdcClient, LocalBoxFuture, url_host};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::runtime::Handle;

/// How KDC proxy requests are made.
#[derive(Clone)]
#[non_exhaustive]
pub struct KdcProxyOptions {
    /// An extra trusted certificate (DER, or PEM with one or more certificates) for `https://` proxies, on top
    /// of the system's roots.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, not the system's roots.
    pub exclude_system_roots: bool,
    /// Longest one exchange with the proxy may take, connection and TLS handshake included.
    pub timeout: Duration,
    /// Largest HTTP response accepted, headers included. Kerberos replies are a few kilobytes.
    pub max_response: usize,
}

impl Default for KdcProxyOptions {
    fn default() -> Self {
        Self {
            ca_certificate: None,
            exclude_system_roots: false,
            timeout: Duration::from_secs(15),
            max_response: 1024 * 1024,
        }
    }
}

impl fmt::Debug for KdcProxyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KdcProxyOptions")
            .field("ca_certificate", &self.ca_certificate.as_ref().map(Vec::len))
            .field("exclude_system_roots", &self.exclude_system_roots)
            .field("timeout", &self.timeout)
            .field("max_response", &self.max_response)
            .finish()
    }
}

impl KdcProxyOptions {
    /// Trusts only the extra certificate, not the system's roots.
    #[must_use]
    pub fn with_exclude_system_roots(mut self, exclude: bool) -> Self {
        self.exclude_system_roots = exclude;
        self
    }

    /// Trusts `certificate` (DER or PEM) besides the system's roots.
    #[must_use]
    pub fn with_ca_certificate(mut self, certificate: impl Into<Vec<u8>>) -> Self {
        self.ca_certificate = Some(certificate.into());
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_response(mut self, max_response: usize) -> Self {
        self.max_response = max_response;
        self
    }
}

/// The [`NetworkClient`] given to sspi-rs: KDC proxy URLs over HTTP(S) on the Tokio runtime, `tcp://` and
/// `udp://` URLs straight to the KDC.
#[derive(Debug, Clone)]
pub struct KdcNetworkClient {
    /// The runtime of the requests; none when created outside one, and KDC proxy URLs then fail.
    runtime: Option<Handle>,
    options: Arc<KdcProxyOptions>,
}

impl KdcNetworkClient {
    /// A client making its requests on the current Tokio runtime.
    pub fn new(options: KdcProxyOptions) -> Self {
        Self {
            runtime: Handle::try_current().ok(),
            options: Arc::new(options),
        }
    }

    /// A client making its requests on `runtime`.
    pub fn with_runtime(runtime: Handle, options: KdcProxyOptions) -> Self {
        Self {
            runtime: Some(runtime),
            options: Arc::new(options),
        }
    }
}

fn kdc_error(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(ErrorKind::NoAuthenticatingAuthority, message.into())
}

/// Names the proxy, but not the path of its URL: that of a gateway has a token.
fn proxy_error(request: &NetworkRequest, error: &io::Error) -> sspi::Error {
    kdc_error(format!("KDC proxy {}: {error}", url_host(request.url.as_str())))
}

impl KdcNetworkClient {
    /// The POST of a request to a KDC proxy.
    fn post(&self, request: &NetworkRequest) -> sspi::Result<Post> {
        let url = &request.url;
        let host = url
            .host_str()
            .ok_or_else(|| kdc_error("KDC proxy URL without a host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| kdc_error("KDC proxy URL without a port"))?;
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        Ok(Post {
            tls: request.protocol == NetworkProtocol::Https,
            host,
            port,
            target,
            body: request.data.clone(),
            options: Arc::clone(&self.options),
        })
    }
}

/// On a runtime: KDC proxy requests are awaited, direct KDC requests run on a blocking thread.
impl AsyncNetworkClient for KdcNetworkClient {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(async move {
            if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
                let request = request.clone();
                return tokio::task::spawn_blocking(move || KdcClient.send(&request))
                    .await
                    .map_err(|e| kdc_error(format!("the KDC request task failed: {e}")))?;
            }
            let post = self.post(request)?;
            tokio::time::timeout(self.options.timeout, post.send())
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "KDC proxy timed out")))
                .map_err(|e| proxy_error(request, &e))
        })
    }
}

impl NetworkClient for KdcNetworkClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
            return KdcClient.send(request);
        }
        let runtime = self
            .runtime
            .clone()
            .ok_or_else(|| kdc_error("a KDC proxy needs a Tokio runtime: create the client on one"))?;
        let post = self.post(request)?;
        let timeout = self.options.timeout;
        let (tx, rx) = mpsc::channel();
        runtime.spawn(async move {
            let result = tokio::time::timeout(timeout, post.send())
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "KDC proxy timed out")));
            let _ = tx.send(result);
        });
        // On the blocking thread of the authentication step: never on a runtime worker.
        rx.recv()
            .map_err(|_| kdc_error("the KDC proxy request was dropped"))?
            .map_err(|e| proxy_error(request, &e))
    }
}

/// An HTTP POST of a Kerberos message to a KDC proxy.
pub(crate) struct Post {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Path and query.
    pub(crate) target: String,
    pub(crate) body: Vec<u8>,
    pub(crate) tls: bool,
    pub(crate) options: Arc<KdcProxyOptions>,
}

impl Post {
    pub(crate) async fn send(self) -> io::Result<Vec<u8>> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        tcp.set_nodelay(true)?;
        self.send_over(tcp).await
    }

    async fn send_over(self, tcp: TcpStream) -> io::Result<Vec<u8>> {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\
             User-Agent: ironsmb\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.target,
            self.port,
            self.body.len()
        )
        .into_bytes();
        request.extend_from_slice(&self.body);
        let max = self.options.max_response;
        if self.tls {
            let mut stream = tls::connect(tcp, &self.host, &self.options).await?;
            exchange(&mut stream, &request, max).await
        } else {
            let mut tcp = tcp;
            exchange(&mut tcp, &request, max).await
        }
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
    max: usize,
) -> io::Result<Vec<u8>> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut response = HttpResponse::new(max);
    let mut buf = [0u8; 8192];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            // Servers that close without a TLS close_notify, after a body read to its end.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        if let Some(body) = response.feed(&buf[..n], n == 0)? {
            return Ok(body);
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// An HTTP/1.1 response, parsed as it arrives.
#[derive(Debug)]
pub(crate) struct HttpResponse {
    data: Vec<u8>,
    max: usize,
    /// Offset of the body, once the headers are read.
    body_start: Option<usize>,
    content_length: Option<usize>,
    chunked: bool,
}

impl HttpResponse {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            data: Vec::new(),
            max,
            body_start: None,
            content_length: None,
            chunked: false,
        }
    }

    /// Adds received bytes (`eof` at the end of the stream); returns the body once complete.
    pub(crate) fn feed(&mut self, bytes: &[u8], eof: bool) -> io::Result<Option<Vec<u8>>> {
        self.data.extend_from_slice(bytes);
        if self.data.len() > self.max {
            return Err(invalid("KDC proxy response too large"));
        }
        let body_start = match self.body_start {
            Some(start) => start,
            None => {
                let Some(end) = self.data.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return if eof {
                        Err(invalid("connection closed in the headers"))
                    } else {
                        Ok(None)
                    };
                };
                self.parse_headers(end)?;
                self.body_start = Some(end + 4);
                end + 4
            }
        };
        let body = self.data.get(body_start..).unwrap_or_default();
        if self.chunked {
            return match decode_chunked(body)? {
                Some(body) => Ok(Some(body)),
                None if eof => Err(invalid("connection closed in a chunked body")),
                None => Ok(None),
            };
        }
        match self.content_length {
            Some(len) => match body.get(..len) {
                Some(body) => Ok(Some(body.to_vec())),
                None if eof => Err(invalid("connection closed before the end of the body")),
                None => Ok(None),
            },
            None if eof => Ok(Some(body.to_vec())),
            None => Ok(None),
        }
    }

    fn parse_headers(&mut self, end: usize) -> io::Result<()> {
        let head = self.data.get(..end).unwrap_or_default();
        let head = core::str::from_utf8(head).map_err(|_| invalid("headers are not text"))?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| invalid("malformed status line"))?;
        if status != 200 {
            return Err(io::Error::other(format!("HTTP status {status_line}")));
        }
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                self.content_length = Some(value.parse().map_err(|_| invalid("bad Content-Length"))?);
            } else if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
                self.chunked = true;
            }
        }
        Ok(())
    }
}

/// Decodes a chunked body; `None` until its last chunk has arrived.
fn decode_chunked(mut data: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_text = data.get(..line_end).unwrap_or_default();
        let size_text = core::str::from_utf8(size_text).map_err(|_| invalid("bad chunk size"))?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid("bad chunk size"))?;
        let chunk_start = line_end + 2;
        if size == 0 {
            return Ok(Some(body));
        }
        let chunk_end = chunk_start.checked_add(size).ok_or_else(|| invalid("bad chunk size"))?;
        let Some(chunk) = data.get(chunk_start..chunk_end) else {
            return Ok(None);
        };
        body.extend_from_slice(chunk);
        let Some(rest) = data.get(chunk_end + 2..) else {
            return Ok(None);
        };
        data = rest;
    }
}

/// TLS to the proxy: rustls with the aws-lc-rs provider.
pub(crate) mod tls {
    use std::io;
    use std::sync::Arc;

    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::net::TcpStream;

    pub(crate) type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

    pub(crate) async fn connect(tcp: TcpStream, host: &str, options: &super::KdcProxyOptions) -> io::Result<TlsStream> {
        let config = client_config(options.ca_certificate.as_deref(), options.exclude_system_roots)?;
        let name = ServerName::try_from(host.to_owned()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
    }

    fn client_config(ca: Option<&[u8]>, exclude_system_roots: bool) -> io::Result<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?;
        let mut roots = RootCertStore::empty();
        if !exclude_system_roots {
            let native = rustls_native_certs::load_native_certs();
            for error in &native.errors {
                tracing::debug!(%error, "failed to load a native root certificate");
            }
            roots.add_parsable_certificates(native.certs);
        }
        if let Some(ca) = ca {
            for cert in parse_certificates(ca)? {
                roots
                    .add(cert)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
        }
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    }

    pub(crate) fn parse_certificates(data: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
        if data.starts_with(b"-----BEGIN") {
            CertificateDer::pem_slice_iter(data)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        } else {
            Ok(vec![CertificateDer::from(data.to_vec())])
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;
    use crate::loopback::tcp_pair;

    /// The longest a test waits for something that must happen.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// Sends a request and serves it with `response`; returns the result, and the request received.
    async fn exchange_once(
        response: &'static [u8],
        options: KdcProxyOptions,
    ) -> (io::Result<Vec<u8>>, tokio::task::JoinHandle<Vec<u8>>) {
        let (client, mut tcp) = tcp_pair(None).await;
        let server = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.ends_with(b"hello") {
                let n = tcp.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            tcp.write_all(response).await.unwrap();
            tcp.shutdown().await.unwrap();
            request
        });
        let post = Post {
            host: String::from("127.0.0.1"),
            port: 80,
            target: String::from("/KdcProxy?realm=x"),
            body: b"hello".to_vec(),
            tls: false,
            options: Arc::new(options),
        };
        let result = tokio::time::timeout(PATIENCE, post.send_over(client))
            .await
            .expect("the request ends");
        (result, server)
    }

    #[tokio::test]
    async fn posts_and_reads_the_body() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: 5\r\n\r\nworld"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nwor\r\n2;x=y\r\nld\r\n0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nworld",
        ] {
            let (result, server) = exchange_once(response, KdcProxyOptions::default()).await;
            assert_eq!(result.unwrap(), b"world");
            let request = String::from_utf8(server.await.unwrap()).unwrap();
            assert!(request.starts_with("POST /KdcProxy?realm=x HTTP/1.1\r\n"), "{request}");
            assert!(request.contains("Content-Type: application/kerberos\r\n"));
            assert!(request.contains("Content-Length: 5\r\n"));
        }
    }

    #[tokio::test]
    async fn rejects_errors_truncation_and_oversized_responses() {
        for (response, max) in [
            (
                &b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..],
                1024,
            ),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 1024),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nwor", 1024),
            (b"garbage", 1024),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld", 20),
        ] {
            let options = KdcProxyOptions::default().with_max_response(max);
            let (result, _server) = exchange_once(response, options).await;
            assert!(result.is_err(), "{}", String::from_utf8_lossy(response));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accepts and never answers.
        let _server = tokio::spawn(async move {
            let mut accepted = Vec::new();
            loop {
                accepted.push(listener.accept().await.unwrap());
            }
        });
        let client = KdcNetworkClient::new(KdcProxyOptions::default().with_timeout(Duration::from_millis(200)));
        let request = NetworkRequest {
            protocol: NetworkProtocol::Http,
            url: format!("http://127.0.0.1:{port}/KdcProxy/the-token?key=the-key")
                .parse()
                .unwrap(),
            data: b"hello".to_vec(),
        };
        let (blocking, same) = (client.clone(), request.clone());
        let error = tokio::task::spawn_blocking(move || NetworkClient::send(&blocking, &same))
            .await
            .unwrap()
            .unwrap_err();
        for error in [error, AsyncNetworkClient::send(&client, &request).await.unwrap_err()] {
            // What a client passes on too, with its sources.
            let error = ironsmb_connector::ConnectorError::from(error);
            let text = format!("{error} {error:?} {:?}", core::error::Error::source(&error));
            assert!(text.contains("timed out") && text.contains("127.0.0.1"), "{text}");
            // The path of a gateway's URL has a token.
            assert!(!text.contains("the-"), "{text}");
        }
    }

    #[test]
    fn needs_a_runtime_for_proxy_urls() {
        let client = KdcNetworkClient::new(KdcProxyOptions::default());
        let request = NetworkRequest {
            protocol: NetworkProtocol::Https,
            url: "https://127.0.0.1/KdcProxy".parse().unwrap(),
            data: Vec::new(),
        };
        assert!(
            NetworkClient::send(&client, &request)
                .unwrap_err()
                .to_string()
                .contains("runtime")
        );
    }

    /// Post-quantum with a proxy that can, classical with one that cannot (P-384 takes a HelloRetryRequest).
    #[cfg(all(feature = "quic", not(target_family = "wasm")))]
    #[tokio::test]
    async fn negotiates_a_post_quantum_group_with_a_fallback() {
        use rustls::NamedGroup;
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

        use crate::test_tls;

        for (provider, expected) in [
            (default_provider(), NamedGroup::X25519MLKEM768),
            (test_tls::only(kx_group::X25519), NamedGroup::X25519),
            (test_tls::only(kx_group::SECP384R1), NamedGroup::secp384r1),
        ] {
            let (config, certificate) = test_tls::server(provider);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let (client, accepted) = tcp_pair(None).await;
            let options = KdcProxyOptions::default()
                .with_ca_certificate(certificate)
                .with_exclude_system_roots(true);
            let handshake =
                async { tokio::try_join!(tls::connect(client, "localhost", &options), acceptor.accept(accepted)) };
            let (stream, _server) = tokio::time::timeout(PATIENCE, handshake)
                .await
                .expect("the handshake ends")
                .unwrap();
            let negotiated = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
            assert_eq!(negotiated.name(), expected);
        }
    }
}
