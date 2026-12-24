//! Reaching the KDC for Kerberos: `tcp://` and `udp://` URLs directly, `http://` and `https://` URLs through a
//! KDC proxy ([MS-KKDCP], `https://server/KdcProxy`).
//!
//! sspi-rs wraps each Kerberos message in a `KDC-PROXY-MESSAGE` and asks the network client to POST it. It calls
//! the client synchronously from the authentication step, which runs on a thread that may wait but belongs to the
//! caller's runtime; so the POST runs on a thread of its own with a small runtime, which works whatever the
//! caller's (a current-thread one included).
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

use std::io;
use std::time::Duration;

use ironmsrpc_tokio::connector::KdcClient;
use ironmsrpc_tokio::connector::sspi::generator::NetworkRequest;
use ironmsrpc_tokio::connector::sspi::network_client::{NetworkClient, NetworkProtocol};
use ironmsrpc_tokio::connector::sspi::{self, ErrorKind};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// How to reach a KDC proxy, when the KDC URL of the credentials is `http://` or `https://`.
#[derive(Clone)]
pub struct KdcProxyConfig {
    /// The certificate (DER or PEM, one or more) that `https://` proxies are trusted through, such as the
    /// enterprise CA that issued the proxy's certificate. System roots are not loaded: without it an
    /// `https://` proxy is refused, unless [`KdcProxyConfig::tls`] is given.
    pub ca_certificate: Option<Vec<u8>>,
    /// Complete TLS settings for `https://` proxies, used instead of `ca_certificate`; over HTTPS the
    /// WinRM connection's settings are used when neither is given. `https://` proxies need the `winrm-tls`
    /// feature.
    #[cfg(feature = "winrm-tls")]
    pub tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    /// The longest one exchange with the proxy may take (15 s by default).
    pub timeout: Duration,
    /// The largest response accepted (1 MiB by default; Kerberos replies take a few kilobytes).
    pub max_response: usize,
}

impl KdcProxyConfig {
    /// The client that reaches the KDC with these settings, for a
    /// [`DcomClient`](crate::DcomClient::with_network_client) built by hand.
    pub fn network_client(&self) -> std::sync::Arc<dyn NetworkClient + Send + Sync> {
        std::sync::Arc::new(KdcNetwork::new(self.clone()))
    }
}

impl core::fmt::Debug for KdcProxyConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KdcProxyConfig")
            .field("ca_certificate", &self.ca_certificate.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .field("max_response", &self.max_response)
            .finish_non_exhaustive()
    }
}

impl Default for KdcProxyConfig {
    fn default() -> Self {
        Self {
            ca_certificate: None,
            #[cfg(feature = "winrm-tls")]
            tls: None,
            timeout: Duration::from_secs(15),
            max_response: 1024 * 1024,
        }
    }
}

/// The network client given to sspi-rs: KDC proxies for `http(s)://`, [`KdcClient`] for the others.
#[derive(Debug)]
pub(crate) struct KdcNetwork {
    config: KdcProxyConfig,
}

impl KdcNetwork {
    pub(crate) fn new(config: KdcProxyConfig) -> Self {
        Self { config }
    }
}

impl NetworkClient for KdcNetwork {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
            return KdcClient.send(request);
        }
        let error = |message: String| sspi::Error::new(ErrorKind::NoAuthenticatingAuthority, message);
        // Only the host is named, in errors and logs: the path of a gateway's URL has a token.
        let host = request.url.host_str().unwrap_or_default();
        let proxy = match request.url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let post = Post::from_request(request).map_err(|e| error(format!("KDC proxy {proxy}: {e}")))?;
        let config = self.config.clone();
        let result = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                    runtime.block_on(async {
                        tokio::time::timeout(config.timeout, post.send(&config))
                            .await
                            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "no response in time")))
                    })
                })
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("the KDC proxy request panicked")))
        });
        tracing::debug!(%proxy, ok = result.is_ok(), "KDC proxy exchange");
        result.map_err(|e| error(format!("KDC proxy {proxy}: {e}")))
    }
}

/// An HTTP POST of a `KDC-PROXY-MESSAGE`. No `Debug`: the target may have a token.
struct Post {
    host: String,
    port: u16,
    /// Path and query.
    target: String,
    body: Vec<u8>,
    tls: bool,
}

impl Post {
    fn from_request(request: &NetworkRequest) -> io::Result<Self> {
        let url = &request.url;
        let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
        let host = url
            .host_str()
            .ok_or_else(|| invalid("no host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = url.port_or_known_default().ok_or_else(|| invalid("no port"))?;
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        Ok(Self {
            host,
            port,
            target,
            body: request.data.clone(),
            tls: request.protocol == NetworkProtocol::Https,
        })
    }

    async fn send(self, config: &KdcProxyConfig) -> io::Result<Vec<u8>> {
        let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port)).await?;
        tcp.set_nodelay(true)?;
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\
             User-Agent: ironwmi\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.target,
            self.port,
            self.body.len()
        )
        .into_bytes();
        request.extend_from_slice(&self.body);
        if !self.tls {
            let mut tcp = tcp;
            return exchange(&mut tcp, &request, config.max_response).await;
        }
        #[cfg(feature = "winrm-tls")]
        {
            let tls = match &config.tls {
                Some(tls) => std::sync::Arc::clone(tls),
                None => tls_config(config.ca_certificate.as_deref())?,
            };
            let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let mut stream = tokio_rustls::TlsConnector::from(tls).connect(name, tcp).await?;
            exchange(&mut stream, &request, config.max_response).await
        }
        #[cfg(not(feature = "winrm-tls"))]
        {
            drop(tcp);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "an https:// KDC proxy needs the winrm-tls feature",
            ))
        }
    }
}

/// Settings trusting `ca` (DER or PEM).
#[cfg(feature = "winrm-tls")]
fn tls_config(ca: Option<&[u8]>) -> io::Result<std::sync::Arc<rustls::ClientConfig>> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    {
        let ca = ca.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an https:// KDC proxy needs a CA certificate to trust",
            )
        })?;
        let certificates: Vec<CertificateDer<'static>> = if ca.starts_with(b"-----BEGIN") {
            CertificateDer::pem_slice_iter(ca)
                .collect::<Result<_, _>>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CA certificate: {e}")))?
        } else {
            vec![CertificateDer::from(ca.to_vec())]
        };
        for certificate in certificates {
            roots
                .add(certificate)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("CA certificate: {e}")))?;
        }
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(config))
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
    max_response: usize,
) -> io::Result<Vec<u8>> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut response = HttpResponse::default();
    let mut buf = [0u8; 8192];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            // Servers that close without a TLS close_notify, after a body read to its end.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        if let Some(body) = response.feed(&buf[..n], n == 0, max_response)? {
            return Ok(body);
        }
    }
}

/// An HTTP/1.1 response, parsed as it arrives.
#[derive(Debug, Default)]
struct HttpResponse {
    data: Vec<u8>,
    /// Offset of the body, once the headers are read.
    body_start: Option<usize>,
    content_length: Option<usize>,
    chunked: bool,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

impl HttpResponse {
    /// Adds received octets (`eof` at the end of the stream); returns the body once complete.
    fn feed(&mut self, bytes: &[u8], eof: bool, max_response: usize) -> io::Result<Option<Vec<u8>>> {
        self.data.extend_from_slice(bytes);
        if self.data.len() > max_response.saturating_add(64 * 1024) {
            return Err(invalid("response too large"));
        }
        if self.body_start.is_none() {
            let Some(end) = self.data.windows(4).position(|w| w == b"\r\n\r\n") else {
                return if eof {
                    Err(invalid("connection closed in the headers"))
                } else {
                    Ok(None)
                };
            };
            self.parse_headers(end, max_response)?;
            self.body_start = Some(end + 4);
        }
        let body = self.data.get(self.body_start.unwrap_or_default()..).unwrap_or_default();
        if body.len() > max_response && !self.chunked {
            return Err(invalid("response too large"));
        }
        if self.chunked {
            return match decode_chunked(body, max_response)? {
                Some(body) => Ok(Some(body)),
                None if eof => Err(invalid("connection closed in a chunked body")),
                None => Ok(None),
            };
        }
        match self.content_length {
            Some(len) if body.len() >= len => Ok(Some(body.get(..len).unwrap_or_default().to_vec())),
            Some(_) if eof => Err(invalid("connection closed before the end of the body")),
            Some(_) => Ok(None),
            None if eof => Ok(Some(body.to_vec())),
            None => Ok(None),
        }
    }

    fn parse_headers(&mut self, end: usize, max_response: usize) -> io::Result<()> {
        let head = core::str::from_utf8(self.data.get(..end).unwrap_or_default())
            .map_err(|_| invalid("headers are not text"))?;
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
                let length = value.parse().map_err(|_| invalid("bad Content-Length"))?;
                if length > max_response {
                    return Err(invalid("response too large"));
                }
                self.content_length = Some(length);
            } else if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked") {
                self.chunked = true;
            }
        }
        Ok(())
    }
}

/// Decodes a chunked body; `None` until its last chunk has arrived.
fn decode_chunked(mut data: &[u8], max_response: usize) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_text =
            core::str::from_utf8(data.get(..line_end).unwrap_or_default()).map_err(|_| invalid("bad chunk size"))?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid("bad chunk size"))?;
        if size > max_response.saturating_sub(body.len()) {
            return Err(invalid("response too large"));
        }
        let chunk_start = line_end + 2;
        if size == 0 {
            return Ok(Some(body));
        }
        let Some(chunk) = data.get(chunk_start..chunk_start + size) else {
            return Ok(None);
        };
        body.extend_from_slice(chunk);
        let Some(rest) = data.get(chunk_start + size + 2..) else {
            return Ok(None);
        };
        data = rest;
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// Serves one request with `response`; returns the port and the request received.
    async fn serve_once(response: &'static [u8]) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") || !request.ends_with(b"hello") {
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
        (port, task)
    }

    fn request(port: u16) -> NetworkRequest {
        NetworkRequest {
            protocol: NetworkProtocol::Http,
            url: format!("http://127.0.0.1:{port}/KdcProxy?realm=x").parse().unwrap(),
            data: b"hello".to_vec(),
        }
    }

    /// The network client blocks, as sspi-rs calls it: from a current-thread runtime too.
    #[tokio::test(flavor = "current_thread")]
    async fn posts_and_reads_the_body() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: 5\r\n\r\nworld"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nwor\r\n2;x=y\r\nld\r\n0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nworld",
        ] {
            let (port, server) = serve_once(response).await;
            let request = request(port);
            let client = KdcNetwork::new(KdcProxyConfig::default());
            let body = tokio::task::spawn_blocking(move || client.send(&request))
                .await
                .unwrap();
            assert_eq!(body.unwrap(), b"world");
            let received = String::from_utf8(server.await.unwrap()).unwrap();
            assert!(
                received.starts_with("POST /KdcProxy?realm=x HTTP/1.1\r\n"),
                "{received}"
            );
            assert!(received.contains("Content-Type: application/kerberos\r\n"));
            assert!(received.contains("Content-Length: 5\r\n"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuses_errors_truncation_and_large_responses() {
        for response in [
            &b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nwor",
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\n",
            b"garbage",
        ] {
            let (port, _server) = serve_once(response).await;
            let request = request(port);
            let client = KdcNetwork::new(KdcProxyConfig {
                max_response: 1000,
                ..KdcProxyConfig::default()
            });
            let result = tokio::task::spawn_blocking(move || client.send(&request))
                .await
                .unwrap();
            assert!(result.is_err(), "{}", String::from_utf8_lossy(response));
        }
    }

    /// The path and the query of a gateway's URL have a token, which errors must not show.
    #[tokio::test(flavor = "multi_thread")]
    async fn errors_name_only_the_host() {
        let (refusing, _server) = serve_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap().port();
        drop(listener);
        for port in [refusing, closed] {
            let request = NetworkRequest {
                url: format!("http://127.0.0.1:{port}/jet/KdcProxy/made-up-token?token=made-up-too")
                    .parse()
                    .unwrap(),
                ..request(port)
            };
            let client = KdcNetwork::new(KdcProxyConfig::default());
            let error = tokio::task::spawn_blocking(move || client.send(&request))
                .await
                .unwrap()
                .unwrap_err();
            #[cfg_attr(not(feature = "winrm"), expect(unused_mut, reason = "for the WinRM client"))]
            let mut text = format!("{error} {error:?}");
            #[cfg(feature = "winrm")]
            {
                // Wrapped as the WinRM client does, too.
                let wrapped = ironwmi_winrm::Error::Http(ironwmi_winrm::HttpError::security("SSPI", &error));
                text.push_str(&format!(" {wrapped} {wrapped:?}"));
            }
            assert!(text.contains(&format!("KDC proxy 127.0.0.1:{port}: ")), "{text}");
            assert!(!text.contains("made-up"), "{text}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accepts, never answers.
        let _server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(tcp);
        });
        let request = request(port);
        let client = KdcNetwork::new(KdcProxyConfig {
            timeout: Duration::from_millis(300),
            ..KdcProxyConfig::default()
        });
        let started = std::time::Instant::now();
        let result = tokio::task::spawn_blocking(move || client.send(&request))
            .await
            .unwrap();
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
