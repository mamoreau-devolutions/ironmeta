//! Kerberos through a KDC proxy (MS-KKDCP): `http://` and `https://` KDC URLs for `gssapi-with-mic`.
//!
//! sspi-rs wraps each Kerberos message in a `KDC-PROXY-MESSAGE` and asks its network client to POST it. It
//! calls the client synchronously, from the blocking thread that runs the context step, so the request is
//! made on the Tokio runtime and waited for there. `tcp://` and `udp://` URLs go to the connector's
//! [`KdcClient`].

use std::io;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use ironssh_connector::KdcClient;
use ironssh_connector::sspi::generator::NetworkRequest;
use ironssh_connector::sspi::network_client::{NetworkClient, NetworkProtocol};
use ironssh_connector::sspi::{self, ErrorKind};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::runtime::Handle;

/// Longest a KDC proxy exchange may take, connection and TLS handshake included.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(15);
/// Largest response accepted, headers included; Kerberos replies are a few kilobytes.
pub(crate) const MAX_RESPONSE: usize = 1024 * 1024;

/// The network client given to sspi-rs.
#[derive(Debug, Clone)]
pub(crate) struct KdcNetworkClient {
    runtime: Handle,
    /// An extra trusted CA (DER or PEM) for `https://` proxies.
    ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, not the system's roots.
    exclude_system_roots: bool,
}

impl KdcNetworkClient {
    /// Must be created on the runtime that will make the requests.
    pub(crate) fn new(ca_certificate: Option<Vec<u8>>, exclude_system_roots: bool) -> Self {
        Self {
            runtime: Handle::current(),
            ca_certificate,
            exclude_system_roots,
        }
    }
}

impl NetworkClient for KdcNetworkClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
            return KdcClient.send(request);
        }
        let error = |message: String| sspi::Error::new(ErrorKind::NoAuthenticatingAuthority, message);
        let url = &request.url;
        let host = url
            .host_str()
            .ok_or_else(|| error("KDC proxy URL without a host".to_owned()))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| error("KDC proxy URL without a port".to_owned()))?;
        let target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let post = Post {
            host,
            port,
            target,
            body: request.data.clone(),
            tls: request.protocol == NetworkProtocol::Https,
            ca_certificate: self.ca_certificate.clone(),
            exclude_system_roots: self.exclude_system_roots,
        };
        let (tx, rx) = mpsc::channel();
        self.runtime.spawn(async move {
            let result = tokio::time::timeout(TIMEOUT, post.send())
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "KDC proxy timed out")));
            let _ = tx.send(result);
        });
        rx.recv()
            .map_err(|_| error("the KDC proxy request was dropped".to_owned()))?
            // Without the path: Devolutions Gateway's holds a token.
            .map_err(|e| {
                error(format!(
                    "KDC proxy {}: {e}",
                    ironssh_connector::url_origin(url.as_str())
                ))
            })
    }
}

/// An HTTP POST of a Kerberos message.
#[derive(Debug)]
pub(crate) struct Post {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Path and query.
    pub(crate) target: String,
    pub(crate) body: Vec<u8>,
    /// Whether to use TLS (`https://`).
    pub(crate) tls: bool,
    pub(crate) ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, not the system's roots.
    pub(crate) exclude_system_roots: bool,
}

impl Post {
    pub(crate) async fn send(self) -> io::Result<Vec<u8>> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        tcp.set_nodelay(true)?;
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\
             User-Agent: ironssh\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.target,
            self.port,
            self.body.len()
        )
        .into_bytes();
        request.extend_from_slice(&self.body);
        if self.tls {
            let config = client_config(self.ca_certificate.as_deref(), self.exclude_system_roots)?;
            let server_name =
                ServerName::try_from(self.host.clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(server_name, tcp)
                .await?;
            exchange(&mut tls, &request).await
        } else {
            let mut tcp = tcp;
            exchange(&mut tcp, &request).await
        }
    }
}

/// TLS 1.2 or 1.3 with aws-lc-rs, trusting `ca_certificate` and, unless `exclude_system_roots`, the system's
/// roots.
fn client_config(ca_certificate: Option<&[u8]>, exclude_system_roots: bool) -> io::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    // Unreadable system roots are skipped; the extra CA may be all that is needed.
    if !exclude_system_roots {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    }
    if let Some(ca) = ca_certificate {
        for certificate in parse_certificates(ca)? {
            roots
                .add(certificate)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
    }
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// DER, or PEM with one or more certificates (text around them, as `openssl x509 -text` writes, is skipped).
fn parse_certificates(data: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        let certificates = CertificateDer::pem_slice_iter(data)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if certificates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no certificate in the PEM data",
            ));
        }
        Ok(certificates)
    } else {
        Ok(vec![CertificateDer::from(data.to_vec())])
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &[u8]) -> io::Result<Vec<u8>> {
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
        if let Some(body) = response.feed(buf.get(..n).unwrap_or_default(), n == 0)? {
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
    /// Adds received bytes (`eof` at the end of the stream); returns the body once complete.
    fn feed(&mut self, bytes: &[u8], eof: bool) -> io::Result<Option<Vec<u8>>> {
        self.data.extend_from_slice(bytes);
        if self.data.len() > MAX_RESPONSE {
            return Err(invalid("response too large"));
        }
        let body_start = match self.body_start {
            Some(start) => start,
            None => loop {
                let Some(end) = self.data.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return if eof {
                        Err(invalid("connection closed in the headers"))
                    } else {
                        Ok(None)
                    };
                };
                if self.parse_headers(end)? {
                    self.body_start = Some(end + 4);
                    break end + 4;
                }
                self.data.drain(..end + 4);
            },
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
            Some(len) if body.len() >= len => Ok(Some(body.get(..len).unwrap_or_default().to_vec())),
            Some(_) if eof => Err(invalid("connection closed before the end of the body")),
            Some(_) => Ok(None),
            None if eof => Ok(Some(body.to_vec())),
            None => Ok(None),
        }
    }

    /// Reads the headers that end at `end`. Returns `false` for an interim response (`100 Continue`,
    /// `103 Early Hints`), which the final one follows (RFC 9110 section 15.2).
    fn parse_headers(&mut self, end: usize) -> io::Result<bool> {
        let head = self.data.get(..end).unwrap_or_default();
        let head = core::str::from_utf8(head).map_err(|_| invalid("headers are not text"))?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| invalid("malformed status line"))?;
        // 101 would switch protocols, which nothing asked for.
        if (100..200).contains(&status) && status != 101 {
            return Ok(false);
        }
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
        Ok(true)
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
        if size > MAX_RESPONSE {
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

    /// Serves one request with `response`, and returns the request received.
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

    fn post(port: u16) -> Post {
        Post {
            host: "127.0.0.1".to_owned(),
            port,
            target: "/KdcProxy?realm=x".to_owned(),
            body: b"hello".to_vec(),
            tls: false,
            ca_certificate: None,
            exclude_system_roots: false,
        }
    }

    #[tokio::test]
    async fn posts_and_reads_the_body() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: 5\r\n\r\nworld"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nwor\r\n2;x=y\r\nld\r\n0\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nworld",
        ] {
            let (port, server) = serve_once(response).await;
            assert_eq!(post(port).send().await.unwrap(), b"world");
            let request = String::from_utf8(server.await.unwrap()).unwrap();
            assert!(request.starts_with("POST /KdcProxy?realm=x HTTP/1.1\r\n"), "{request}");
            assert!(request.contains("Content-Type: application/kerberos\r\n"));
            assert!(request.contains("Content-Length: 5\r\n"));
        }
    }

    /// Round 9 bug: an interim response was taken for the final one, and its status for an error.
    #[tokio::test]
    async fn interim_responses_are_skipped() {
        for response in [
            &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld"[..],
            b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nworld",
        ] {
            let (port, _server) = serve_once(response).await;
            assert_eq!(post(port).send().await.unwrap(), b"world");
        }
        for response in [
            &b"HTTP/1.1 101 Switching Protocols\r\n\r\n"[..],
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 500 Error\r\n\r\n",
        ] {
            let (port, _server) = serve_once(response).await;
            assert!(post(port).send().await.is_err());
        }
    }

    #[tokio::test]
    async fn rejects_errors_truncation_and_oversized_responses() {
        let oversized: &'static [u8] = Box::leak(
            [&b"HTTP/1.1 200 OK\r\n\r\n"[..], &vec![b'x'; MAX_RESPONSE + 1]]
                .concat()
                .into_boxed_slice(),
        );
        for response in [
            &b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nwor",
            b"garbage",
            oversized,
        ] {
            let (port, _server) = serve_once(response).await;
            assert!(
                post(port).send().await.is_err(),
                "{}",
                String::from_utf8_lossy(&response[..20.min(response.len())])
            );
        }
    }

    #[test]
    fn certificates_in_der_and_pem() {
        assert_eq!(parse_certificates(&[0x30, 0x03, 1, 2, 3]).unwrap().len(), 1);
        let pem = b"-----BEGIN CERTIFICATE-----\nMAMBAgM=\n-----END CERTIFICATE-----\n\
                    -----BEGIN CERTIFICATE-----\nMAMBAgM=\n-----END CERTIFICATE-----\n";
        assert_eq!(parse_certificates(pem).unwrap().len(), 2);
        assert!(parse_certificates(b"-----BEGIN PRIVATE KEY-----\nMAMBAgM=\n-----END PRIVATE KEY-----\n").is_err());
    }

    /// Round 6 bug: a chunk size close to `usize::MAX` overflowed (a panic with overflow checks, a wait for
    /// the timeout without).
    #[test]
    fn a_huge_chunk_size_is_refused() {
        for size in ["ffffffffffffffff", "fffffffffffffff0", "7fffffff"] {
            assert!(decode_chunked(format!("{size}\r\nabc").as_bytes()).is_err(), "{size}");
        }
    }

    /// Round 6 bug: a PEM file with text before its certificate was taken for DER.
    #[test]
    fn pem_after_text() {
        let pem = b"Certificate:\n    Data:\n-----BEGIN CERTIFICATE-----\nMAMBAgM=\n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_certificates(pem).unwrap(),
            [CertificateDer::from(vec![0x30, 0x03, 1, 2, 3])]
        );
    }

    /// Round 6 bug: errors showed the whole KDC proxy URL, whose path holds the gateway's token.
    #[tokio::test]
    async fn errors_hide_the_token() {
        let client = KdcNetworkClient::new(None, false);
        let (port, _server) = serve_once(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        let request = NetworkRequest {
            protocol: NetworkProtocol::Http,
            url: format!("http://127.0.0.1:{port}/jet/KdcProxy/s3cr3t-token")
                .parse()
                .unwrap(),
            data: b"hello".to_vec(),
        };
        let error = tokio::task::spawn_blocking(move || client.send(&request))
            .await
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(!error.contains("s3cr3t"), "{error}");
        assert!(error.contains("127.0.0.1") && error.contains("403"), "{error}");
    }
}
