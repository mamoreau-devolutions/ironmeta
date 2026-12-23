//! A KDC proxy ([MS-KKDCP]): HTTP or HTTPS POSTs of `KDC-PROXY-MESSAGE`s, forwarded to a KDC over TCP.
//!
//! It lets the tests reach a real KDC through the proxy path of a client. It forwards each request to one KDC
//! and does not check the target realm.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use picky_krb::messages::KdcProxyMessage;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::last_writes;

/// Largest request accepted, headers included.
const MAX_REQUEST: usize = 64 * 1024;
/// Largest KDC reply accepted.
const MAX_REPLY: usize = 1024 * 1024;
/// Time allowed for one request, the KDC exchange included.
const TIMEOUT: Duration = Duration::from_secs(15);

/// A KDC proxy forwarding to one KDC.
#[derive(Clone)]
pub struct KdcProxy {
    /// The KDC, `host:port`.
    kdc: String,
    tls: Option<TlsAcceptor>,
    requests: Arc<AtomicUsize>,
}

impl core::fmt::Debug for KdcProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KdcProxy")
            .field("kdc", &self.kdc)
            .field("tls", &self.tls.is_some())
            .field("requests", &self.requests())
            .finish()
    }
}

impl KdcProxy {
    /// A proxy forwarding to the KDC at `kdc` (`host:port`), over HTTP.
    pub fn new(kdc: impl Into<String>) -> Self {
        Self {
            kdc: kdc.into(),
            tls: None,
            requests: Arc::default(),
        }
    }

    /// Serves HTTPS: `certificates` is the DER chain, the proxy's certificate first, and `private_key` its PKCS#8
    /// DER key.
    pub fn with_tls(mut self, certificates: Vec<Vec<u8>>, private_key: Vec<u8>) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificates = certificates.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key));
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .map_err(io::Error::other)?;
        self.tls = Some(TlsAcceptor::from(Arc::new(config)));
        Ok(self)
    }

    /// The number of Kerberos messages forwarded so far.
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }

    /// Accepts connections until the listener fails, each served by its own task.
    pub async fn listen(&self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = crate::server::accept(&listener).await?;
            let proxy = self.clone();
            tokio::spawn(async move {
                let result = tokio::time::timeout(TIMEOUT, proxy.serve(stream))
                    .await
                    .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "KDC proxy request timed out")));
                if let Err(error) = result {
                    tracing::debug!(%peer, %error, "KDC proxy request failed");
                }
            });
        }
    }

    async fn serve(&self, stream: TcpStream) -> io::Result<()> {
        match &self.tls {
            Some(acceptor) => self.serve_http(acceptor.accept(stream).await?).await,
            None => self.serve_http(stream).await,
        }
    }

    /// Serves one request and closes the connection.
    async fn serve_http<S: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: S) -> io::Result<()> {
        // The Kerberos message of a `KDC-PROXY-MESSAGE`, with its TCP framing: a 4-byte length, then the message.
        let request = read_request(&mut stream)
            .await
            .and_then(|body| KdcProxyMessage::from_raw(&body).map_err(invalid))
            .map(|message| message.kerb_message.0.0)
            .and_then(|request| match request.len() {
                0..4 => Err(invalid("Kerberos message without its length")),
                _ => Ok(request),
            });
        let response = match request {
            Ok(request) => match self.forward(&request).await {
                Ok(reply) => response("200 OK", &reply),
                Err(error) => {
                    tracing::debug!(%error, "KDC exchange failed");
                    response("502 Bad Gateway", b"")
                }
            },
            Err(error) => {
                tracing::debug!(%error, "bad KDC proxy request");
                response("400 Bad Request", b"")
            }
        };
        if last_writes::close(&mut stream, &response).await {
            Ok(())
        } else {
            Err(io::Error::other("the client did not take the response"))
        }
    }

    /// Sends a framed Kerberos message to the KDC; returns its reply in a `KDC-PROXY-MESSAGE`.
    async fn forward(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        let mut kdc = TcpStream::connect(self.kdc.as_str()).await?;
        kdc.write_all(request).await?;
        let mut len = [0u8; 4];
        kdc.read_exact(&mut len).await?;
        let len = usize::try_from(u32::from_be_bytes(len)).map_err(invalid)?;
        if len > MAX_REPLY {
            return Err(invalid("KDC reply too large"));
        }
        let mut reply = vec![0u8; 4 + len];
        reply[..4].copy_from_slice(&u32::try_from(len).map_err(invalid)?.to_be_bytes());
        kdc.read_exact(&mut reply[4..]).await?;
        self.requests.fetch_add(1, Ordering::Relaxed);
        KdcProxyMessage::from_raw_kerb_message(&reply)
            .and_then(|message| message.to_vec())
            .map_err(invalid)
    }
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

/// Reads a POST with a `Content-Length` body; returns the body.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = core::str::from_utf8(&data[..end]).map_err(invalid)?;
            let mut lines = head.split("\r\n");
            if !lines.next().unwrap_or_default().starts_with("POST ") {
                return Err(invalid("not a POST"));
            }
            let length = lines
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .ok_or_else(|| invalid("no Content-Length"))?
                .1
                .trim()
                .parse::<usize>()
                .map_err(invalid)?;
            let total = length
                .checked_add(end + 4)
                .filter(|total| *total <= MAX_REQUEST)
                .ok_or_else(|| invalid("request too large"))?;
            while data.len() < total {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    return Err(invalid("connection closed in the body"));
                }
                data.extend_from_slice(&buf[..n]);
            }
            return Ok(data[end + 4..total].to_vec());
        }
        if data.len() > MAX_REQUEST {
            return Err(invalid("request too large"));
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(invalid("connection closed in the headers"));
        }
        data.extend_from_slice(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Content-Length` near the largest integer is refused, without overflow.
    #[tokio::test]
    async fn huge_content_length() {
        let request = format!("POST /KdcProxy HTTP/1.1\r\nContent-Length: {}\r\n\r\n", usize::MAX);
        let error = read_request(&mut request.as_bytes()).await.unwrap_err();
        assert_eq!(error.to_string(), "request too large");
    }
}
