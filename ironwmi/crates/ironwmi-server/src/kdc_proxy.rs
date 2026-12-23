//! A KDC proxy ([MS-KKDCP]) for tests: it takes `KDC-PROXY-MESSAGE`s POSTed over HTTP or HTTPS, sends the
//! Kerberos message inside to a KDC over TCP, and returns the reply the same way.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// The largest request or KDC reply relayed.
const MAX_MESSAGE: usize = 256 * 1024;
/// The longest one relayed exchange may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// A running KDC proxy.
#[derive(Debug)]
pub struct KdcProxyServer {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl KdcProxyServer {
    /// Listens over HTTP on `127.0.0.1` on a free port, relaying to the KDC at `kdc` (`host:port`).
    pub async fn start(kdc: impl Into<String>) -> io::Result<Self> {
        Self::listen(kdc.into(), None).await
    }

    /// Listens over HTTPS, with the certificate chain `chain` (DER, the proxy's first) and its PKCS #8 key.
    pub async fn start_tls(kdc: impl Into<String>, chain: Vec<Vec<u8>>, key: Vec<u8>) -> io::Result<Self> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let chain = chain.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(io::Error::other)?;
        Self::listen(kdc.into(), Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls)))).await
    }

    async fn listen(kdc: String, tls: Option<tokio_rustls::TlsAcceptor>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let kdc = Arc::new(kdc);
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = crate::accept(|| listener.accept()).await;
                let (kdc, tls, counter) = (Arc::clone(&kdc), tls.clone(), Arc::clone(&counter));
                tokio::spawn(async move {
                    let served = tokio::time::timeout(TIMEOUT, async {
                        match tls {
                            Some(acceptor) => serve(acceptor.accept(stream).await?, &kdc, &counter).await,
                            None => serve(stream, &kdc, &counter).await,
                        }
                    })
                    .await;
                    if let Ok(Err(error)) = served {
                        tracing::debug!(%error, "KDC proxy request failed");
                    }
                });
            }
        });
        Ok(Self {
            address,
            requests,
            task,
        })
    }

    /// The listening address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The URL to give clients as their KDC: `http(s)://127.0.0.1:port/KdcProxy`.
    pub fn url(&self, https: bool) -> String {
        let scheme = if https { "https" } else { "http" };
        format!("{scheme}://{}/KdcProxy", self.address)
    }

    /// How many messages were relayed to the KDC.
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

impl Drop for KdcProxyServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// One request per connection, as clients send `Connection: close`.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, kdc: &str, counter: &AtomicUsize) -> io::Result<()> {
    let body = read_request(&mut stream).await?;
    let response = match unwrap_message(&body) {
        Some(kerb_message) => {
            let reply = relay(kdc, kerb_message).await?;
            counter.fetch_add(1, Ordering::Relaxed);
            let body = wrap_message(&reply);
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend_from_slice(&body);
            response
        }
        None => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    };
    stream.write_all(&response).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = core::str::from_utf8(&data[..end]).map_err(|_| invalid("headers are not text"))?;
            if !head.starts_with("POST ") {
                return Err(invalid("not a POST"));
            }
            let length = head
                .split("\r\n")
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .ok_or_else(|| invalid("no Content-Length"))?;
            if length > MAX_MESSAGE {
                return Err(invalid("request too large"));
            }
            let start = end + 4;
            while data.len() < start + length {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    return Err(invalid("request cut short"));
                }
                data.extend_from_slice(&buf[..n]);
            }
            return Ok(data[start..start + length].to_vec());
        }
        if data.len() > 64 * 1024 {
            return Err(invalid("headers too large"));
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(invalid("request cut short"));
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// Sends a Kerberos message in its TCP form (length first) to the KDC; returns the reply in the same form.
async fn relay(kdc: &str, message: &[u8]) -> io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect(kdc).await?;
    tcp.write_all(message).await?;
    let mut length = [0u8; 4];
    tcp.read_exact(&mut length).await?;
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(|_| invalid("reply too large"))?;
    if length > MAX_MESSAGE {
        return Err(invalid("reply too large"));
    }
    let mut reply = vec![0; 4 + length];
    reply[..4].copy_from_slice(&u32::try_from(length).unwrap_or_default().to_be_bytes());
    tcp.read_exact(&mut reply[4..]).await?;
    Ok(reply)
}

/// A DER element: its tag, its contents and what follows it.
fn element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, after) = rest.split_at_checked(count)?;
        rest = after;
        bytes.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b))
    };
    let (contents, rest) = rest.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// The `kerb-message` of a `KDC-PROXY-MESSAGE` ([MS-KKDCP] 2.2.2).
fn unwrap_message(data: &[u8]) -> Option<&[u8]> {
    let (0x30, sequence, _) = element(data)? else {
        return None;
    };
    let (0xa0, field, _) = element(sequence)? else {
        return None;
    };
    let (0x04, message, _) = element(field)? else {
        return None;
    };
    Some(message)
}

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(u8::try_from(length).unwrap_or_default());
    } else {
        let bytes = u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | u8::try_from(4 - skip).unwrap_or_default());
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(contents);
    out
}

/// A `KDC-PROXY-MESSAGE` holding `message`.
fn wrap_message(message: &[u8]) -> Vec<u8> {
    der(0x30, &der(0xa0, &der(0x04, message)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        for size in [0, 5, 127, 128, 300, 70000] {
            let message = vec![7u8; size];
            assert_eq!(unwrap_message(&wrap_message(&message)), Some(&message[..]));
        }
        assert_eq!(unwrap_message(b"\x30\x05\xa0\x03\x04\x09x"), None);
        assert_eq!(unwrap_message(b"\x31\x00"), None);
        assert_eq!(unwrap_message(b""), None);
    }

    /// A POSTed message reaches the KDC, and its reply comes back.
    #[tokio::test]
    async fn relays() {
        let kdc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kdc_address = kdc.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = kdc.accept().await.unwrap();
            let mut request = [0u8; 9];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\0\0\0\x05hello");
            tcp.write_all(b"\0\0\0\x05world").await.unwrap();
        });
        let proxy = KdcProxyServer::start(kdc_address.to_string()).await.unwrap();
        let body = wrap_message(b"\0\0\0\x05hello");
        let mut tcp = TcpStream::connect(proxy.address()).await.unwrap();
        let mut request = format!(
            "POST /KdcProxy HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        tcp.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        // A machine may lose the connection to the KDC.
        tokio::time::timeout(Duration::from_secs(60), tcp.read_to_end(&mut response))
            .await
            .expect("an answer in time")
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(&wrap_message(b"\0\0\0\x05world")));
        assert_eq!(proxy.requests(), 1);
    }
}
