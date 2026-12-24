use std::sync::Arc;

use ironrdweb_core::{Request, Url};
use ironwmi_winrm::http::{Reply, ReplyReader};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{HttpError, Result};

/// What else than the body an answer may have.
const MAX_FRAMING: usize = 256 * 1024;

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// A connection to the host of one URL.
pub(crate) struct Connection {
    stream: Box<dyn Stream>,
    origin: String,
    /// That of the server, in DER, over TLS.
    pub(crate) certificate: Option<Vec<u8>>,
}

/// The name for DNS and TLS, without the brackets of an IPv6 address.
pub(crate) fn host(url: &Url) -> &str {
    url.host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
}

impl Connection {
    pub(crate) async fn open(url: &Url, tls: &Arc<rustls::ClientConfig>) -> Result<Self> {
        let port = url.port_or_known_default().unwrap_or(443);
        let stream = TcpStream::connect((host(url), port)).await?;
        stream.set_nodelay(true)?;
        let origin = url.origin().ascii_serialization();
        if url.scheme() != "https" {
            return Ok(Self {
                stream: Box::new(stream),
                origin,
                certificate: None,
            });
        }
        let name = ServerName::try_from(host(url).to_owned()).map_err(std::io::Error::other)?;
        let stream = TlsConnector::from(Arc::clone(tls)).connect(name, stream).await?;
        let certificates = stream.get_ref().1.peer_certificates();
        let certificate = certificates.and_then(|chain| chain.first()).map(|der| der.to_vec());
        Ok(Self {
            stream: Box::new(stream),
            origin,
            certificate,
        })
    }

    pub(crate) fn is_to(&self, url: &Url) -> bool {
        self.origin == url.origin().ascii_serialization()
    }

    /// Sends `request` and reads the answer. `received` says whether anything of it came.
    pub(crate) async fn get(
        &mut self,
        request: &Request,
        user_agent: &str,
        authorization: Option<&str>,
        received: &mut bool,
    ) -> Result<Reply> {
        let url = &request.url;
        let mut head = format!("GET {}", url.path());
        if let Some(query) = url.query() {
            head.push('?');
            head.push_str(query);
        }
        head.push_str(" HTTP/1.1\r\nHost: ");
        head.push_str(url.host_str().unwrap_or_default());
        if let Some(port) = url.port() {
            head.push_str(&format!(":{port}"));
        }
        let cookie = request.cookie.as_ref().map(|cookie| cookie.as_str());
        for (name, value) in [
            ("User-Agent", Some(user_agent)),
            ("Accept", request.accept.as_deref()),
            ("Cookie", cookie),
            ("Authorization", authorization),
        ] {
            if let Some(value) = value {
                head.push_str("\r\n");
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
            }
        }
        head.push_str("\r\n\r\n");
        self.stream.write_all(head.as_bytes()).await?;
        self.stream.flush().await?;

        let mut reader = ReplyReader::default();
        let mut chunk = vec![0; 16 * 1024];
        let mut total = 0;
        loop {
            let count = self.stream.read(&mut chunk).await?;
            if count == 0 {
                return Ok(reader.end()?);
            }
            *received = true;
            total += count;
            // The core counts the body. This is for a server that never ends.
            if total > request.max_len.saturating_mul(2).saturating_add(MAX_FRAMING) {
                return Err(HttpError::TooLarge { max: request.max_len });
            }
            if let Some(reply) = reader.push(&chunk[..count])? {
                return Ok(reply);
            }
        }
    }
}
