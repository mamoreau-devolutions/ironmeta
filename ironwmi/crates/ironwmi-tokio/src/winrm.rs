//! WMI over WinRM: WS-Management messages ([`ironwmi_wsman`]) over HTTP on port 5985, authenticated with NTLM
//! (`Authorization: Negotiate`) and protected with WinRM message encryption ([MS-WSMV] 2.2.9.1).

use std::sync::Arc;

use ironmsrpc_tokio::connector::{AuthPackage, Credentials, KdcClient, ProtectedPdu, SecurityProvider, SspiProvider};
use ironwmi_wsman::encryption::{self, Protocol};
use ironwmi_wsman::{EnumerationPage, Instance, Request, Settings, Value, request, response};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::error::{Error, Result};

/// The default WinRM HTTP port.
pub const HTTP_PORT: u16 = 5985;

/// A WinRM client for one server and one WMI namespace, over one authenticated HTTP connection.
pub struct WinRmClient {
    stream: TcpStream,
    provider: SspiProvider,
    settings: Settings,
    host: String,
    namespace: String,
    batch_size: u32,
}

impl core::fmt::Debug for WinRmClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WinRmClient")
            .field("endpoint", &self.settings.to)
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

fn http_error(message: impl Into<String>) -> Error {
    Error::Http(message.into())
}

impl WinRmClient {
    /// Connects to `host` (`server` or `server:port`) and authenticates with NTLM. `namespace` is the WMI
    /// namespace of the queries, such as `root\cimv2`.
    pub async fn connect(host: &str, credentials: Credentials, namespace: &str) -> Result<Self> {
        let (server, port) = match host.rsplit_once(':') {
            Some((server, port)) if port.parse::<u16>().is_ok() => (server, port.parse().unwrap_or(HTTP_PORT)),
            _ => (host, HTTP_PORT),
        };
        let stream = TcpStream::connect((server, port)).await.map_err(Error::Io)?;
        let credentials = Credentials {
            package: AuthPackage::Ntlm,
            ..credentials
        };
        let provider = SspiProvider::new(&credentials, format!("HTTP/{server}"), Arc::new(KdcClient))
            .map_err(|e| Error::Rpc(e.into()))?;
        let mut client = Self {
            stream,
            provider,
            settings: Settings::new(format!("http://{server}:{port}/wsman")),
            host: format!("{server}:{port}"),
            namespace: namespace.to_owned(),
            batch_size: 100,
        };
        client.authenticate().await?;
        Ok(client)
    }

    /// Sets the maximum number of instances per enumeration response (100 by default).
    pub fn set_batch_size(&mut self, batch_size: u32) {
        self.batch_size = batch_size.max(1);
    }

    /// The WMI namespace of the client.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    async fn authenticate(&mut self) -> Result<()> {
        let negotiate = self.provider.step(None).map_err(|e| Error::Rpc(e.into()))?;
        let header = format!("Negotiate {}", base64_encode(&negotiate.token));
        let reply = self.exchange(Some(&header), None, &[]).await?;
        if reply.status != 401 {
            return Err(http_error(format!(
                "expected 401 to the NTLM negotiate, got {}",
                reply.status
            )));
        }
        let challenge = reply
            .header("www-authenticate")
            .and_then(|v| v.split(',').map(str::trim).find_map(|v| v.strip_prefix("Negotiate ")))
            .and_then(base64_decode)
            .ok_or_else(|| http_error("no Negotiate challenge"))?;
        let authenticate = self.provider.step(Some(&challenge)).map_err(|e| Error::Rpc(e.into()))?;
        let header = format!("Negotiate {}", base64_encode(&authenticate.token));
        let reply = self.exchange(Some(&header), None, &[]).await?;
        if reply.status == 401 {
            return Err(http_error("authentication failed (401)"));
        }
        Ok(())
    }

    /// Sends one request envelope, encrypted, and returns the decrypted response envelope.
    pub async fn send(&mut self, request: &Request) -> Result<String> {
        let message_id = format!("uuid:{}", ironmsrpc_tokio::dcom::new_cid());
        let mut plain = request.envelope(&self.settings, &message_id).into_bytes();
        let plain_length = plain.len();
        let mut signature = vec![0; self.provider.token_size().map_err(|e| Error::Rpc(e.into()))?];
        self.provider
            .protect(ProtectedPdu {
                header: &mut [],
                body: &mut plain,
                trailer: &mut [],
                token: &mut signature,
                sign_header: false,
                seal: true,
            })
            .map_err(|e| Error::Rpc(e.into()))?;
        let body = encryption::encode(Protocol::Spnego, plain_length, &signature, &plain);
        let reply = self
            .exchange(None, Some(&Protocol::Spnego.content_type()), &body)
            .await?;
        if !reply
            .header("content-type")
            .is_some_and(|t| t.starts_with("multipart/encrypted"))
        {
            return Err(http_error(format!("unencrypted HTTP {} response", reply.status)));
        }
        let encrypted = encryption::decode(&reply.body).map_err(Error::WsMan)?;
        let mut signature = encrypted.signature.to_vec();
        let mut sealed = encrypted.sealed.to_vec();
        self.provider
            .unprotect(ProtectedPdu {
                header: &mut [],
                body: &mut sealed,
                trailer: &mut [],
                token: &mut signature,
                sign_header: false,
                seal: true,
            })
            .map_err(|e| Error::Rpc(e.into()))?;
        sealed.truncate(encrypted.plain_length);
        String::from_utf8(sealed).map_err(|_| http_error("response envelope is not UTF-8"))
    }

    /// Runs a WQL query and returns all its instances (`Enumerate`, then `Pull` until the end).
    pub async fn query(&mut self, wql: &str) -> Result<Vec<Instance>> {
        let enumerate = request::enumerate_wql(&self.namespace, wql, self.batch_size);
        let resource_uri = enumerate.resource_uri.clone();
        let mut page = EnumerationPage::decode(&self.send(&enumerate).await?).map_err(Error::WsMan)?;
        let mut instances = core::mem::take(&mut page.items);
        while let Some(context) = page.context.take() {
            let pull = request::pull(&resource_uri, &context, self.batch_size);
            page = EnumerationPage::decode(&self.send(&pull).await?).map_err(Error::WsMan)?;
            instances.append(&mut page.items);
        }
        Ok(instances)
    }

    /// Gets the instance of `class` with `selectors` (none for a singleton).
    pub async fn get(&mut self, class: &str, selectors: &[(&str, &str)]) -> Result<Instance> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        response::instance(&self.send(&request::get(&uri, selectors)).await?).map_err(Error::WsMan)
    }

    /// Calls `method` on `class` (no selectors: a static method) or on its instance with `selectors`.
    pub async fn invoke(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        method: &str,
        parameters: &[(&str, Value)],
    ) -> Result<Instance> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        let request = request::invoke(&uri, selectors, method, parameters);
        response::method_output(&self.send(&request).await?).map_err(Error::WsMan)
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<()> {
        self.stream.shutdown().await.map_err(Error::Io)
    }

    async fn exchange(
        &mut self,
        authorization: Option<&str>,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Reply> {
        let mut head = format!(
            "POST /wsman HTTP/1.1\r\nHost: {}\r\nUser-Agent: ironwmi\r\nConnection: Keep-Alive\r\nContent-Length: {}\r\n",
            self.host,
            body.len()
        );
        if let Some(authorization) = authorization {
            head.push_str(&format!("Authorization: {authorization}\r\n"));
        }
        if let Some(content_type) = content_type {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        head.push_str("\r\n");
        let mut message = head.into_bytes();
        message.extend_from_slice(body);
        self.stream.write_all(&message).await.map_err(Error::Io)?;
        read_reply(&mut self.stream).await
    }
}

/// An HTTP response.
#[derive(Debug)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024;

async fn read_reply(stream: &mut TcpStream) -> Result<Reply> {
    let mut buffer = Vec::with_capacity(8192);
    let head_end = loop {
        if let Some(i) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buffer.len() > MAX_HEAD {
            return Err(http_error("response head too large"));
        }
        let mut chunk = [0; 8192];
        let n = stream.read(&mut chunk).await.map_err(Error::Io)?;
        if n == 0 {
            return Err(http_error("connection closed"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut rest = buffer.split_off(head_end + 4);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| http_error("malformed status line"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let find = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let body = if find("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        read_chunked(stream, rest).await?
    } else {
        let length: usize = find("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        if length > MAX_BODY {
            return Err(http_error("response body too large"));
        }
        while rest.len() < length {
            let mut chunk = vec![0; (length - rest.len()).min(65536)];
            let n = stream.read(&mut chunk).await.map_err(Error::Io)?;
            if n == 0 {
                return Err(http_error("connection closed in the body"));
            }
            rest.extend_from_slice(&chunk[..n]);
        }
        rest.truncate(length);
        rest
    };
    Ok(Reply { status, headers, body })
}

async fn read_chunked(stream: &mut TcpStream, mut buffer: Vec<u8>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(i) = buffer.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            fill(stream, &mut buffer).await?;
        };
        let size_text = String::from_utf8_lossy(&buffer[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| http_error("bad chunk size"))?;
        buffer.drain(..line_end + 2);
        while buffer.len() < size + 2 {
            fill(stream, &mut buffer).await?;
        }
        if size == 0 {
            return Ok(body);
        }
        if body.len() + size > MAX_BODY {
            return Err(http_error("response body too large"));
        }
        body.extend_from_slice(&buffer[..size]);
        buffer.drain(..size + 2);
    }
}

async fn fill(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0; 8192];
    let n = stream.read(&mut chunk).await.map_err(Error::Io)?;
    if n == 0 {
        return Err(http_error("connection closed in a chunk"));
    }
    buffer.extend_from_slice(&chunk[..n]);
    Ok(())
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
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
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.trim().bytes().filter(|&c| c != b'=') {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
    }
}
