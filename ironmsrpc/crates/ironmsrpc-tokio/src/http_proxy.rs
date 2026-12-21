//! The RPC over HTTP proxy's end of the client's virtual connection ([MS-RPCH] 3.2.3, 3.2.4): what an RPC proxy
//! (`/rpc/rpcproxy.dll`) does with the client's `RPC_IN_DATA` and `RPC_OUT_DATA` connections.
//!
//! [`RpcProxyChannels`] authenticates each connection (optionally, with an [`HttpAuthenticator`]), answers echo
//! requests, and pairs the IN and OUT channels of a virtual connection (CONN/A1 and CONN/B1, answered with
//! CONN/A3 and CONN/C2) into a [`ProxiedConnection`]: the PDUs of the client, the server it asked for, and who it
//! is. The proxy then serves the PDUs itself (a test server), or forwards them to the server, for instance with
//! [`HttpTransport::direct`](crate::http::HttpTransport::direct) and the relay of ironmsrpc-proxy, filtering
//! them on the way.
//!
//! The proxy does not recycle channels; a virtual connection lasts as long as the client's IN channel
//! (its content length) and OUT channel.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, RtsCommand, RtsPdu};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::http_auth::{HttpAcceptor, HttpAuthenticator, HttpHead, base64};
use crate::http_server::{BoxRead, BoxWrite, HttpServerTransport, drain};
use crate::transport::read_pdu;
use crate::{Error, Result};

/// How long a request (its header and first RTS PDU) may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Requests on one connection before its channel request, at most (echo requests and authentication legs).
const MAX_REQUESTS: usize = 16;
/// The largest echo request body ([MS-RPCH] 2.1.2.1.5).
const MAX_ECHO_BODY: u64 = 0x10;
/// How long a refused connection is read before it is closed, at most.
const LINGER: Duration = Duration::from_secs(2);
/// What a refused connection is read of before it is closed, at most.
const MAX_LINGER_BYTES: usize = 64 * 1024;
/// Channels waiting for the other one of their virtual connection, at most.
const MAX_PENDING: usize = 1024;
/// The content length of the OUT channel's response, as Windows proxies announce it.
const OUT_CONTENT_LENGTH: u32 = 0x4000_0000;
/// The receive window of the IN channel the proxy announces.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The connection time-out the proxy announces, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;

/// A virtual connection a client opened through the proxy.
#[derive(Debug)]
pub struct ProxiedConnection {
    /// The client's PDUs: read from the IN channel, written to the OUT channel.
    pub transport: HttpServerTransport,
    /// The server and port of the request URL (`/rpc/rpcproxy.dll?server:593`).
    pub server: String,
    pub port: u16,
    /// The authenticated user of both channels, with an authenticator.
    pub user: Option<String>,
}

struct Half {
    reader: BoxRead,
    writer: BoxWrite,
    out: bool,
    server: String,
    port: u16,
    user: Option<String>,
}

/// Pairs the channels of the virtual connections clients open through the proxy.
#[derive(Clone, Default)]
pub struct RpcProxyChannels {
    pending: Arc<Mutex<HashMap<Uuid, Half>>>,
    authenticator: Option<Arc<dyn HttpAuthenticator>>,
}

impl core::fmt::Debug for RpcProxyChannels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner).len();
        f.debug_struct("RpcProxyChannels")
            .field("pending", &pending)
            .field("authenticates", &self.authenticator.is_some())
            .finish()
    }
}

/// A `401` that offers `challenges` (`WWW-Authenticate` values).
fn unauthorized(challenges: &[String]) -> Vec<u8> {
    let mut response = String::from("HTTP/1.1 401 Unauthorized\r\nConnection: Keep-Alive\r\nContent-Length: 0\r\n");
    for challenge in challenges {
        response.push_str("WWW-Authenticate: ");
        response.push_str(challenge);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    response.into_bytes()
}

/// The echo response ([MS-RPCH] 2.1.2.1.6), with the last token of the authentication if any.
fn echo_response(challenge: Option<&str>) -> Vec<u8> {
    let echo = RtsPdu::new(rts::flags::ECHO, Vec::new()).encode();
    let mut response = format!(
        "HTTP/1.1 200 Success\r\nConnection: Keep-Alive\r\nContent-Type: application/rpc\r\nContent-Length: {}\r\n",
        echo.len()
    );
    if let Some(challenge) = challenge {
        response.push_str("WWW-Authenticate: ");
        response.push_str(challenge);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    let mut response = response.into_bytes();
    response.extend_from_slice(&echo);
    response
}

/// Answers a refused request with `response`, then reads what the client still sends for a while before
/// closing: closing with its request body unread would reset the connection, and the client could lose the
/// response.
async fn refuse(
    mut reader: BoxRead,
    mut writer: BoxWrite,
    response: &[u8],
    error: Error,
) -> Result<Option<ProxiedConnection>> {
    let _ = writer.write_all(response).await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
    let _ = tokio::time::timeout(LINGER, async {
        let mut buffer = vec![0; 4096];
        let mut total = 0;
        while total < MAX_LINGER_BYTES {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
    Err(error)
}

/// The method and target of `RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1`.
fn parse_request_line(line: &str) -> Result<(bool, String, u16)> {
    let mut parts = line.split_whitespace();
    let out = match parts.next() {
        Some("RPC_OUT_DATA") => true,
        Some("RPC_IN_DATA") => false,
        _ => return Err(Error::protocol(format!("not an RPC over HTTP request: {line}"))),
    };
    let url = parts.next().unwrap_or_default();
    let (_, target) = url
        .split_once('?')
        .ok_or_else(|| Error::protocol(format!("no server in the RPC over HTTP URL: {url}")))?;
    let (server, port) = target
        .rsplit_once(':')
        .ok_or_else(|| Error::protocol(format!("no port in the RPC over HTTP URL: {url}")))?;
    let port = port
        .parse()
        .map_err(|_| Error::protocol(format!("a malformed port in the RPC over HTTP URL: {url}")))?;
    if server.is_empty() {
        return Err(Error::protocol(format!("no server in the RPC over HTTP URL: {url}")));
    }
    Ok((out, server.to_owned(), port))
}

impl RpcProxyChannels {
    /// A proxy that lets any client in.
    pub fn new() -> Self {
        Self::default()
    }

    /// A proxy that authenticates each connection with `authenticator`.
    pub fn with_authenticator(authenticator: Arc<dyn HttpAuthenticator>) -> Self {
        Self {
            pending: Arc::default(),
            authenticator: Some(authenticator),
        }
    }

    /// Takes a connection accepted on the proxy's HTTP endpoint (after TLS, for `https`): authenticates it,
    /// answers its echo requests and reads its channel request. Returns the virtual connection once both of
    /// its channels came, `None` for the first one. Call it on a task per connection, as the two channels of a
    /// client arrive concurrently.
    pub async fn offer<S>(&self, stream: S) -> Result<Option<ProxiedConnection>>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let (mut reader, mut writer): (BoxRead, BoxWrite) = (Box::new(reader), Box::new(writer));
        let mut acceptor: Option<(String, Box<dyn HttpAcceptor>)> = None;
        let mut authenticated = self.authenticator.is_none();
        let mut user = None;
        let mut last_token: Option<String> = None;
        for _ in 0..MAX_REQUESTS {
            let head = tokio::time::timeout(REQUEST_TIMEOUT, HttpHead::read(&mut reader))
                .await
                .map_err(|_| Error::protocol("no request on the RPC proxy connection"))??;
            let (out, server, port) = match parse_request_line(&head.first_line) {
                Ok(request) => request,
                Err(error) => {
                    let response = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n";
                    return refuse(reader, writer, response, error).await;
                }
            };
            let length = head.content_length()?;
            let echo = length <= MAX_ECHO_BODY;

            if !authenticated && let Some(authenticator) = &self.authenticator {
                let Some((scheme, token)) = head.authorization()? else {
                    let response = unauthorized(&authenticator.schemes());
                    if !echo {
                        let error = Error::protocol("an RPC proxy channel request without authentication");
                        return refuse(reader, writer, &response, error).await;
                    }
                    head.skip_body(&mut reader).await?;
                    writer.write_all(&response).await?;
                    writer.flush().await?;
                    continue;
                };
                let context = match &mut acceptor {
                    Some((current, context)) if current.eq_ignore_ascii_case(&scheme) => context,
                    _ => {
                        let Some(context) = authenticator.acceptor(&scheme) else {
                            let response = unauthorized(&authenticator.schemes());
                            let error = Error::protocol(format!("the client authenticates with {scheme}"));
                            return refuse(reader, writer, &response, error).await;
                        };
                        &mut acceptor.insert((scheme.clone(), context)).1
                    }
                };
                let step = match context.accept(&token) {
                    Ok(step) => step,
                    Err(error) => return refuse(reader, writer, &unauthorized(&[]), error).await,
                };
                let challenge = (!step.token.is_empty()).then(|| format!("{scheme} {}", base64::encode(&step.token)));
                if !step.complete {
                    let response = unauthorized(&[challenge.unwrap_or_else(|| scheme.clone())]);
                    if !echo {
                        let error = Error::protocol("an RPC proxy channel request in the middle of the authentication");
                        return refuse(reader, writer, &response, error).await;
                    }
                    head.skip_body(&mut reader).await?;
                    writer.write_all(&response).await?;
                    writer.flush().await?;
                    continue;
                }
                tracing::debug!(user = ?step.user, %scheme, "RPC proxy connection authenticated");
                authenticated = true;
                user = step.user;
                last_token = challenge;
            }

            if echo {
                head.skip_body(&mut reader).await?;
                writer.write_all(&echo_response(last_token.take().as_deref())).await?;
                writer.flush().await?;
                continue;
            }
            let first = tokio::time::timeout(REQUEST_TIMEOUT, read_pdu(&mut reader))
                .await
                .map_err(|_| Error::protocol("no RTS PDU in the RPC proxy channel request"))??;
            if !RtsPdu::is_rts(&first) {
                return Err(Error::protocol(
                    "the RPC proxy channel request does not start with an RTS PDU",
                ));
            }
            let rts = RtsPdu::decode(&first)?;
            let Some(connection) = rts.find(|c| match c {
                RtsCommand::Cookie(cookie) => Some(*cookie),
                _ => None,
            }) else {
                return Err(Error::protocol("an RTS PDU without a connection cookie"));
            };
            tracing::debug!(%connection, out, %server, port, "RPC proxy channel");
            let half = Half {
                reader,
                writer,
                out,
                server,
                port,
                user,
            };
            return self.pair(connection, half).await;
        }
        Err(Error::protocol("too many requests on the RPC proxy connection"))
    }

    async fn pair(&self, connection: Uuid, half: Half) -> Result<Option<ProxiedConnection>> {
        let other = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            match pending.remove(&connection) {
                Some(other) => other,
                None => {
                    if pending.len() >= MAX_PENDING {
                        return Err(Error::protocol("too many half-open RPC over HTTP virtual connections"));
                    }
                    pending.insert(connection, half);
                    return Ok(None);
                }
            }
        };
        let (out_half, in_half) = match (half.out, other.out) {
            (true, false) => (half, other),
            (false, true) => (other, half),
            _ => {
                return Err(Error::protocol(
                    "two channels of the same kind for one virtual connection",
                ));
            }
        };
        if out_half.user != in_half.user || out_half.server != in_half.server || out_half.port != in_half.port {
            return Err(Error::protocol(
                "the channels of a virtual connection differ in their user or server",
            ));
        }
        let Half {
            reader: out_reader,
            writer: mut out_writer,
            server,
            port,
            user,
            ..
        } = out_half;
        let mut response = format!(
            "HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: {OUT_CONTENT_LENGTH}\r\n\r\n"
        )
        .into_bytes();
        // CONN/A3, then CONN/C2 ([MS-RPCH] 2.2.4.4, 2.2.4.9).
        response.extend_from_slice(
            &RtsPdu::new(
                rts::flags::NONE,
                vec![RtsCommand::ConnectionTimeout(CONNECTION_TIMEOUT)],
            )
            .encode(),
        );
        response.extend_from_slice(
            &RtsPdu::new(
                rts::flags::NONE,
                vec![
                    RtsCommand::Version(rts::RTS_VERSION),
                    RtsCommand::ReceiveWindowSize(RECEIVE_WINDOW),
                    RtsCommand::ConnectionTimeout(CONNECTION_TIMEOUT),
                ],
            )
            .encode(),
        );
        out_writer.write_all(&response).await?;
        out_writer.flush().await?;
        // The OUT channel's request body is complete: the client sends nothing more on it.
        tokio::spawn(drain(out_reader));
        tracing::debug!(%connection, %server, port, "RPC over HTTP virtual connection through the proxy");
        Ok(Some(ProxiedConnection {
            transport: HttpServerTransport::new(in_half.reader, out_writer, in_half.writer),
            server,
            port,
            user,
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::parse_request_line;

    #[test]
    fn request_lines() {
        assert_eq!(
            parse_request_line("RPC_IN_DATA /rpc/rpcproxy.dll?server.example.com:593 HTTP/1.1").unwrap(),
            (false, String::from("server.example.com"), 593)
        );
        assert_eq!(
            parse_request_line("RPC_OUT_DATA /rpc/rpcproxy.dll?[::1]:6001 HTTP/1.1").unwrap(),
            (true, String::from("[::1]"), 6001)
        );
        assert!(parse_request_line("GET / HTTP/1.1").is_err());
        assert!(parse_request_line("RPC_IN_DATA /rpc/rpcproxy.dll HTTP/1.1").is_err());
        assert!(parse_request_line("RPC_IN_DATA /rpc/rpcproxy.dll?server HTTP/1.1").is_err());
    }
}
