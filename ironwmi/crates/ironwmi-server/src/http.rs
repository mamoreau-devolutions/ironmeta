//! The HTTP side: one task per connection, `Negotiate` / `Kerberos` authentication, then encrypted SOAP
//! messages; `CredSSP`, then messages sealed with its TLS session; or Basic on each request, with plain SOAP
//! messages (HTTPS, or HTTP with `allow_unencrypted`).

use std::sync::Arc;

use ironwmi_wsman::encryption::{self, Protocol};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::auth::{Acceptor, AuthStep};
use crate::credssp::{CredSspAcceptor, CredSspStep};
use crate::{ClientIdentity, ServerConfig, Session};

struct HttpRequest {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The largest request head and body the server reads.
const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 16 * 1024 * 1024;

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

async fn read_request(stream: &mut impl Stream, buffer: &mut Vec<u8>) -> std::io::Result<Option<HttpRequest>> {
    let end = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buffer.len() > MAX_HEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = String::from_utf8_lossy(buffer.get(..end).unwrap_or_default()).into_owned();
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if length > MAX_BODY {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request body too large",
        ));
    }
    buffer.drain(..end + 4);
    while buffer.len() < length {
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let body = buffer.drain(..length).collect();
    Ok(Some(HttpRequest { headers, body }))
}

async fn write_response(
    stream: &mut impl Stream,
    status: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nServer: ironwmi-server\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut message = head.into_bytes();
    message.extend_from_slice(body);
    stream.write_all(&message).await?;
    // A WebSocket or TLS stream holds what is written until it is flushed.
    stream.flush().await
}

/// The TLS settings of an HTTPS server, and the `SEC_CHANNEL_BINDINGS` of its certificate.
pub(crate) struct Tls {
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
    pub(crate) bindings: Vec<u8>,
}

pub(crate) async fn serve(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    service: Arc<dyn crate::Service>,
    tls: Option<Arc<Tls>>,
) {
    let result = match tls {
        None => {
            let mut stream = stream;
            connection(&mut stream, &config, service.as_ref(), None).await
        }
        Some(tls) => match tls.acceptor.accept(stream).await {
            Ok(mut stream) => connection(&mut stream, &config, service.as_ref(), Some(&tls.bindings)).await,
            Err(error) => Err(error),
        },
    };
    if let Err(error) = result {
        tracing::debug!(%error, "WinRM connection ended");
    }
}

/// Answers the plain SOAP message `body` (HTTPS, or Basic over HTTP with `allow_unencrypted`); whether the
/// connection is then closed (`requests_per_connection` reached).
async fn respond_plain(
    stream: &mut impl Stream,
    session: &mut dyn Session,
    body: &[u8],
    config: &ServerConfig,
    served: &mut usize,
) -> std::io::Result<bool> {
    let response = session.respond(&String::from_utf8_lossy(body)).await;
    let status = if response.contains("<s:Fault>") {
        "500 Internal Server Error"
    } else {
        "200 OK"
    };
    let mut headers = vec![("Content-Type", "application/soap+xml;charset=UTF-8".to_owned())];
    *served += 1;
    let last = config.requests_per_connection.is_some_and(|max| *served >= max);
    if last {
        headers.push(("Connection", "close".to_owned()));
    }
    write_response(stream, status, &headers, response.as_bytes()).await?;
    Ok(last)
}

/// `bindings`: over HTTPS, the channel bindings of the certificate; messages are then not encrypted.
pub(crate) async fn connection(
    stream: &mut impl Stream,
    config: &ServerConfig,
    service: &dyn crate::Service,
    bindings: Option<&[u8]>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut acceptor: Option<Acceptor> = None;
    let mut authenticated = false;
    let mut session: Option<Box<dyn Session>> = None;
    // The client of a Basic session, which each request authenticates again.
    let mut basic_client: Option<ClientIdentity> = None;
    // A CredSSP context, and whether its client is authenticated.
    let mut credssp: Option<CredSspAcceptor> = None;
    let mut credssp_done = false;
    let basic_allowed = config.allow_basic && (bindings.is_some() || config.allow_unencrypted);
    let challenge = || {
        let mut headers = vec![("WWW-Authenticate", "Negotiate".to_owned())];
        if config.kerberos.is_some() {
            headers.push(("WWW-Authenticate", "Kerberos".to_owned()));
        }
        if config.credssp.is_some() {
            headers.push(("WWW-Authenticate", "CredSSP".to_owned()));
        }
        if basic_allowed {
            headers.push(("WWW-Authenticate", r#"Basic realm="WSMAN""#.to_owned()));
        }
        headers
    };
    let mut scheme = "Negotiate";
    let mut served = 0usize;
    loop {
        let request = match config.idle_timeout {
            Some(idle) => match tokio::time::timeout(idle, read_request(stream, &mut buffer)).await {
                Ok(request) => request?,
                Err(_) => {
                    tracing::debug!("closing an idle connection");
                    return Ok(());
                }
            },
            None => read_request(stream, &mut buffer).await?,
        };
        let Some(request) = request else { break };
        if !authenticated
            && request
                .header("wsmanidentify")
                .is_some_and(|v| v.eq_ignore_ascii_case("unauthenticated"))
            && let Some(response) = crate::responder::identify_response(&String::from_utf8_lossy(&request.body), false)
        {
            let content_type = ("Content-Type", "application/soap+xml;charset=UTF-8".to_owned());
            write_response(stream, "200 OK", &[content_type], response.as_bytes()).await?;
            continue;
        }
        let basic = request.header("authorization").and_then(|v| {
            v.split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
                .map(|(_, c)| c)
        });
        if let Some(credentials) = basic {
            let verified = if basic_allowed {
                crate::auth::verify_basic(config, credentials.trim())
            } else {
                None
            };
            let Some(verified) = verified else {
                tracing::debug!("Basic authentication refused");
                write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
                continue;
            };
            if basic_client.as_ref() != Some(&verified) {
                session = Some(service.session_for(&verified));
                basic_client = Some(verified);
            }
            // A Basic connection has no security context.
            acceptor = None;
            authenticated = false;
            credssp = None;
            credssp_done = false;
            let Some(session) = session.as_mut() else { continue };
            if respond_plain(stream, session.as_mut(), &request.body, config, &mut served).await? {
                return Ok(());
            }
            continue;
        }
        let credssp_records = request
            .header("authorization")
            .and_then(|v| v.strip_prefix("CredSSP "))
            .and_then(crate::base64::decode);
        if let (Some(records), Some(certificate)) = (credssp_records, config.credssp.as_ref()) {
            if credssp_done || credssp.is_none() {
                credssp = CredSspAcceptor::new(certificate, config)
                    .inspect_err(|error| tracing::debug!(%error, "no CredSSP context"))
                    .ok();
                credssp_done = false;
            }
            let Some(context) = credssp.as_mut() else {
                write_response(stream, "500 Internal Server Error", &[], &[]).await?;
                continue;
            };
            match context.step(&records, config) {
                Ok(CredSspStep::Continue(records)) => {
                    let header = format!("CredSSP {}", crate::base64::encode(&records));
                    write_response(stream, "401 Unauthorized", &[("WWW-Authenticate", header)], &[]).await?;
                }
                Ok(CredSspStep::Done(identity, records)) => {
                    credssp_done = true;
                    acceptor = None;
                    authenticated = false;
                    basic_client = None;
                    session = Some(service.session_for(&identity));
                    let headers = if records.is_empty() {
                        Vec::new()
                    } else {
                        vec![(
                            "WWW-Authenticate",
                            format!("CredSSP {}", crate::base64::encode(&records)),
                        )]
                    };
                    write_response(stream, "200 OK", &headers, &[]).await?;
                }
                Err(error) => {
                    tracing::debug!(%error, "CredSSP authentication failed");
                    credssp = None;
                    write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
                }
            }
            continue;
        }
        if credssp_done && let (Some(context), Some(session)) = (credssp.as_mut(), session.as_mut()) {
            let content_type = request.header("content-type").unwrap_or_default();
            if bindings.is_some() && content_type.starts_with("application/soap+xml") {
                if respond_plain(stream, session.as_mut(), &request.body, config, &mut served).await? {
                    return Ok(());
                }
                continue;
            }
            if !content_type.starts_with("multipart/") {
                write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
                continue;
            }
            let Ok(plain) = context.unseal(&request.body) else {
                write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
                continue;
            };
            let response = session.respond(&String::from_utf8_lossy(&plain)).await;
            let status = if response.contains("<s:Fault>") {
                "500 Internal Server Error"
            } else {
                "200 OK"
            };
            let Ok((body, content_type)) = context.seal(response.as_bytes()) else {
                write_response(stream, "500 Internal Server Error", &[], &[]).await?;
                continue;
            };
            let mut headers = vec![("Content-Type", content_type)];
            served += 1;
            let last = config.requests_per_connection.is_some_and(|max| served >= max);
            if last {
                headers.push(("Connection", "close".to_owned()));
            }
            write_response(stream, status, &headers, &body).await?;
            if last {
                return Ok(());
            }
            continue;
        }
        let authorization = request.header("authorization").and_then(|v| {
            v.strip_prefix("Negotiate ")
                .map(|t| ("Negotiate", t))
                .or_else(|| v.strip_prefix("Kerberos ").map(|t| ("Kerberos", t)))
        });
        if let Some((given_scheme, token)) = authorization
            && let Some(token) = crate::base64::decode(token)
        {
            if acceptor.is_none() {
                scheme = given_scheme;
                let kerberos = config.kerberos.as_ref();
                acceptor = Acceptor::new(&token, &config.computer_name, &config.domain, &config.users, kerberos)
                    .inspect_err(|error| tracing::debug!(%error, "no security context"))
                    .ok();
            }
            let Some(context) = acceptor.as_mut() else {
                write_response(stream, "500 Internal Server Error", &[], &[]).await?;
                continue;
            };
            let unbound = config.require_channel_binding
                && bindings.is_some()
                && matches!(crate::auth::ntlm_channel_binding(&token), Some(None));
            let step = if unbound {
                Err(sspi::Error::new(sspi::ErrorKind::LogonDenied, "no channel binding"))
            } else {
                context.step(&token, bindings)
            };
            match step {
                Ok(AuthStep::Continue(token)) => {
                    let header = format!("{scheme} {}", crate::base64::encode(&token));
                    write_response(stream, "401 Unauthorized", &[("WWW-Authenticate", header)], &[]).await?;
                }
                Ok(AuthStep::Done(token)) => {
                    let Some(identity) = context.identity().cloned() else {
                        tracing::debug!("authenticated without an identity");
                        acceptor = None;
                        write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
                        continue;
                    };
                    authenticated = true;
                    basic_client = None;
                    credssp = None;
                    credssp_done = false;
                    session = Some(service.session_for(&identity));
                    let headers = if token.is_empty() {
                        Vec::new()
                    } else {
                        vec![(
                            "WWW-Authenticate",
                            format!("{scheme} {}", crate::base64::encode(&token)),
                        )]
                    };
                    write_response(stream, "200 OK", &headers, &[]).await?;
                }
                Err(error) => {
                    tracing::debug!(%error, "authentication failed");
                    acceptor = None;
                    write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
                }
            }
            continue;
        }
        let (Some(context), Some(session), true) = (acceptor.as_mut(), session.as_mut(), authenticated) else {
            write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        };
        if bindings.is_some()
            && request
                .header("content-type")
                .is_some_and(|t| t.starts_with("application/soap+xml"))
        {
            // HTTPS: TLS protects the messages.
            if respond_plain(stream, session.as_mut(), &request.body, config, &mut served).await? {
                return Ok(());
            }
            continue;
        }
        if !request
            .header("content-type")
            .is_some_and(|t| t.starts_with("multipart/encrypted"))
        {
            // Unencrypted messages are refused over HTTP, as WinRM's AllowUnencrypted=false.
            write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        }
        let Ok(part) = encryption::decode(&request.body) else {
            write_response(stream, "400 Bad Request", &[], &[]).await?;
            continue;
        };
        let Ok(mut plain) = context.unseal(part.signature, part.sealed) else {
            write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        };
        plain.truncate(part.plain_length);
        let response = session.respond(&String::from_utf8_lossy(&plain)).await;
        let status = if response.contains("<s:Fault>") {
            "500 Internal Server Error"
        } else {
            "200 OK"
        };
        let Ok((signature, sealed)) = context.seal(response.as_bytes()) else {
            write_response(stream, "500 Internal Server Error", &[], &[]).await?;
            continue;
        };
        let protocol = if context.is_raw_kerberos() {
            Protocol::Kerberos
        } else {
            Protocol::Spnego
        };
        let body = encryption::encode(protocol, response.len(), &signature, &sealed);
        let mut headers = vec![("Content-Type", protocol.content_type())];
        served += 1;
        let last = config.requests_per_connection.is_some_and(|max| served >= max);
        if last {
            headers.push(("Connection", "close".to_owned()));
        }
        write_response(stream, status, &headers, &body).await?;
        if last {
            return Ok(());
        }
    }
    Ok(())
}
