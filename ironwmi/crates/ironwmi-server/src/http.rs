//! The HTTP side: one task per connection, `Negotiate` authentication, then encrypted SOAP messages.

use std::sync::{Arc, Mutex};

use ironwmi_wsman::encryption::{self, Protocol};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::ServerConfig;
use crate::auth::{Acceptor, AuthStep};
use crate::repository::Repository;
use crate::responder::Responder;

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

async fn read_request(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> std::io::Result<Option<HttpRequest>> {
    let end = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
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
    stream: &mut TcpStream,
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
    stream.write_all(&message).await
}

pub(crate) async fn serve(mut stream: TcpStream, config: Arc<ServerConfig>, repository: Arc<Mutex<Repository>>) {
    if let Err(error) = connection(&mut stream, &config, repository).await {
        tracing::debug!(%error, "WinRM connection ended");
    }
}

async fn connection(
    stream: &mut TcpStream,
    config: &ServerConfig,
    repository: Arc<Mutex<Repository>>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut acceptor: Option<Acceptor> = None;
    let mut authenticated = false;
    let mut responder = Responder::new(repository);
    let challenge = || vec![("WWW-Authenticate", "Negotiate".to_owned())];
    while let Some(request) = read_request(stream, &mut buffer).await? {
        if let Some(token) = request
            .header("authorization")
            .and_then(|v| v.strip_prefix("Negotiate "))
            .and_then(crate::base64::decode)
        {
            if acceptor.is_none() {
                acceptor = Acceptor::new(&token, &config.computer_name, &config.domain, &config.users).ok();
            }
            let Some(context) = acceptor.as_mut() else {
                write_response(stream, "500 Internal Server Error", &[], &[]).await?;
                continue;
            };
            match context.step(&token) {
                Ok(AuthStep::Continue(token)) => {
                    let header = format!("Negotiate {}", crate::base64::encode(&token));
                    write_response(stream, "401 Unauthorized", &[("WWW-Authenticate", header)], &[]).await?;
                }
                Ok(AuthStep::Done(token)) => {
                    authenticated = true;
                    let headers = if token.is_empty() {
                        Vec::new()
                    } else {
                        vec![(
                            "WWW-Authenticate",
                            format!("Negotiate {}", crate::base64::encode(&token)),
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
        let (Some(context), true) = (acceptor.as_mut(), authenticated) else {
            write_response(stream, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        };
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
        let response = responder.respond(&String::from_utf8_lossy(&plain));
        let status = if response.contains("<s:Fault>") {
            "500 Internal Server Error"
        } else {
            "200 OK"
        };
        let Ok((signature, sealed)) = context.seal(response.as_bytes()) else {
            write_response(stream, "500 Internal Server Error", &[], &[]).await?;
            continue;
        };
        let body = encryption::encode(Protocol::Spnego, response.len(), &signature, &sealed);
        write_response(
            stream,
            status,
            &[("Content-Type", Protocol::Spnego.content_type())],
            &body,
        )
        .await?;
    }
    Ok(())
}
