//! The HTTP side: one task per connection, `Negotiate` / `Kerberos` authentication, then encrypted SOAP
//! messages; `CredSSP`, then messages sealed with its TLS session; or Basic on each request, with plain SOAP
//! messages (HTTPS, or HTTP with `allow_unencrypted`).

use core::pin::Pin;
use core::task::Poll;
use std::sync::Arc;
use std::time::Duration;

use ironwmi_winrm::digest::{Answer, Challenge};
use ironwmi_wsman::Fault;
use ironwmi_wsman::encryption::{self, Protocol};
use ironwmi_wsman::inspect::fault_envelope;
use ironwmi_wsman::robust::{self, RobustOperation};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;

use crate::auth::{Acceptor, AuthStep};
use crate::credssp::{CredSspAcceptor, CredSspStep};
use crate::robust::{Begun, Link};
use crate::{ClientIdentity, ServerConfig, Session};

struct HttpRequest {
    method: String,
    target: String,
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

/// The largest `Identify` read of a client that is not authenticated.
const MAX_IDENTIFY: usize = 16 * 1024;

/// A request that the server cannot take as HTTP, with the status that says so: the source of the [`std::io::Error`].
#[derive(Debug)]
struct Refusal {
    status: &'static str,
    message: &'static str,
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message)
    }
}

impl core::error::Error for Refusal {}

fn refusal(status: &'static str, message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, Refusal { status, message })
}

fn bad_request(message: &'static str) -> std::io::Error {
    refusal("400 Bad Request", message)
}

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

async fn read_request(stream: &mut impl Stream, buffer: &mut Vec<u8>) -> std::io::Result<Option<HttpRequest>> {
    // What was looked at already: a client that sends an octet at a time costs no more than another.
    let mut scanned = 0;
    let end = loop {
        let new = buffer.get(scanned..).unwrap_or_default();
        if let Some(end) = new.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + scanned;
        }
        scanned = buffer.len().saturating_sub(3);
        if buffer.len() > MAX_HEAD {
            return Err(refusal("431 Request Header Fields Too Large", "request head too large"));
        }
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = String::from_utf8_lossy(buffer.get(..end).unwrap_or_default()).into_owned();
    let request = read_head(&head)?;
    let length = body_length(&request.headers)?;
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
    Ok(Some(HttpRequest { body, ..request }))
}

/// A request without its body. What others could read differently is refused (RFC 9112 2.2,
/// 3 and 5): a line feed alone, white space before the colon or at the start of a line. With a proxy in front that reads
/// another `Content-Length` there, a request could smuggle another past it.
fn read_head(head: &str) -> std::io::Result<HttpRequest> {
    let mut lines = head.split("\r\n");
    if lines.clone().any(|line| line.contains(['\r', '\n', '\0'])) {
        return Err(bad_request("a control character in the request head"));
    }
    let fields: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
    let (method, target) = match fields.as_slice() {
        [method, target, version] if !method.is_empty() && version.starts_with("HTTP/1.") => (method, target),
        _ => return Err(bad_request("malformed request line")),
    };
    let headers = lines
        .map(|line| {
            line.split_once(':')
                .filter(|(name, _)| !name.is_empty() && !name.contains([' ', '\t']))
                .map(|(name, value)| (name.to_owned(), value.trim_matches([' ', '\t']).to_owned()))
                .ok_or_else(|| bad_request("malformed header field"))
        })
        .collect::<std::io::Result<_>>()?;
    Ok(HttpRequest {
        method: (*method).to_owned(),
        target: (*target).to_owned(),
        headers,
        body: Vec::new(),
    })
}

/// The body length of a request with `headers` (RFC 9112 6.3). The server reads only `Content-Length`
/// framing, so it refuses `Transfer-Encoding` (it would read a chunked body as the next request) and a
/// `Content-Length` that does not parse or that differs between two fields: framed differently by a proxy in
/// front, such a request would smuggle another past it. One that is longer than [`MAX_BODY`] is refused too.
fn body_length(headers: &[(String, String)]) -> std::io::Result<usize> {
    if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding")) {
        return Err(refusal("501 Not Implemented", "Transfer-Encoding is not supported"));
    }
    let mut length = None;
    for (_, value) in headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("content-length")) {
        // `1*DIGIT` only: `usize::from_str` would also take a leading `+`.
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad_request("invalid Content-Length"));
        }
        // Only digits: what does not parse is too large.
        let value = value
            .parse::<usize>()
            .ok()
            .filter(|length| *length <= MAX_BODY)
            .ok_or_else(|| refusal("413 Content Too Large", "request body too large"))?;
        if length.is_some_and(|length| length != value) {
            return Err(bad_request("conflicting Content-Length fields"));
        }
        length = Some(value);
    }
    Ok(length.unwrap_or(0))
}

/// The octets of an answer that the client must take within the idle timeout.
const WRITE_SIZE: usize = 64 * 1024;

/// A write that the client must take in time: the connection, and what its session holds, would stay for ever.
async fn within(idle: Option<Duration>, write: impl Future<Output = std::io::Result<()>>) -> std::io::Result<()> {
    match idle {
        Some(idle) => tokio::time::timeout(idle, write).await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the client did not read its answer in time",
            ))
        }),
        None => write.await,
    }
}

/// The head of an answer, whose body has the framing of `length`.
fn head(status: &str, length: &str, headers: &[(&str, String)]) -> String {
    let mut head = format!("HTTP/1.1 {status}\r\nServer: ironwmi-server\r\n{length}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    head
}

async fn write_response(
    stream: &mut impl Stream,
    idle: Option<Duration>,
    status: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut message = head(status, &format!("Content-Length: {}", body.len()), headers).into_bytes();
    message.extend_from_slice(body);
    write(stream, idle, &message).await
}

async fn write(stream: &mut impl Stream, idle: Option<Duration>, message: &[u8]) -> std::io::Result<()> {
    // In parts, so that the limit is on a client that stops reading, not on one that is slow.
    for part in message.chunks(WRITE_SIZE) {
        within(idle, stream.write_all(part)).await?;
    }
    // A WebSocket or TLS stream holds what is written until it is flushed.
    within(idle, stream.flush()).await
}

/// How long the client may take to give a sign of life, after the server ended the connection.
pub(crate) const ENDING_TIMEOUT: Duration = Duration::from_secs(5);

/// How long it may take in all to close it.
const MAX_ENDING: Duration = Duration::from_secs(30);

/// Ends the sending half of `stream`, then reads until the client closes the connection too: for [`ENDING_TIMEOUT`] after
/// the last sign of life, and for [`MAX_ENDING`] at most. A socket that is closed before everything was read, or that gets something afterwards, resets the connection,
/// and an answer that is still on its way is lost.
async fn end(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let mut buffer = [0u8; 8192];
    let (mut is_shut, mut has_left) = (false, false);
    let mut silence = core::pin::pin!(tokio::time::sleep(ENDING_TIMEOUT));
    // Both at once: a client may write before it reads again.
    let ending = core::future::poll_fn(|cx| {
        let mut is_alive = false;
        if !is_shut {
            match Pin::new(&mut *stream).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => (is_shut, is_alive) = (true, true),
                Poll::Ready(Err(_)) => return Poll::Ready(true),
                Poll::Pending => {}
            }
        }
        while !has_left {
            let mut read = ReadBuf::new(&mut buffer);
            match Pin::new(&mut *stream).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => (has_left, is_alive) = (read.filled().is_empty(), true),
                Poll::Ready(Err(_)) => return Poll::Ready(true),
                Poll::Pending => break,
            }
        }
        if is_shut && has_left {
            return Poll::Ready(true);
        }
        if is_alive {
            silence.as_mut().reset(tokio::time::Instant::now() + ENDING_TIMEOUT);
        }
        silence.as_mut().poll(cx).map(|()| false)
    });
    if !tokio::time::timeout(MAX_ENDING, ending).await.unwrap_or(false) {
        tracing::debug!("the client did not close the connection in time");
    }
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
        // The handshake is bounded like a request: a client that connects and sends nothing must not hold the
        // connection (idle_timeout only starts once the handshake is over).
        Some(tls) => {
            let handshake = tls.acceptor.accept(stream).into_fallible();
            let handshake = match config.idle_timeout {
                Some(idle) => tokio::time::timeout(idle, handshake).await.ok(),
                None => Some(handshake.await),
            };
            match handshake {
                Some(Ok(mut stream)) => connection(&mut stream, &config, service.as_ref(), Some(&tls.bindings)).await,
                Some(Err((error, mut stream))) => {
                    // The client learns why from the alert.
                    end(&mut stream).await;
                    Err(error)
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TLS handshake timed out",
                )),
            }
        }
    };
    if let Err(error) = result {
        tracing::debug!(%error, "WinRM connection ended");
    }
}

/// Reads what the client sends before it has its answer into `buffer`, up to the size of one request, until it goes away.
async fn left(stream: &mut impl Stream, buffer: &mut Vec<u8>) -> std::io::Error {
    loop {
        // One that sends more does not wait for its answers, and could hide that it left.
        if buffer.len() > MAX_HEAD + MAX_BODY {
            return std::io::Error::new(std::io::ErrorKind::InvalidData, "too many requests before an answer");
        }
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) => return std::io::ErrorKind::ConnectionAborted.into(),
            Ok(n) => buffer.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(error) => return error,
        }
    }
}

/// The result of `answer`, unless the client goes away before.
async fn unless_left<T>(
    stream: &mut impl Stream,
    buffer: &mut Vec<u8>,
    answer: impl Future<Output = T>,
) -> std::io::Result<T> {
    let mut left = core::pin::pin!(left(stream, buffer));
    let mut answer = core::pin::pin!(answer);
    core::future::poll_fn(|cx| {
        if let Poll::Ready(answer) = answer.as_mut().poll(cx) {
            return Poll::Ready(Ok(answer));
        }
        left.as_mut().poll(cx).map(Err)
    })
    .await
}

/// How the answers of a connection are protected.
enum Protection<'a> {
    /// By TLS, or not at all.
    Outside,
    Context(&'a mut Acceptor),
    CredSsp(&'a mut CredSspAcceptor),
}

impl Protection<'_> {
    /// The body of `envelope`, and its content type.
    fn seal(&mut self, envelope: &str) -> std::io::Result<(Vec<u8>, String)> {
        match self {
            Self::Outside => Ok((
                envelope.as_bytes().to_vec(),
                "application/soap+xml;charset=UTF-8".to_owned(),
            )),
            Self::Context(context) => {
                let (signature, sealed) = context.seal(envelope.as_bytes()).map_err(std::io::Error::other)?;
                let protocol = if context.is_raw_kerberos() {
                    Protocol::Kerberos
                } else {
                    Protocol::Spnego
                };
                let body = encryption::encode(protocol, envelope.len(), &signature, &sealed);
                Ok((body, protocol.content_type()))
            }
            Self::CredSsp(context) => context.seal(envelope.as_bytes()).map_err(std::io::Error::other),
        }
    }
}

/// What the messages of a connection are answered with.
struct Talk<'a> {
    config: &'a ServerConfig,
    session: Option<Box<dyn Session>>,
    /// Whose session it is.
    client: Option<ClientIdentity>,
    /// The last request, when it outlives the connection.
    link: Option<Link>,
    served: usize,
}

impl Talk<'_> {
    fn open(&mut self, service: &dyn crate::Service, client: &ClientIdentity) {
        self.session = Some(service.session_for(client));
        self.client = Some(client.clone());
    }

    fn close(&mut self) {
        self.session = None;
        self.client = None;
    }

    /// Answers a message, with `headers` besides those of the message; whether the connection is then closed
    /// ([`ServerConfig::requests_per_connection`] reached). An answer that cannot be protected ends the connection.
    async fn answer(
        &mut self,
        stream: &mut impl Stream,
        buffer: &mut Vec<u8>,
        message: &[u8],
        mut protection: Protection<'_>,
        mut headers: Vec<(&'static str, String)>,
    ) -> std::io::Result<bool> {
        self.served += 1;
        let last = self
            .config
            .requests_per_connection
            .is_some_and(|max| self.served >= max);
        if last {
            headers.push(("Connection", "close".to_owned()));
        }
        // The client has its last answer, then.
        if let Some(link) = self.link.take() {
            link.forget();
        }
        let idle = self.config.idle_timeout;
        let mut envelope = envelope_text(message);
        let taken = robust::take_operation(&envelope);
        let operation = match taken {
            // It may have run before the connection was lost: nothing here can tell.
            Ok(Some((operation, _))) if operation.is_repeated && self.config.robust.is_none() => {
                let refusal = refusing(
                    &envelope,
                    "s:MustUnderstand",
                    None,
                    "this server has no robust connections",
                );
                return write_message(stream, idle, &mut protection, headers, &refusal)
                    .await
                    .map(|()| last);
            }
            Ok(Some((operation, rest))) => {
                envelope = rest;
                self.config.robust.as_ref().map(|robust| (robust, operation))
            }
            Ok(None) => None,
            Err(error) => {
                let refusal = refuse_operation(&envelope, &error.to_string());
                return write_message(stream, idle, &mut protection, headers, &refusal)
                    .await
                    .map(|()| last);
            }
        };
        let (Some(session), Some(client)) = (self.session.as_mut(), self.client.as_ref()) else {
            return Err(std::io::Error::other("no session"));
        };
        let Some((robust, operation)) = operation else {
            let mut answer = unless_left(stream, buffer, session.respond(&envelope)).await?;
            without_operation(&mut answer);
            write_message(stream, idle, &mut protection, headers, &answer).await?;
            return Ok(last);
        };
        let named = |answer: &str| {
            let mut answer = answer.to_owned();
            without_operation(&mut answer);
            let operation = RobustOperation {
                is_repeated: false,
                ..operation.clone()
            };
            robust::put_operation(&answer, &operation).unwrap_or(answer)
        };
        match robust.begin(client, &operation) {
            Begun::Refused => {
                let refusal = refuse_operation(&envelope, "another request has this OperationID");
                write_message(stream, idle, &mut protection, headers, &refusal).await?;
            }
            Begun::New(link) => {
                let Some(session) = self.session.take() else {
                    return Err(std::io::Error::other("no session"));
                };
                let link = self.link.insert(link);
                let session = link.run(session, envelope);
                let answer = unless_left(stream, buffer, link.answer()).await??;
                self.session = Some(session.await.map_err(std::io::Error::other)?);
                write_message(stream, idle, &mut protection, headers, &named(&answer)).await?;
            }
            Begun::Known(link) => {
                tracing::debug!("a client came back for its answer");
                let link = self.link.insert(link);
                let acknowledge = robust::acknowledge(&operation, &ironwmi_winrm::new_message_id());
                let (chunk, mut content_type) = protection.seal(&acknowledge)?;
                if matches!(protection, Protection::CredSsp(_)) {
                    content_type = content_type.replace("multipart/encrypted", "multipart/x-multi-encrypted");
                }
                headers.push(("Content-Type", content_type));
                let mut start = head("200 OK", "Transfer-Encoding: chunked", &headers).into_bytes();
                start.extend(chunked(&chunk));
                write(stream, idle, &start).await?;
                let answer = unless_left(stream, buffer, link.answer()).await??;
                let mut end = chunked(&protection.seal(&named(&answer))?.0);
                end.extend_from_slice(b"0\r\n\r\n");
                write(stream, idle, &end).await?;
            }
        }
        Ok(last)
    }
}

/// A chunk of a body (RFC 9112 7.1).
fn chunked(data: &[u8]) -> Vec<u8> {
    let mut chunk = format!("{:x}\r\n", data.len()).into_bytes();
    chunk.extend_from_slice(data);
    chunk.extend_from_slice(b"\r\n");
    chunk
}

/// The operation of an answer that a service got from another server is not the client's.
fn without_operation(answer: &mut String) {
    if answer.contains("OperationID")
        && let Ok(Some((_, rest))) = robust::take_operation(answer)
    {
        *answer = rest;
    }
}

fn refuse_operation(envelope: &str, reason: &str) -> String {
    refusing(envelope, "s:Sender", Some("a:InvalidMessageInformationHeader"), reason)
}

/// The fault that answers `envelope`.
fn refusing(envelope: &str, code: &str, subcode: Option<&str>, reason: &str) -> String {
    let message_id = ironwmi_wsman::xml::parse(envelope)
        .ok()
        .and_then(|e| Some(e.path(&["Header", "MessageID"])?.text.trim().to_owned()));
    let fault = Fault {
        code: code.to_owned(),
        subcode: subcode.map(str::to_owned),
        reason: reason.to_owned(),
        wsman_code: None,
        message: None,
        cim_error: None,
    };
    fault_envelope(&message_id.unwrap_or_default(), &fault)
}

/// Writes one envelope as the answer.
async fn write_message(
    stream: &mut impl Stream,
    idle: Option<Duration>,
    protection: &mut Protection<'_>,
    mut headers: Vec<(&'static str, String)>,
    envelope: &str,
) -> std::io::Result<()> {
    let status = if envelope.contains("<s:Fault>") {
        "500 Internal Server Error"
    } else {
        "200 OK"
    };
    let (body, content_type) = protection.seal(envelope)?;
    headers.insert(0, ("Content-Type", content_type));
    write_response(stream, idle, status, &headers, &body).await
}

/// `bindings`: over HTTPS, the channel bindings of the certificate; messages are then not encrypted.
pub(crate) async fn connection(
    stream: &mut impl Stream,
    config: &ServerConfig,
    service: &dyn crate::Service,
    bindings: Option<&[u8]>,
) -> std::io::Result<()> {
    let result = requests(stream, config, service, bindings).await;
    if let Err(error) = &result
        && let Some(refusal) = error.get_ref().and_then(|e| e.downcast_ref::<Refusal>())
    {
        // Where the next request starts is not known.
        let headers = [("Connection", "close".to_owned())];
        write_response(stream, config.idle_timeout, refusal.status, &headers, &[]).await?;
    }
    // Not a client that left, or that does not read. The session is over already.
    if !matches!(&result, Err(error) if error.kind() != std::io::ErrorKind::InvalidData) {
        end(stream).await;
    }
    result
}

/// Answers the requests of a client until it leaves, or the server ends the connection.
async fn requests(
    stream: &mut impl Stream,
    config: &ServerConfig,
    service: &dyn crate::Service,
    bindings: Option<&[u8]>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut acceptor: Option<Acceptor> = None;
    let mut authenticated = false;
    let mut talk = Talk {
        config,
        session: None,
        client: None,
        link: None,
        served: 0,
    };
    // The client of a Basic or Digest session, which each request authenticates again.
    let mut basic_client: Option<ClientIdentity> = None;
    // A CredSSP context, and whether its client is authenticated.
    let mut credssp: Option<CredSspAcceptor> = None;
    let mut credssp_done = false;
    let basic_allowed = config.allow_basic && (bindings.is_some() || config.allow_unencrypted);
    let digest_allowed = config.allow_digest && (bindings.is_some() || config.allow_unencrypted);
    // Of this connection only: a client that comes back with the nonce of another one is told that it is stale.
    let digest = Challenge::md5("WSMAN", ironwmi_winrm::new_message_id());
    let mut digest_count = 0;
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
        if digest_allowed {
            headers.push(("WWW-Authenticate", digest.clone().with_sha256().header()));
            headers.push(("WWW-Authenticate", digest.header()));
        }
        headers
    };
    let mut scheme = "Negotiate";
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
        // The final token of an authentication whose request also carries the first message, for its response.
        let mut auth_headers: Vec<(&'static str, String)> = Vec::new();
        if !authenticated
            && request.body.len() <= MAX_IDENTIFY
            && request
                .header("wsmanidentify")
                .is_some_and(|v| v.eq_ignore_ascii_case("unauthenticated"))
            && let Some(response) = crate::responder::identify_response(&envelope_text(&request.body), false)
        {
            let content_type = ("Content-Type", "application/soap+xml;charset=UTF-8".to_owned());
            write_response(
                stream,
                config.idle_timeout,
                "200 OK",
                &[content_type],
                response.as_bytes(),
            )
            .await?;
            continue;
        }
        let answer = request
            .header("authorization")
            .filter(|_| digest_allowed)
            .and_then(Answer::parse);
        let basic = request.header("authorization").and_then(|v| {
            v.split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
                .map(|(_, c)| c)
        });
        if basic.is_some() || answer.is_some() {
            let mut stale = false;
            let verified = match (basic, &answer) {
                (Some(credentials), _) if basic_allowed => crate::auth::verify_basic(config, credentials.trim()),
                (None, Some(answer)) if answer.nonce() != digest.nonce() || answer.count() <= digest_count => {
                    stale = true;
                    None
                }
                (None, Some(answer)) => [digest.clone(), digest.clone().with_sha256()]
                    .iter()
                    .find_map(|c| crate::auth::verify_digest(config, c, answer, &request.method, &request.target))
                    .inspect(|_| digest_count = answer.count()),
                _ => None,
            };
            let Some(verified) = verified else {
                tracing::debug!(stale, "Basic or Digest authentication refused");
                let headers = if stale {
                    vec![
                        ("WWW-Authenticate", digest.clone().with_sha256().stale().header()),
                        ("WWW-Authenticate", digest.clone().stale().header()),
                    ]
                } else {
                    challenge()
                };
                write_response(stream, config.idle_timeout, "401 Unauthorized", &headers, &[]).await?;
                continue;
            };
            if answer.is_some() && request.body.is_empty() {
                // A client that only checks its password.
                write_response(stream, config.idle_timeout, "400 Bad Request", &[], &[]).await?;
                continue;
            }
            if basic_client.as_ref() != Some(&verified) {
                talk.open(service, &verified);
                basic_client = Some(verified);
            }
            // A Basic or Digest connection has no security context.
            acceptor = None;
            authenticated = false;
            credssp = None;
            credssp_done = false;
            if talk
                .answer(stream, &mut buffer, &request.body, Protection::Outside, Vec::new())
                .await?
            {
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
                write_response(stream, config.idle_timeout, "500 Internal Server Error", &[], &[]).await?;
                continue;
            };
            match context.step(&records, config) {
                Ok(CredSspStep::Continue(records)) => {
                    let header = format!("CredSSP {}", crate::base64::encode(&records));
                    write_response(
                        stream,
                        config.idle_timeout,
                        "401 Unauthorized",
                        &[("WWW-Authenticate", header)],
                        &[],
                    )
                    .await?;
                }
                Ok(CredSspStep::Done(identity, records)) => {
                    credssp_done = true;
                    acceptor = None;
                    authenticated = false;
                    basic_client = None;
                    talk.open(service, &identity);
                    let headers = if records.is_empty() {
                        Vec::new()
                    } else {
                        vec![(
                            "WWW-Authenticate",
                            format!("CredSSP {}", crate::base64::encode(&records)),
                        )]
                    };
                    // A Windows client sends its first message, encrypted, with its credentials.
                    let content_type = request.header("content-type").unwrap_or_default();
                    if content_type.starts_with("multipart/") && !request.body.is_empty() {
                        let Some(message) = open_credssp(context, &request.body) else {
                            write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
                            continue;
                        };
                        if talk
                            .answer(stream, &mut buffer, &message, Protection::CredSsp(context), headers)
                            .await?
                        {
                            return Ok(());
                        }
                        continue;
                    }
                    write_response(stream, config.idle_timeout, "200 OK", &headers, &[]).await?;
                }
                Err(error) => {
                    tracing::debug!(%error, "CredSSP authentication failed");
                    credssp = None;
                    write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
                }
            }
            continue;
        }
        if credssp_done && let Some(context) = credssp.as_mut() {
            let content_type = request.header("content-type").unwrap_or_default();
            if bindings.is_some() && content_type.starts_with("application/soap+xml") {
                if talk
                    .answer(stream, &mut buffer, &request.body, Protection::Outside, Vec::new())
                    .await?
                {
                    return Ok(());
                }
                continue;
            }
            if !content_type.starts_with("multipart/") {
                tracing::debug!(content_type, "CredSSP: a message neither encrypted nor over HTTPS");
                write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
                continue;
            }
            let Some(message) = open_credssp(context, &request.body) else {
                write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
                continue;
            };
            if talk
                .answer(stream, &mut buffer, &message, Protection::CredSsp(context), Vec::new())
                .await?
            {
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
            // A client may authenticate again on a connection it authenticated (Windows' WinRM client does): a
            // new exchange, with a new context; the finished one answered it with an NTLM state error.
            if authenticated {
                acceptor = None;
                authenticated = false;
                talk.close();
            }
            if acceptor.is_none() {
                scheme = given_scheme;
                let kerberos = config.kerberos.as_ref();
                acceptor = Acceptor::new(&token, &config.computer_name, &config.domain, &config.users, kerberos)
                    .inspect_err(|error| tracing::debug!(%error, "no security context"))
                    .ok();
            }
            let Some(context) = acceptor.as_mut() else {
                write_response(stream, config.idle_timeout, "500 Internal Server Error", &[], &[]).await?;
                continue;
            };
            let unbound = config.require_channel_binding
                && bindings.is_some()
                && (matches!(crate::auth::ntlm_channel_binding(&token), Some(None))
                    || config.kerberos.as_ref().is_some_and(|kerberos| {
                        matches!(
                            crate::auth::kerberos_channel_binding(&token, &kerberos.service_keys()),
                            Some(None)
                        )
                    }));
            let step = if unbound {
                Err(sspi::Error::new(sspi::ErrorKind::LogonDenied, "no channel binding"))
            } else {
                context.step(&token, bindings)
            };
            match step {
                Ok(AuthStep::Continue(token)) => {
                    let header = format!("{scheme} {}", crate::base64::encode(&token));
                    write_response(
                        stream,
                        config.idle_timeout,
                        "401 Unauthorized",
                        &[("WWW-Authenticate", header)],
                        &[],
                    )
                    .await?;
                }
                Ok(AuthStep::Done(token)) => {
                    let Some(identity) = context.identity().cloned() else {
                        tracing::debug!("authenticated without an identity");
                        acceptor = None;
                        write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
                        continue;
                    };
                    authenticated = true;
                    basic_client = None;
                    credssp = None;
                    credssp_done = false;
                    talk.open(service, &identity);
                    let headers = if token.is_empty() {
                        Vec::new()
                    } else {
                        vec![(
                            "WWW-Authenticate",
                            format!("{scheme} {}", crate::base64::encode(&token)),
                        )]
                    };
                    if request.body.is_empty() {
                        write_response(stream, config.idle_timeout, "200 OK", &headers, &[]).await?;
                    } else {
                        // Windows' client sends its first message with its last token: answered below. The empty
                        // success it was given read as an empty result, and its next message, sealed with the
                        // next sequence number, could not be unsealed.
                        auth_headers = headers;
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, "authentication failed");
                    acceptor = None;
                    write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
                }
            }
            if !(authenticated && !request.body.is_empty()) {
                continue;
            }
        }
        let (Some(context), true) = (acceptor.as_mut(), authenticated) else {
            write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        };
        if bindings.is_some()
            && request
                .header("content-type")
                .is_some_and(|t| t.starts_with("application/soap+xml"))
        {
            // HTTPS: TLS protects the messages.
            if talk
                .answer(stream, &mut buffer, &request.body, Protection::Outside, auth_headers)
                .await?
            {
                return Ok(());
            }
            continue;
        }
        if !request
            .header("content-type")
            .is_some_and(|t| t.starts_with("multipart/encrypted"))
        {
            // Unencrypted messages are refused over HTTP, as WinRM's AllowUnencrypted=false.
            write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        }
        let Ok(part) = encryption::decode(&request.body) else {
            write_response(stream, config.idle_timeout, "400 Bad Request", &[], &[]).await?;
            continue;
        };
        let Ok(mut plain) = context.unseal(part.signature, part.sealed) else {
            write_response(stream, config.idle_timeout, "401 Unauthorized", &challenge(), &[]).await?;
            continue;
        };
        plain.truncate(part.plain_length);
        if talk
            .answer(stream, &mut buffer, &plain, Protection::Context(context), auth_headers)
            .await?
        {
            return Ok(());
        }
    }
    Ok(())
}

/// What the CredSSP-encrypted message `body` holds; none when it cannot be read (the client is then asked to authenticate
/// again).
fn open_credssp(context: &mut CredSspAcceptor, body: &[u8]) -> Option<Vec<u8>> {
    context
        .unseal(body)
        .inspect_err(|error| tracing::debug!(%error, length = body.len(), "CredSSP: cannot unseal"))
        .ok()
}

/// The text of a request envelope: UTF-8, or UTF-16 after its byte order mark, as Windows clients send
/// encrypted messages.
fn envelope_text(body: &[u8]) -> String {
    let utf16 = |bytes: &[u8], from: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|pair| from(*pair)).collect();
        String::from_utf16_lossy(&units)
    };
    match body {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(body).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{body_length, envelope_text};

    const ANSWER: usize = 1024 * 1024;

    struct Big;

    impl crate::Service for Big {
        fn session(&self, _user: &str) -> Box<dyn crate::Session> {
            Box::new(Big)
        }
    }

    impl crate::Session for Big {
        fn respond<'a>(&'a mut self, _envelope: &'a str) -> crate::BoxFuture<'a, String> {
            Box::pin(async { "x".repeat(ANSWER) })
        }
    }

    /// Asks for 1 MiB over a pipe that holds 64 KiB.
    async fn ask(idle: std::time::Duration) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<std::io::Result<()>>) {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let serving = tokio::spawn(async move {
            let mut config = crate::ServerConfig::with_user("alice", "secret");
            config.allow_basic = true;
            config.allow_unencrypted = true;
            config.idle_timeout = Some(idle);
            super::connection(&mut server, &config, &Big, None).await
        });
        let credentials = crate::base64::encode(b"alice:secret");
        let request =
            format!("POST /wsman HTTP/1.1\r\nAuthorization: Basic {credentials}\r\nContent-Length: 1\r\n\r\nx");
        client.write_all(request.as_bytes()).await.unwrap();
        (client, serving)
    }

    // It kept its connection, and that of a proxy to the server, for ever.
    #[tokio::test]
    async fn a_client_that_does_not_read_its_answer_is_dropped() {
        let (_client, serving) = ask(std::time::Duration::from_millis(300)).await;
        let served = tokio::time::timeout(std::time::Duration::from_secs(10), serving)
            .await
            .expect("still writing")
            .unwrap();
        assert_eq!(served.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    // The limit is on a client that stops, not on one that is slow.
    #[tokio::test]
    async fn a_slow_client_gets_its_whole_answer() {
        let (mut client, _serving) = ask(std::time::Duration::from_secs(1)).await;
        let mut buffer = vec![0; 32 * 1024];
        let mut read = 0;
        while read < ANSWER {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let count = client.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0, "closed after {read}");
            read += count;
        }
    }

    fn headers(fields: &[(&str, &str)]) -> Vec<(String, String)> {
        fields.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn the_body_length_comes_from_content_length() {
        assert_eq!(body_length(&headers(&[])).unwrap(), 0);
        assert_eq!(body_length(&headers(&[("content-length", "42")])).unwrap(), 42);
        // Repeated with the same value, as RFC 9112 6.3 lets a recipient accept.
        assert_eq!(
            body_length(&headers(&[("Content-Length", "7"), ("content-length", "7")])).unwrap(),
            7
        );
    }

    // Framings a proxy in front could read otherwise, which would let a request smuggle another.
    #[test]
    fn ambiguous_framing_is_refused() {
        for fields in [
            &[("Transfer-Encoding", "chunked")][..],
            &[("Transfer-Encoding", "chunked"), ("Content-Length", "4")],
            &[("Content-Length", "4"), ("Content-Length", "5")],
            &[("Content-Length", "+4")],
            &[("Content-Length", "4, 4")],
            &[("Content-Length", "")],
            &[("Content-Length", "99999999999999999999999999")],
        ] {
            assert!(body_length(&headers(fields)).is_err(), "{fields:?}");
        }
    }

    // Read otherwise by a proxy in front: a request could smuggle another past it.
    #[test]
    fn ambiguous_heads_are_refused() {
        assert!(super::read_head("POST /wsman HTTP/1.1\r\nHost: a").is_ok());
        for head in [
            "POST /wsman HTTP/1.1\r\nX: a\nContent-Length: 5",
            "POST /wsman HTTP/1.1\r\nX: a\rContent-Length: 5",
            "POST /wsman HTTP/1.1\r\nContent-Length : 5",
            "POST /wsman HTTP/1.1\r\nX: a\r\n Content-Length: 5",
            "POST /wsman HTTP/1.1\r\n: a",
            "POST /wsman HTTP/1.1\r\nX",
            "POST /wsman",
            "POST  /wsman HTTP/1.1",
        ] {
            assert!(super::read_head(head).is_err(), "{head:?}");
        }
    }

    // The connection was closed without an answer.
    #[tokio::test]
    async fn a_request_that_is_refused_gets_an_answer() {
        let long = format!("POST / HTTP/1.1\r\nA: {}", "a".repeat(80_000));
        for (request, status) in [
            ("HELLO\r\n\r\n", "400 Bad Request"),
            ("POST / HTTP/1.1\r\nContent-Length: +4\r\n\r\nbody", "400 Bad Request"),
            ("POST / HTTP/1.1\r\nContent-Length : 4\r\n\r\nbody", "400 Bad Request"),
            (
                "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nbody",
                "400 Bad Request",
            ),
            (
                "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "501 Not Implemented",
            ),
            (
                "POST / HTTP/1.1\r\nContent-Length: 16777217\r\n\r\n",
                "413 Content Too Large",
            ),
            (
                "POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
                "413 Content Too Large",
            ),
            (&long, "431 Request Header Fields Too Large"),
        ] {
            let (mut client, mut server) = tokio::io::duplex(1 << 20);
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let config = crate::ServerConfig::with_user("alice", "secret");
            let error = super::connection(&mut server, &config, &Big, None).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            drop(server);
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with(&format!("HTTP/1.1 {status}\r\n")), "{answer}");
            assert!(answer.contains("\r\nConnection: close\r\n"), "{answer}");
            assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{answer}");
        }
    }

    // A client may send all of a large body before it reads the answer.
    #[tokio::test]
    async fn a_large_body_that_is_refused_is_read() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let serving = tokio::spawn(async move {
            let config = crate::ServerConfig::with_user("alice", "secret");
            super::connection(&mut server, &config, &Big, None).await
        });
        let length = super::MAX_BODY + 1;
        let head = format!("POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&vec![b'x'; length]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
        assert!(serving.await.unwrap().is_err());
    }

    struct Waiting(tokio::sync::mpsc::UnboundedSender<&'static str>);

    impl crate::Service for Waiting {
        fn session(&self, _user: &str) -> Box<dyn crate::Session> {
            Box::new(Waiting(self.0.clone()))
        }
    }

    impl crate::Session for Waiting {
        fn respond<'a>(&'a mut self, _envelope: &'a str) -> crate::BoxFuture<'a, String> {
            self.0.send("called").unwrap();
            Box::pin(core::future::pending())
        }
    }

    // The call went on without its client, and the connection of a proxy to the server with it.
    #[tokio::test]
    async fn a_client_that_leaves_ends_its_call() {
        let (sender, mut events) = tokio::sync::mpsc::unbounded_channel();
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let serving = tokio::spawn(async move {
            let mut config = crate::ServerConfig::with_user("alice", "secret");
            config.allow_basic = true;
            config.allow_unencrypted = true;
            config.idle_timeout = None;
            super::connection(&mut server, &config, &Waiting(sender), None).await
        });
        let credentials = crate::base64::encode(b"alice:secret");
        let request =
            format!("POST /wsman HTTP/1.1\r\nAuthorization: Basic {credentials}\r\nContent-Length: 1\r\n\r\nx");
        client.write_all(request.as_bytes()).await.unwrap();
        assert_eq!(events.recv().await, Some("called"));
        drop(client);
        let served = tokio::time::timeout(std::time::Duration::from_secs(10), serving).await;
        assert!(served.expect("still waiting").unwrap().is_err());
    }

    // Five seconds in all were not enough for the end of an answer on a slow line.
    #[tokio::test(start_paused = true)]
    async fn a_client_has_time_to_leave_while_it_gives_signs_of_life() {
        // A write every so many seconds, and how long the server waits.
        for (pause, writes, expected) in [(1, 0, 5), (4, 2, 13), (4, 100, 30), (6, 100, 5)] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let start = tokio::time::Instant::now();
            let writing = tokio::spawn(async move {
                for _ in 0..writes {
                    tokio::time::sleep(std::time::Duration::from_secs(pause)).await;
                    if client.write_all(b"x").await.is_err() {
                        break;
                    }
                }
                core::future::pending::<()>().await;
                drop(client);
            });
            super::end(&mut server).await;
            assert_eq!(start.elapsed().as_secs(), expected, "{writes} writes");
            writing.abort();
        }
    }

    // It is still reading its answer when the server gives up on its next request.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_is_behind_when_its_time_is_up_gets_the_answer() {
        const ANSWER: usize = 10_000;

        struct Big;
        impl crate::Service for Big {
            fn session(&self, _user: &str) -> Box<dyn crate::Session> {
                Box::new(Big)
            }
        }
        impl crate::Session for Big {
            fn respond<'a>(&'a mut self, _envelope: &'a str) -> crate::BoxFuture<'a, String> {
                Box::pin(async { "x".repeat(ANSWER) })
            }
        }

        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let start = tokio::time::Instant::now();
        let serving = tokio::spawn(async move {
            let mut config = crate::ServerConfig::with_user("alice", "secret");
            config.allow_basic = true;
            config.allow_unencrypted = true;
            config.idle_timeout = Some(std::time::Duration::from_secs(1));
            super::connection(&mut server, &config, &Big, None).await
        });
        // With the start of a request that does not come to its end.
        write(&mut client, "alice", "xPOST").await;
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(!serving.is_finished(), "closed before the client had its answer");
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(answer.ends_with(&[b'x'; ANSWER]));
        // The server takes what still comes: a socket that is closed before that resets the connection.
        client.write_all(b"xxx").await.unwrap();
        tokio::task::yield_now().await;
        assert!(!serving.is_finished());
        drop(client);
        serving.await.unwrap().unwrap();
        assert_eq!(start.elapsed().as_secs(), 3);
    }

    /// Tells the envelopes it gets, and answers what the test says.
    struct Counting {
        calls: tokio::sync::mpsc::UnboundedSender<String>,
        go: std::sync::Arc<tokio::sync::Semaphore>,
    }

    impl crate::Service for std::sync::Arc<Counting> {
        fn session(&self, _user: &str) -> Box<dyn crate::Session> {
            Box::new(std::sync::Arc::clone(self))
        }
    }

    impl crate::Session for std::sync::Arc<Counting> {
        fn respond<'a>(&'a mut self, envelope: &'a str) -> crate::BoxFuture<'a, String> {
            Box::pin(async move {
                self.calls.send(envelope.to_owned()).unwrap();
                self.go.acquire().await.unwrap().forget();
                // As from another server, which has its own number for it.
                "<s:E><s:Header><p:OperationID>uuid:OTHER</p:OperationID></s:Header><s:Body>answer</s:Body></s:E>"
                    .to_owned()
            })
        }
    }

    /// Sends a message over a new connection.
    async fn send(
        service: &std::sync::Arc<Counting>,
        config: &crate::ServerConfig,
        user: &str,
        envelope: &str,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<std::io::Result<()>>) {
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let (service, config) = (std::sync::Arc::clone(service), config.clone());
        let serving = tokio::spawn(async move { super::connection(&mut server, &config, &service, None).await });
        write(&mut client, user, envelope).await;
        (client, serving)
    }

    async fn write(client: &mut tokio::io::DuplexStream, user: &str, envelope: &str) {
        let credentials = crate::base64::encode(format!("{user}:secret").as_bytes());
        let length = envelope.len();
        let head =
            format!("POST /wsman HTTP/1.1\r\nAuthorization: Basic {credentials}\r\nContent-Length: {length}\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(envelope.as_bytes()).await.unwrap();
    }

    async fn read_until(client: &mut tokio::io::DuplexStream, end: &str) -> String {
        let mut text = String::new();
        read_more(client, &mut text, end).await;
        text
    }

    async fn read_more(client: &mut tokio::io::DuplexStream, text: &mut String, end: &str) {
        let mut buffer = [0; 4096];
        while !text.contains(end) {
            let count = tokio::time::timeout(std::time::Duration::from_secs(10), client.read(&mut buffer));
            let count = count.await.expect("no answer").unwrap();
            assert_ne!(count, 0, "closed after {text}");
            text.push_str(core::str::from_utf8(&buffer[..count]).unwrap());
        }
    }

    // A PowerShell session was lost with one answer of it.
    #[tokio::test]
    async fn a_client_that_comes_back_gets_the_answer_of_its_request() {
        let (calls, mut called) = tokio::sync::mpsc::unbounded_channel();
        let go = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let service = std::sync::Arc::new(Counting {
            calls,
            go: std::sync::Arc::clone(&go),
        });
        let mut config =
            crate::ServerConfig::with_user("alice", "secret").with_robust_connections(crate::RobustConnections::new());
        config.users.push(crate::User {
            username: "bob".to_owned(),
            password: "secret".to_owned(),
        });
        config.allow_basic = true;
        config.allow_unencrypted = true;
        let bare = "<s:E><s:Header></s:Header><s:Body/></s:E>";
        let request = |is_repeated: bool| {
            bare.replace(
                "</s:Header>",
                &format!(r#"<p:OperationID s:mustUnderstand="{is_repeated}">uuid:1</p:OperationID></s:Header>"#),
            )
        };
        let end = "</s:E>";

        // The client leaves before the answer, then after it.
        let (client, serving) = send(&service, &config, "alice", &request(false)).await;
        assert_eq!(called.recv().await.unwrap(), bare, "the service sees no OperationID");
        drop(client);
        assert!(serving.await.unwrap().is_err());
        for is_late in [true, false] {
            let (mut client, serving) = send(&service, &config, "alice", &request(true)).await;
            let mut answer = read_until(&mut client, "wsman/Acknowledge").await;
            if is_late {
                go.add_permits(1);
            }
            read_more(&mut client, &mut answer, "\r\n0\r\n\r\n").await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(answer.contains("\r\nTransfer-Encoding: chunked\r\n"), "{answer}");
            assert!(
                answer.contains("<s:Body>answer</s:Body>") && !answer.contains("OTHER"),
                "{answer}"
            );
            assert_eq!(answer.matches(">uuid:1<").count(), 2, "{answer}");
            client.shutdown().await.unwrap();
            serving.await.unwrap().unwrap();
        }
        assert!(called.try_recv().is_err(), "run once");

        // Someone else's is not known, and a new request does not take a number that is used.
        go.add_permits(10);
        let (mut client, _serving) = send(&service, &config, "bob", &request(true)).await;
        read_until(&mut client, end).await;
        called.try_recv().unwrap();
        let (mut client, _serving) = send(&service, &config, "alice", &request(false)).await;
        assert!(
            read_until(&mut client, "</s:Envelope>")
                .await
                .contains("a:InvalidMessageInformationHeader")
        );
        assert!(called.try_recv().is_err());

        // The next request over the same connection says that the client has the answer.
        let (mut client, _serving) =
            send(&service, &config, "alice", &request(false).replace("uuid:1", "uuid:2")).await;
        let answer = read_until(&mut client, end).await;
        assert!(
            answer.contains("Content-Length:") && answer.contains(">uuid:2<"),
            "{answer}"
        );
        write(&mut client, "alice", bare).await;
        assert!(!read_until(&mut client, end).await.contains("OperationID"));
        assert_eq!((called.try_recv().is_ok(), called.try_recv().is_ok()), (true, true));
        let (mut client, _serving) = send(&service, &config, "alice", &request(true).replace("uuid:1", "uuid:2")).await;
        read_until(&mut client, end).await;
        assert!(called.try_recv().is_ok(), "run again");

        // Without the option, a client is not told that the server can do it.
        config.robust = None;
        let (mut client, _serving) = send(&service, &config, "alice", &request(false)).await;
        assert!(!read_until(&mut client, end).await.contains("OperationID"));
        called.try_recv().unwrap();
        // It may have run already.
        let (mut client, _serving) = send(&service, &config, "alice", &request(true)).await;
        assert!(
            read_until(&mut client, "</s:Envelope>")
                .await
                .contains("s:MustUnderstand")
        );
        assert!(called.try_recv().is_err());
    }

    // 16 MiB of XML, read into a tree many times larger, of a client that is nobody.
    #[tokio::test]
    async fn a_large_identify_needs_authentication() {
        for (padding, status) in [(0, "200"), (1 << 20, "401")] {
            let (mut client, mut server) = tokio::io::duplex(1 << 22);
            let body = format!("{}{}", ironwmi_wsman::request::identify_envelope(), " ".repeat(padding));
            let request = format!(
                "POST /wsman HTTP/1.1\r\nWSMANIDENTIFY: unauthenticated\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let config = crate::ServerConfig::with_user("alice", "secret");
            super::connection(&mut server, &config, &Big, None).await.unwrap();
            drop(server);
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with(&format!("HTTP/1.1 {status}")), "{answer}");
        }
    }

    #[test]
    fn envelope_text_reads_utf8_and_utf16() {
        assert_eq!(envelope_text(b"<s:Envelope/>"), "<s:Envelope/>");
        assert_eq!(envelope_text(b"\xEF\xBB\xBF<e/>"), "<e/>");
        let le: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("<é/>".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(envelope_text(&le), "<é/>");
        let be: Vec<u8> = [0xFE, 0xFF]
            .into_iter()
            .chain("<é/>".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(envelope_text(&be), "<é/>");
    }
}
