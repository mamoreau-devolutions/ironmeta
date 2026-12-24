//! Message framing, the connection setup (StartTLS, bind) and the I/O task that multiplexes requests.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ironldap_connector::sspi::network_client::NetworkClient;
use ironldap_connector::{
    Bind, BindStep, ConnectorError, KdcClient, ReceiveBuffer, RootDse, SaslLayer, SaslOptions, SecurityLayer,
    check_start_tls_response, start_tls_request, tls_server_end_point,
};
use ironldap_pdu::extended::NOTICE_OF_DISCONNECTION_OID;
use ironldap_pdu::{
    AbandonRequest, Control, ExtendedRequest, LdapMessage, MAX_INT, ProtocolOp, ResultCode, decode_exact, encode_vec,
    message_id, message_len,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use crate::config::{Auth, ClientConfig, TlsMode};
use crate::kdc_proxy::KdcNetworkClient;
use crate::{Error, Result, last_writes};

/// The largest LDAP message accepted: 64 MiB.
pub(crate) const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// How long to go on reading once a write failed.
pub(crate) const LAST_READ: Duration = Duration::from_secs(1);

/// A message received.
pub(crate) struct Received {
    pub(crate) id: u32,
    /// The message, or why it cannot be read.
    message: Result<LdapMessage>,
    /// Its encoded size.
    size: usize,
}

/// Turns messages into bytes and back, through the SASL security layer once there is one.
#[derive(Debug, Default)]
pub(crate) struct Framer {
    pub(crate) layer: Option<SaslLayer>,
    /// Received bytes the SASL layer has not unwrapped yet.
    raw: ReceiveBuffer,
    /// LDAP bytes not decoded yet.
    plain: ReceiveBuffer,
}

impl Framer {
    pub(crate) fn encode(&mut self, message: &LdapMessage) -> Result<Vec<u8>> {
        let bytes = encode_vec(message)?;
        Ok(match &mut self.layer {
            Some(layer) => layer.wrap(&bytes)?,
            None => bytes,
        })
    }

    /// `true` when every byte received was decoded.
    pub(crate) fn is_empty(&self) -> bool {
        self.raw.is_empty() && self.plain.is_empty()
    }

    /// The buffer the next bytes from the transport go to.
    pub(crate) fn incoming(&mut self) -> &mut Vec<u8> {
        if self.layer.is_some() {
            self.raw.tail()
        } else {
            self.plain.tail()
        }
    }

    /// Replaces the security layer after a bind. Bytes received but not unwrapped or decoded yet came after the
    /// bind response: they belong to the new layer.
    pub(crate) fn replace_layer(&mut self, layer: Option<SaslLayer>) {
        let leftover = if self.layer.is_some() {
            core::mem::take(&mut self.raw)
        } else {
            core::mem::take(&mut self.plain)
        };
        self.layer = layer;
        self.incoming().extend_from_slice(&leftover);
    }

    /// The next complete message, if the buffers hold one. Fails when nothing after it can be read either.
    pub(crate) fn next_message(&mut self) -> Result<Option<Received>> {
        loop {
            match message_len(&self.plain) {
                Ok(len) if len > MAX_MESSAGE_LEN => {
                    return Err(Error::Protocol(format!("message of {len} bytes")));
                }
                Ok(len) if self.plain.len() >= len => {
                    let bytes = &self.plain[..len];
                    let received = Received {
                        id: message_id(bytes)?,
                        message: decode_exact(bytes).map_err(Error::Decode),
                        size: len,
                    };
                    self.plain.consume(len);
                    return Ok(Some(received));
                }
                Ok(_) => {}
                Err(e) if e.is_incomplete() => {}
                Err(e) => return Err(e.into()),
            }
            // More LDAP bytes are needed: unwrap the next SASL buffer, if there is a complete one.
            let Some(layer) = &mut self.layer else {
                return Ok(None);
            };
            match layer.buffer_len(&self.raw) {
                Ok(len) if self.raw.len() >= len => {
                    let plain = layer.unwrap(&self.raw[..len])?;
                    self.raw.consume(len);
                    self.plain.tail().extend_from_slice(&plain);
                }
                Ok(_) => return Ok(None),
                Err(e) if e.is_incomplete() => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// A connection during its setup: requests and responses one at a time.
pub(crate) struct Setup<S> {
    pub(crate) stream: S,
    pub(crate) framer: Framer,
    pub(crate) next_id: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Setup<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            framer: Framer::default(),
            next_id: 1,
        }
    }

    /// Sends a request and reads messages until the final response to it.
    async fn exchange(&mut self, op: ProtocolOp) -> Result<Vec<LdapMessage>> {
        let id = self.next_id;
        self.next_id += 1;
        let bytes = self.framer.encode(&LdapMessage::new(id, op))?;
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        let mut messages: Vec<LdapMessage> = Vec::new();
        loop {
            let message = self.read_message().await?;
            if message.is_unsolicited() {
                return Err(Error::Closed(disconnection_reason(&message)));
            }
            if message.message_id != id {
                return Err(Error::Protocol(format!(
                    "response to message {} while waiting for {id}",
                    message.message_id
                )));
            }
            let last = is_final(&message.protocol_op);
            // The only search here is that of the rootDSE. The server has not shown who it is yet: it does not get to
            // send entries without end.
            if !last && !messages.is_empty() {
                return Err(Error::Protocol(String::from(
                    "more than one response before the final one while connecting",
                )));
            }
            messages.push(message);
            if last {
                return Ok(messages);
            }
        }
    }

    async fn read_message(&mut self) -> Result<LdapMessage> {
        loop {
            if let Some(received) = self.framer.next_message()? {
                return received.message;
            }
            if self.stream.read_buf(self.framer.incoming()).await? == 0 {
                return Err(Error::Closed(String::from("the server closed the connection")));
            }
        }
    }

    pub(crate) async fn start_tls(&mut self) -> Result<()> {
        let messages = self.exchange(ProtocolOp::ExtendedRequest(start_tls_request())).await?;
        match messages.into_iter().last().map(|m| m.protocol_op) {
            Some(ProtocolOp::ExtendedResponse(response)) => {
                check_start_tls_response(&response)?;
                if self.framer.is_empty() {
                    Ok(())
                } else {
                    // The client speaks first in TLS: these bytes would pass for a message that TLS carried.
                    Err(Error::Protocol(String::from(
                        "the server sent data in clear after its StartTLS response",
                    )))
                }
            }
            _ => Err(Error::Protocol(String::from(
                "StartTLS answered with another operation",
            ))),
        }
    }

    pub(crate) async fn root_dse(&mut self) -> Result<RootDse> {
        let messages = self.exchange(ProtocolOp::SearchRequest(RootDse::request())).await?;
        let mut root = None;
        for message in messages {
            match message.protocol_op {
                ProtocolOp::SearchResultEntry(entry) => root = Some(RootDse::from_entry(&entry)),
                ProtocolOp::SearchResultDone(result) if !result.is_success() => {
                    return Err(Error::Operation {
                        operation: "rootDSE search",
                        result,
                        controls: message.controls,
                    });
                }
                _ => {}
            }
        }
        root.ok_or_else(|| Error::Protocol(String::from("no rootDSE entry")))
    }

    /// Binds as `config.auth` says. `certificate_hash` is the channel binding hash of a TLS connection.
    pub(crate) async fn bind(&mut self, config: &ClientConfig, certificate_hash: Option<Vec<u8>>) -> Result<()> {
        let mut config = config.clone();
        if needs_dns_host_name(&config) {
            let found = self.root_dse().await?.dns_host_name;
            set_spn(&mut config, found);
        }
        match new_bind(&config, certificate_hash).await? {
            Some(bind) => match self.run_bind(bind).await {
                Err(error) if bound_by_certificate(&config, &error) => {
                    // Only if the handshake did bind the connection.
                    let messages = self
                        .exchange(ProtocolOp::ExtendedRequest(ExtendedRequest::who_am_i()))
                        .await?;
                    match messages.into_iter().last().map(|m| m.protocol_op) {
                        Some(ProtocolOp::ExtendedResponse(response)) if !response.who_am_i()?.is_empty() => Ok(()),
                        _ => Err(error),
                    }
                }
                other => other,
            },
            None => Ok(()),
        }
    }

    async fn run_bind(&mut self, mut bind: Bind) -> Result<()> {
        let (returned, request) = blocking(bind, Bind::start).await?;
        bind = returned;
        let mut request = request?;
        loop {
            let messages = self.exchange(ProtocolOp::BindRequest(request)).await?;
            let Some(ProtocolOp::BindResponse(response)) = messages.into_iter().last().map(|m| m.protocol_op) else {
                return Err(Error::Protocol(String::from("bind answered with another operation")));
            };
            let (returned, step) = blocking(bind, |b: &mut Bind| b.handle_response(response)).await?;
            bind = returned;
            match step? {
                BindStep::Send(next) => request = next,
                BindStep::Done(bound) => {
                    // Bytes already received after the response go through the layer: taken as clear LDAP, they would
                    // let anyone on the network put a message, or the start of one, before what it decrypts.
                    self.framer.replace_layer(bound.security_layer);
                    return Ok(());
                }
            }
        }
    }
}

/// `true` when `error` may be Active Directory refusing an `EXTERNAL` bind on LDAPS (`authMethodNotSupported`)
/// because the client certificate already bound the connection during the handshake ([MS-ADTS] 5.1.1.1.3); the
/// caller checks with "Who am I?". Other servers take the bind.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
pub(crate) fn bound_by_certificate(config: &ClientConfig, error: &Error) -> bool {
    matches!(config.auth, Auth::External { .. })
        && config.tls == TlsMode::Ldaps
        && error.result_code() == Some(ResultCode::AUTH_METHOD_NOT_SUPPORTED)
}

/// `true` when the bind may take the server's full DNS name from its rootDSE: a SASL bind without an explicit SPN,
/// for which Kerberos needs that name. On a connection that nothing authenticates yet, anyone on the network can
/// choose the name in the rootDSE, and have the client trust another server: it then only completes a short name,
/// or replaces an address.
pub(crate) fn needs_dns_host_name(config: &ClientConfig) -> bool {
    matches!(&config.auth, Auth::Sasl(credentials) if credentials.spn.is_none())
        && (is_authenticated(config) || is_address(&config.host) || !config.host.contains('.'))
}

fn is_authenticated(config: &ClientConfig) -> bool {
    config.tls.is_tls() && !config.tls_options.trust_server_certificate
}

fn is_address(host: &str) -> bool {
    host.parse::<core::net::IpAddr>().is_ok()
}

/// Sets the SPN from the name `found` in the rootDSE, when [`needs_dns_host_name`].
pub(crate) fn set_spn(config: &mut ClientConfig, found: Option<String>) {
    let is_trusted = is_authenticated(config) || is_address(&config.host);
    let host = found.filter(|found| {
        let short_name = found.split('.').next().unwrap_or_default();
        is_trusted || short_name.eq_ignore_ascii_case(&config.host)
    });
    if let (Some(host), Auth::Sasl(credentials)) = (host, &mut config.auth) {
        credentials.spn = Some(format!("ldap/{host}"));
    }
}

/// The bind `config.auth` asks for, `None` for no bind.
pub(crate) async fn new_bind(config: &ClientConfig, certificate_hash: Option<Vec<u8>>) -> Result<Option<Bind>> {
    match &config.auth {
        Auth::Sasl(credentials) | Auth::Sicily(credentials) if credentials.uses_system_library() => {
            let config = config.clone();
            on_blocking_pool(true, move || create_bind(&config, certificate_hash)).await?
        }
        _ => create_bind(config, certificate_hash),
    }
}

fn create_bind(config: &ClientConfig, certificate_hash: Option<Vec<u8>>) -> Result<Option<Bind>> {
    let tls = config.tls.is_tls();
    let bind = match &config.auth {
        Auth::None => return Ok(None),
        Auth::Anonymous => Bind::anonymous(),
        Auth::External { authorization_id } => {
            if !tls {
                return Err(Error::Config(String::from("a SASL EXTERNAL bind needs TLS")));
            }
            if config.tls_options.client_certificate.is_none() {
                return Err(Error::Config(String::from(
                    "a SASL EXTERNAL bind needs a client certificate (TlsOptions::client_certificate)",
                )));
            }
            Bind::external(authorization_id.as_deref())
        }
        Auth::Simple { name, password } => {
            if !tls && !config.allow_cleartext_password {
                return Err(Error::Config(String::from(
                    "a simple bind without TLS sends the password in clear (allow_cleartext_password)",
                )));
            }
            Bind::simple(name.clone(), password.as_bytes())?
        }
        Auth::Sasl(credentials) | Auth::Sicily(credentials) => {
            let mut credentials = credentials.clone();
            if credentials.spn.is_none() {
                credentials.spn = Some(format!("ldap/{}", config.host));
            }
            let options = SaslOptions {
                mechanism: config.sasl_mechanism,
                security_layer: if tls {
                    SecurityLayer::None
                } else {
                    config.security_layer
                },
                channel_bindings: certificate_hash
                    .filter(|_| config.channel_binding)
                    .map(|hash| tls_server_end_point(&hash)),
                ..SaslOptions::default()
            };
            // KDC proxy requests run on the runtime; without one, every request goes straight to the KDC.
            let network: Arc<dyn NetworkClient + Send + Sync> = if Handle::try_current().is_ok() {
                Arc::new(KdcNetworkClient::new(config.kdc_proxy.clone()))
            } else {
                Arc::new(KdcClient)
            };
            if matches!(config.auth, Auth::Sicily(_)) {
                Bind::sicily(&credentials, &config.host, &options, network)?
            } else {
                Bind::sasl(&credentials, &config.host, &options, network)?
            }
        }
    };
    Ok(Some(bind))
}

/// Runs `f` on `bind`, on the blocking pool when it may block.
pub(crate) async fn blocking<T: Send + 'static>(
    mut bind: Bind,
    f: impl FnOnce(&mut Bind) -> T + Send + 'static,
) -> Result<(Bind, T)> {
    on_blocking_pool(bind.may_block(), move || {
        let out = f(&mut bind);
        (bind, out)
    })
    .await
}

/// Runs `f`, on the blocking pool when it may block.
pub(crate) async fn on_blocking_pool<T: Send + 'static>(
    may_block: bool,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    #[cfg(all(test, windows))]
    let f = tests::held_up(f);
    if !may_block {
        return Ok(f());
    }
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Protocol(format!("bind task failed: {e}")))
}

/// `true` for the last message of an operation's response.
pub(crate) fn is_final(op: &ProtocolOp) -> bool {
    !matches!(
        op,
        ProtocolOp::SearchResultEntry(_) | ProtocolOp::SearchResultReference(_) | ProtocolOp::IntermediateResponse(_)
    )
}

fn disconnection_reason(message: &LdapMessage) -> String {
    match &message.protocol_op {
        ProtocolOp::ExtendedResponse(response) if response.is_notice_of_disconnection() => {
            let message = response.result.diagnostic_message.trim_end_matches('\0');
            format!("Notice of Disconnection: {} {message}", response.result.result_code)
        }
        ProtocolOp::ExtendedResponse(response) => format!(
            "unsolicited notification {}",
            response.response_name.as_deref().unwrap_or(NOTICE_OF_DISCONNECTION_OID)
        ),
        other => format!("unsolicited {}", other.name()),
    }
}

/// Where the responses to a request go.
pub(crate) type Route = mpsc::UnboundedSender<Result<Unread>>;

/// Counts the bytes of the responses not read yet, against [`ClientConfig::max_unread_bytes`].
#[derive(Debug, Clone)]
pub(crate) struct UnreadLimit {
    limit: usize,
    count: Arc<UnreadCount>,
}

#[derive(Debug, Default)]
struct UnreadCount {
    bytes: AtomicUsize,
    /// Signaled each time a response is read, or dropped unread.
    freed: Notify,
}

impl UnreadLimit {
    pub(crate) fn new(limit: Option<usize>) -> Self {
        Self {
            limit: limit.unwrap_or(usize::MAX),
            count: Arc::default(),
        }
    }

    fn reached(&self) -> bool {
        self.count.bytes.load(Ordering::Acquire) >= self.limit
    }

    fn hold(&self, message: LdapMessage, size: usize) -> Unread {
        self.count.bytes.fetch_add(size, Ordering::AcqRel);
        Unread {
            message,
            held: Held {
                size,
                count: Arc::clone(&self.count),
            },
        }
    }
}

/// A response on its way to its request, counted until it is read or dropped.
#[derive(Debug)]
pub(crate) struct Unread {
    message: LdapMessage,
    held: Held,
}

impl Unread {
    /// The message, and the size it came with.
    pub(crate) fn read(self) -> (LdapMessage, usize) {
        (self.message, self.held.size)
    }
}

#[derive(Debug)]
struct Held {
    size: usize,
    count: Arc<UnreadCount>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.count.bytes.fetch_sub(self.size, Ordering::AcqRel);
        self.count.freed.notify_one();
    }
}

pub(crate) enum Command {
    /// Sends a request; its responses go to `route`, if any. With `bind`, the task stops reading after the
    /// response, until [`Command::EndBind`]; the other requests wait for the end of the bind (RFC 4511 4.2.1).
    Send {
        message: LdapMessage,
        route: Option<Route>,
        bind: bool,
    },
    /// The bind response is handled: the task reads again, and sends the next bind request.
    ContinueBind,
    /// The bind is over: replaces the security layer with `Some(layer)`, keeps it with `None`, then reads again and
    /// sends the requests that waited.
    EndBind { layer: Option<Option<SaslLayer>> },
    /// Abandons request `id`: forgets its route and sends an abandon request with `message_id`.
    Abandon { id: u32, message_id: u32 },
    /// Sends an unbind request and closes the connection.
    Unbind { message_id: u32 },
    /// Closes the connection at once, for this reason.
    Close { reason: &'static str },
}

/// The encoded requests on their way out.
#[derive(Default)]
struct Outgoing {
    bytes: Vec<u8>,
    written: usize,
    unflushed: bool,
    /// Set once a write failed: the requests that still come are not sent.
    is_broken: bool,
}

impl Outgoing {
    fn push(&mut self, framer: &mut Framer, message: &LdapMessage) -> Result<()> {
        if self.is_broken {
            return Ok(());
        }
        let bytes = framer.encode(message)?;
        self.bytes.extend_from_slice(&bytes);
        self.unflushed = true;
        Ok(())
    }

    /// Writes some of the bytes, or flushes once all are written; cancel safe.
    async fn advance<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> std::io::Result<()> {
        let left = self.bytes.get(self.written..).unwrap_or_default();
        if left.is_empty() {
            writer.flush().await?;
            self.unflushed = false;
            return Ok(());
        }
        let n = writer.write(left).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        self.written += n;
        if self.written == self.bytes.len() {
            self.bytes.clear();
            self.written = 0;
        }
        Ok(())
    }

    /// Sends the rest and an unbind request, and waits for the server to close the connection. Closed here first, with
    /// responses on their way, the last requests could be lost.
    async fn finish<S>(&mut self, framer: &mut Framer, stream: &mut S, message_id: u32)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let unbind = LdapMessage::new(message_id, ProtocolOp::UnbindRequest);
        if self.push(framer, &unbind).is_err() {
            return;
        }
        let rest = self.bytes.get(self.written..).unwrap_or_default();
        if !last_writes::close(stream, rest).await {
            tracing::debug!("the unbind request was not sent");
        }
    }
}

/// The I/O task: writes requests as they come and routes responses to their requests. It reads while it writes: a
/// server that answers one request at a time reads the next only once its responses are taken.
pub(crate) async fn run<S>(
    stream: S,
    mut framer: Framer,
    mut commands: mpsc::UnboundedReceiver<Command>,
    unread: UnreadLimit,
    is_ended: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut outgoing = Outgoing::default();
    let mut last_id = 0;
    let mut routes: HashMap<u32, Route> = HashMap::new();
    // The message id of a bind in progress, and whether reading waits for the client to settle its result.
    let mut bind: Option<u32> = None;
    let mut paused = false;
    // The requests sent during a bind, for the security layer it ends with.
    let mut held: Option<Vec<LdapMessage>> = None;
    // Why a write failed, and until when what the server sent before is read.
    let mut broken: Option<(String, Instant)> = None;
    let reason = loop {
        enum Event {
            Command(Option<Command>),
            Read(std::io::Result<usize>),
            Written(std::io::Result<()>),
        }
        let event = tokio::select! {
            command = commands.recv() => Event::Command(command),
            read = reader.read_buf(framer.incoming()), if !paused && !unread.reached() => Event::Read(read),
            () = unread.count.freed.notified(), if unread.reached() => continue,
            written = outgoing.advance(&mut writer), if outgoing.unflushed => Event::Written(written),
            () = until(broken.as_ref().map(|(_, end)| *end)) => Event::Read(Ok(0)),
        };
        if let Some((reason, _)) = &broken
            && matches!(
                event,
                Event::Command(None | Some(Command::Unbind { .. })) | Event::Read(Ok(0) | Err(_))
            )
        {
            break reason.clone();
        }
        match event {
            Event::Command(None) => {
                // Every client handle is gone. A request's message ID is not zero (RFC 4511 4.1.1.1).
                let message_id = if last_id >= MAX_INT { 1 } else { last_id + 1 };
                outgoing
                    .finish(&mut framer, &mut reader.unsplit(writer), message_id)
                    .await;
                break String::from("the client was dropped");
            }
            Event::Command(Some(command @ (Command::ContinueBind | Command::EndBind { .. }))) => {
                if let Command::EndBind { layer } = command {
                    if let Some(layer) = layer {
                        framer.replace_layer(layer);
                    }
                    let requests = held.take().unwrap_or_default();
                    let sent = requests
                        .iter()
                        .try_for_each(|message| send(&mut outgoing, &mut framer, message, &mut routes));
                    if let Err(reason) = sent {
                        break reason;
                    }
                }
                bind = None;
                paused = false;
                match dispatch(&mut framer, &mut routes, &mut bind, &unread) {
                    Dispatch::Close(reason) => break reason,
                    Dispatch::Pause => paused = true,
                    Dispatch::Continue => {}
                }
            }
            Event::Command(Some(Command::Send {
                message,
                route,
                bind: is_bind,
            })) => {
                let id = message.message_id;
                last_id = last_id.max(id);
                if let Some(route) = route {
                    routes.insert(id, route);
                }
                if is_bind {
                    bind = Some(id);
                    held.get_or_insert_default();
                } else if let Some(held) = &mut held {
                    held.push(message);
                    continue;
                }
                if let Err(reason) = send(&mut outgoing, &mut framer, &message, &mut routes) {
                    break reason;
                }
            }
            Event::Command(Some(Command::Abandon { id, message_id })) => {
                // Answered or abandoned already: nothing to abandon.
                let Some(route) = routes.remove(&id) else {
                    continue;
                };
                // Someone may still wait for it.
                let _ = route.send(Err(Error::Protocol(String::from("the request was abandoned"))));
                last_id = last_id.max(message_id);
                let abandon = ProtocolOp::AbandonRequest(AbandonRequest { message_id: id });
                let abandon = LdapMessage::new(message_id, abandon);
                if let Some(held) = &mut held {
                    let count = held.len();
                    held.retain(|message| message.message_id != id);
                    if held.len() == count {
                        held.push(abandon);
                    }
                } else if let Err(e) = outgoing.push(&mut framer, &abandon) {
                    break e.to_string();
                }
            }
            Event::Command(Some(Command::Unbind { message_id })) => {
                let reason = String::from("unbound");
                fail(&mut routes, &reason);
                let mut stream = reader.unsplit(writer);
                let mut finish = core::pin::pin!(outgoing.finish(&mut framer, &mut stream, message_id));
                loop {
                    tokio::select! {
                        () = &mut finish => break,
                        // A request sent just before the unbind was known: dropped, it fails.
                        Some(command) = commands.recv() => drop(command),
                    }
                }
                break reason;
            }
            Event::Command(Some(Command::Close { reason })) => break String::from(reason),
            Event::Read(Ok(0)) => break String::from("the server closed the connection"),
            Event::Read(Err(e)) => break format!("read failed: {e}"),
            Event::Written(Err(e)) => {
                // The server may have answered, or said why it leaves, before it closed the connection.
                is_ended.store(true, Ordering::Relaxed);
                outgoing = Outgoing {
                    is_broken: true,
                    ..Outgoing::default()
                };
                broken = Some((format!("write failed: {e}"), Instant::now() + LAST_READ));
            }
            Event::Written(Ok(())) => {}
            Event::Read(Ok(_)) => match dispatch(&mut framer, &mut routes, &mut bind, &unread) {
                Dispatch::Close(reason) => break reason,
                Dispatch::Pause => paused = true,
                Dispatch::Continue => {}
            },
        }
    };
    tracing::debug!(%reason, pending = routes.len(), "LDAP connection closed");
    fail(&mut routes, &reason);
}

/// Sends a request. One that cannot be encoded, or is too large for the security layer, fails alone; any other failure
/// is the reason to close the connection.
fn send(
    outgoing: &mut Outgoing,
    framer: &mut Framer,
    message: &LdapMessage,
    routes: &mut HashMap<u32, Route>,
) -> core::result::Result<(), String> {
    let Err(error) = outgoing.push(framer, message) else {
        return Ok(());
    };
    let is_refused = matches!(error, Error::Encode(_) | Error::Connector(ConnectorError::Config(_)));
    let reason = error.to_string();
    if let Some(route) = routes.remove(&message.message_id) {
        let _ = route.send(Err(error));
    }
    if is_refused { Ok(()) } else { Err(reason) }
}

fn fail(routes: &mut HashMap<u32, Route>, reason: &str) {
    for (_, route) in routes.drain() {
        let _ = route.send(Err(Error::Closed(reason.to_owned())));
    }
}

/// Waits until `end`, or for ever.
async fn until(end: Option<Instant>) {
    match end {
        Some(end) => tokio::time::sleep_until(end).await,
        None => core::future::pending().await,
    }
}

/// What the I/O task does after routing messages.
enum Dispatch {
    Continue,
    /// A bind ended: stop reading until the client settles the security layer.
    Pause,
    /// Close the connection, for this reason.
    Close(String),
}

/// Routes the complete messages in the buffers.
fn dispatch(
    framer: &mut Framer,
    routes: &mut HashMap<u32, Route>,
    bind: &mut Option<u32>,
    unread: &UnreadLimit,
) -> Dispatch {
    loop {
        let Received { id, message, size } = match framer.next_message() {
            Ok(Some(received)) => received,
            Ok(None) => return Dispatch::Continue,
            Err(e) => return Dispatch::Close(e.to_string()),
        };
        let message = match message {
            Ok(message) => message,
            // It may be why the server leaves, or what a bind changed.
            Err(e) if id == 0 || *bind == Some(id) => return Dispatch::Close(e.to_string()),
            Err(e) => {
                // Its reader gives the request up, and the server is told; what still comes until then is dropped.
                if let Some(route) = routes.get_mut(&id) {
                    let (closed, _) = mpsc::unbounded_channel();
                    let _ = core::mem::replace(route, closed).send(Err(e));
                }
                continue;
            }
        };
        if message.is_unsolicited() {
            // The only unsolicited notification of RFC 4511 is the Notice of Disconnection; the server closes
            // the connection after it.
            return Dispatch::Close(disconnection_reason(&message));
        }
        let last = is_final(&message.protocol_op);
        // The messages after a bind response may use a new security layer: decode nothing more until the client
        // has handled the response. Only the client knows whether it ends the bind (a Sicily negotiation is
        // answered with success, and goes on).
        let bind_ended = *bind == Some(id) && matches!(&message.protocol_op, ProtocolOp::BindResponse(_));
        let route = if last {
            routes.remove(&id)
        } else {
            routes.get(&id).cloned()
        };
        match route {
            Some(route) => {
                // The receiver may be gone (an abandoned search); that is fine.
                let _ = route.send(Ok(unread.hold(message, size)));
            }
            None => tracing::debug!(id, "response to an unknown or abandoned request"),
        }
        if bind_ended {
            *bind = None;
            return Dispatch::Pause;
        }
    }
}

/// Splits the response controls off a message.
pub(crate) fn into_parts(message: LdapMessage) -> (ProtocolOp, Vec<Control>) {
    (message.protocol_op, message.controls)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironldap_connector::Credentials;

    /// Only a server that TLS proved may choose the service that the client asks a ticket for.
    #[test]
    fn service_name() {
        for (host, tls, trust_all, found, expected) in [
            (
                "dc1",
                TlsMode::None,
                false,
                "DC1.example.com",
                Some("ldap/DC1.example.com"),
            ),
            ("dc1", TlsMode::None, false, "evil.example.com", None),
            ("dc1.example.com", TlsMode::None, false, "evil.example.com", None),
            ("dc1.example.com", TlsMode::Ldaps, true, "evil.example.com", None),
            (
                "example.com",
                TlsMode::StartTls,
                false,
                "dc1.example.com",
                Some("ldap/dc1.example.com"),
            ),
            (
                "192.0.2.1",
                TlsMode::None,
                false,
                "dc1.example.com",
                Some("ldap/dc1.example.com"),
            ),
        ] {
            let mut config = ClientConfig::new(host)
                .with_tls(tls)
                .with_auth(Auth::Sasl(Credentials::new("user", "password")));
            config.tls_options.trust_server_certificate = trust_all;
            if needs_dns_host_name(&config) {
                set_spn(&mut config, Some(found.to_owned()));
            }
            let Auth::Sasl(credentials) = config.auth else {
                unreachable!();
            };
            assert_eq!(credentials.spn.as_deref(), expected, "{host} {tls:?}");
        }
    }

    /// Bytes in clear behind the response would pass for what TLS carried.
    #[tokio::test]
    async fn data_behind_a_start_tls_response() {
        let response = [48, 12, 2, 1, 1, 120, 7, 10, 1, 0, 4, 0, 4, 0];
        for (extra, is_ok) in [(&[][..], true), (&response[..3], false), (&response[..], false)] {
            let (client, mut server) = tokio::io::duplex(1024);
            let mut setup = Setup::new(client);
            let answer = async {
                let mut request = [0; 256];
                assert_ne!(server.read(&mut request).await.unwrap(), 0);
                server.write_all(&[&response[..], extra].concat()).await.unwrap();
            };
            let (result, ()) = tokio::join!(setup.start_tls(), answer);
            assert_eq!(result.is_ok(), is_ok, "{result:?}");
        }
    }

    /// Holds up what runs on behalf of a task: tells that it has begun, then waits.
    #[cfg(windows)]
    struct Hold {
        begun: mpsc::UnboundedSender<()>,
        go_on: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    #[cfg(windows)]
    tokio::task_local! {
        static HOLD: Arc<Hold>;
    }

    #[cfg(windows)]
    pub(super) fn held_up<T>(f: impl FnOnce() -> T) -> impl FnOnce() -> T {
        let hold = HOLD.try_with(Arc::clone).ok();
        move || {
            if let Some(hold) = hold {
                hold.begun.send(()).unwrap();
                hold.go_on
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(20))
                    .expect("nothing else ran meanwhile");
            }
            f()
        }
    }

    /// The steps of Windows' library may wait, also with NTLM: the only thread of the runtime serves the others then.
    #[cfg(windows)]
    #[tokio::test]
    async fn logins_held_up_in_the_system_library() {
        use ironldap_connector::{SspiBackend, SspiPackage};
        use ironldap_pdu::{BindResponse, LdapResult};

        async fn answer(server: &mut tokio::io::DuplexStream, code: ResultCode, dn: &str) {
            let mut request = [0; 4096];
            assert_ne!(server.read(&mut request).await.unwrap(), 0);
            let response = BindResponse {
                result: LdapResult {
                    result_code: code,
                    matched_dn: dn.to_owned(),
                    ..LdapResult::default()
                },
                server_sasl_creds: Some(b"no token".to_vec()),
            };
            let message = LdapMessage::new(1, ProtocolOp::BindResponse(response));
            server.write_all(&encode_vec(&message).unwrap()).await.unwrap();
        }

        let credentials = Credentials::new("EXAMPLE\\held-up", "password")
            .with_backend(SspiBackend::System)
            .with_package(SspiPackage::Ntlm)
            .with_spn("ldap/dc.example.com");
        for (auth, code) in [
            (Auth::Sasl(credentials.clone()), ResultCode::SASL_BIND_IN_PROGRESS),
            (Auth::Sicily(credentials), ResultCode::SUCCESS),
        ] {
            let (begun, mut has_begun) = mpsc::unbounded_channel();
            let (go_on, waits) = std::sync::mpsc::channel();
            let hold = Arc::new(Hold {
                begun,
                go_on: std::sync::Mutex::new(waits),
            });
            let (stream, mut server) = tokio::io::duplex(4096);
            let login = tokio::spawn(HOLD.scope(hold, async move {
                let config = ClientConfig::new("dc.example.com").with_auth(auth);
                Setup::new(stream).bind(&config, None).await
            }));

            // Its creation, its first step, and the one after the server's answer.
            for step in 0..3 {
                if step == 2 {
                    answer(&mut server, code, "no token").await;
                }
                has_begun.recv().await.unwrap();
                let (stream, mut other_server) = tokio::io::duplex(4096);
                let config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
                let mut other = Setup::new(stream);
                let (result, ()) = tokio::join!(
                    other.bind(&config, None),
                    answer(&mut other_server, ResultCode::SUCCESS, "")
                );
                result.unwrap();
                assert!(!login.is_finished());
                go_on.send(()).unwrap();
            }
            let error = login.await.unwrap().unwrap_err();
            assert!(matches!(error, Error::Connector(_)), "{error:?}");
        }
    }
}
