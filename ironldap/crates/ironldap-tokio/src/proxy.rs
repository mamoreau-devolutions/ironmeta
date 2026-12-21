//! An LDAP proxy: the Tokio driver of the connector's [`Relay`].
//!
//! [`relay`] serves one client connection: it opens a connection to the server ([`ProxyConfig::upstream`]) and
//! moves the messages between the two through a [`MessageFilter`], which sees each one and may forward, rewrite,
//! deny or drop it. Forwarded messages go out as the bytes that came in.
//!
//! TLS is terminated at the proxy: clients reach it over LDAPS ([`relay_ldaps`]) or StartTLS with the proxy's
//! certificate ([`ProxyConfig::tls`]), and the proxy reaches the server over its own TLS (`upstream.tls`), so the
//! filter sees every message. A SASL security layer, on the other hand, runs end to end between the client and
//! the server (signing or sealing with keys the proxy does not have): after such a bind the filter sees nothing
//! more, and the relay passes the traffic through or, without [`ProxyConfig::allow_sasl_layer`], closes it.
//! Clients that bind with `GSS-SPNEGO` or `GSSAPI` on TLS, or with a simple bind, stay visible.
//!
//! Since the layer is end to end, both connections must agree on it: a client that seals over a plain connection
//! to the proxy cannot do so through a TLS upstream, which Active Directory refuses (`unwillingToPerform`, "Cannot
//! bind using sign/seal on a connection on which TLS or SSL is in effect"). Clients that seal need a plain
//! upstream, or credential injection.
//!
//! TLS ending at the proxy also breaks channel binding: a client that binds with NTLM, Kerberos or Sicily on
//! TLS binds its authentication to the certificate it sees, the proxy's, and a domain controller that checks
//! bindings refuses it (`invalidCredentials`, data `80090346`, `SEC_E_BAD_BINDINGS`). Such clients must leave
//! the binding out (`ClientConfig::channel_binding`), which a domain controller accepts unless it requires
//! bindings, or go through credential injection.
//!
//! [`terminate`] is the other way: credential injection. The proxy authenticates the client itself (a simple
//! bind, checked by an [`Authenticator`]) and talks to the server through a [`Client`] that binds with
//! credentials of its own (`upstream.auth`: NTLM, Kerberos, a certificate...), with whatever protection that
//! bind brings. The client never learns those credentials, and the filter sees every message, because the
//! proxy is an end of both connections.

use std::sync::Arc;

use std::collections::HashMap;

use ironldap_connector::{
    Direction, MessageFilter, Output, Relay, RelayOptions, StartTlsMode, Verdict, response_to, result_mut,
};
use ironldap_pdu::extended::START_TLS_OID;
use ironldap_pdu::{
    Authentication, BindRequest, BindResponse, ExtendedResponse, LdapMessage, LdapResult, ProtocolOp, ResultCode,
    SearchScope, decode_exact, encode_vec, message_len,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::config::{ClientConfig, TlsMode};
use crate::connection::{MAX_MESSAGE_LEN, Setup};
use crate::{Client, Error, Result, tls};

/// Settings of the proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// The server: host, port, TLS mode and TLS settings (`auth` is not used: the client binds through the
    /// proxy).
    pub upstream: ClientConfig,
    /// The proxy's own TLS, for clients that use LDAPS or StartTLS; without it, StartTLS is answered
    /// `unavailable`. See [`server_tls_config`](crate::server_tls_config).
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Pass through the traffic a SASL security layer hides from the filter; when `false`, the proxy closes the
    /// connection instead.
    pub allow_sasl_layer: bool,
    /// The largest message accepted from either side.
    pub max_message_len: usize,
}

impl ProxyConfig {
    pub fn new(upstream: ClientConfig) -> Self {
        Self {
            upstream,
            tls: None,
            allow_sasl_layer: true,
            max_message_len: MAX_MESSAGE_LEN,
        }
    }

    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Boxed = Box<dyn Stream>;

/// Serves one client connection (plain LDAP, where the client may run StartTLS) until either side closes it.
pub async fn relay<S, F>(client: S, config: &ProxyConfig, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: MessageFilter,
{
    run(Box::new(client), config, filter).await
}

/// Serves one LDAPS client connection: the TLS handshake with the proxy's certificate, then as [`relay`].
pub async fn relay_ldaps<S, F>(client: S, config: &ProxyConfig, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: MessageFilter,
{
    let Some(tls) = &config.tls else {
        return Err(Error::Config(String::from("LDAPS needs ProxyConfig::tls")));
    };
    let client = tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client).await?;
    run(Box::new(client), config, filter).await
}

/// Relays between two streams the caller connected, such as a gateway's WebSocket from the client and its own
/// connection to the server: nothing is dialed. `config.upstream.tls` tells what `upstream` is (plain, or TLS that
/// the caller already set up) and `config.upstream.host` names the server for a StartTLS the proxy forwards.
pub async fn relay_streams<S, U, F>(client: S, upstream: U, config: &ProxyConfig, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: MessageFilter,
{
    run_with(Box::new(client), Box::new(upstream), config, filter).await
}

/// Opens the connection to the server, with TLS as configured.
async fn connect_upstream(upstream: &ClientConfig) -> Result<Boxed> {
    let connect = async {
        let tcp = TcpStream::connect((upstream.host.as_str(), upstream.port())).await?;
        tcp.set_nodelay(true)?;
        Ok::<Boxed, Error>(match upstream.tls {
            TlsMode::None => Box::new(tcp),
            TlsMode::Ldaps => Box::new(tls::connect(tcp, &upstream.host, &upstream.tls_options).await?),
            TlsMode::StartTls => {
                let mut setup = Setup::new(tcp);
                setup.start_tls().await?;
                Box::new(tls::connect(setup.stream, &upstream.host, &upstream.tls_options).await?)
            }
        })
    };
    tokio::time::timeout(upstream.connect_timeout, connect)
        .await
        .map_err(|_| Error::Timeout)?
}

async fn run<F: MessageFilter>(client: Boxed, config: &ProxyConfig, filter: F) -> Result<()> {
    let server = connect_upstream(&config.upstream).await?;
    run_with(client, server, config, filter).await
}

async fn run_with<F: MessageFilter>(
    mut client: Boxed,
    mut server: Boxed,
    config: &ProxyConfig,
    filter: F,
) -> Result<()> {
    let start_tls = match (&config.tls, config.upstream.tls) {
        (None, _) => StartTlsMode::Deny,
        (Some(_), TlsMode::None) => StartTlsMode::Forward,
        (Some(_), TlsMode::Ldaps | TlsMode::StartTls) => StartTlsMode::Local,
    };
    let mut relay = Relay::new(
        filter,
        RelayOptions {
            start_tls,
            allow_sasl_layer: config.allow_sasl_layer,
            max_message_len: config.max_message_len,
        },
    );
    let mut from_client = vec![0u8; 16 * 1024];
    let mut from_server = vec![0u8; 16 * 1024];
    loop {
        let outputs = tokio::select! {
            read = client.read(&mut from_client) => {
                let n = read?;
                if n == 0 {
                    let _ = server.shutdown().await;
                    return Ok(());
                }
                relay.from_client(&from_client[..n])?
            }
            read = server.read(&mut from_server) => {
                let n = read?;
                if n == 0 {
                    let _ = client.shutdown().await;
                    return Ok(());
                }
                relay.from_server(&from_server[..n])?
            }
        };
        for output in outputs {
            match output {
                Output::ToServer(bytes) => server.write_all(&bytes).await?,
                Output::ToClient(bytes) => client.write_all(&bytes).await?,
                Output::SaslLayer => tracing::debug!("a SASL security layer hides the messages from here on"),
                Output::Close => {
                    let _ = client.shutdown().await;
                    let _ = server.shutdown().await;
                    return Ok(());
                }
                Output::StartTls { upstream } => {
                    client.flush().await?;
                    if upstream {
                        server.flush().await?;
                        let host = config.upstream.host.as_str();
                        server = Box::new(tls::connect(server, host, &config.upstream.tls_options).await?);
                    }
                    let Some(tls) = &config.tls else {
                        return Err(Error::Config(String::from("StartTLS needs ProxyConfig::tls")));
                    };
                    client = Box::new(tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client).await?);
                    relay.tls_started()?;
                }
            }
        }
        client.flush().await?;
        server.flush().await?;
    }
}

/// Decides whether a client that binds to the proxy may use it, in [`terminate`].
pub trait Authenticator: Send {
    /// Accepts the bind (`Ok`), or refuses it with the result the client gets, such as `invalidCredentials`.
    /// Only simple binds get here: the proxy answers other methods with `authMethodNotSupported`.
    fn authenticate(&mut self, request: &BindRequest) -> core::result::Result<(), LdapResult>;
}

impl<F: FnMut(&BindRequest) -> core::result::Result<(), LdapResult> + Send> Authenticator for F {
    fn authenticate(&mut self, request: &BindRequest) -> core::result::Result<(), LdapResult> {
        self(request)
    }
}

/// Serves one client connection with credential injection: the client binds to the proxy, which checks the
/// bind with `authenticator`, and the requests go to the server on a connection bound with `upstream.auth`.
///
/// Until the client binds, it may only read the rootDSE and run StartTLS (answered by the proxy, with
/// [`ProxyConfig::tls`]). Every request and response goes through `filter`; the responses keep the client's
/// message ids. When the server connection fails, the requests in flight get `unavailable`.
pub async fn terminate<S, A, F>(client: S, config: &ProxyConfig, authenticator: A, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Authenticator,
    F: MessageFilter,
{
    let upstream = Client::connect(&config.upstream).await?;
    terminate_with(Box::new(client), upstream, config, authenticator, filter).await
}

/// As [`terminate`], with the connection to the server opened by the caller (it is not dialed), such as a
/// gateway's outbound connection: the proxy runs StartTLS or the LDAPS handshake over it as `config.upstream.tls`
/// says, and binds with `config.upstream.auth`. The client binds to the proxy, which `authenticator` checks.
pub async fn terminate_streams<S, U, A, F>(
    client: S,
    upstream: U,
    config: &ProxyConfig,
    authenticator: A,
    filter: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Authenticator,
    F: MessageFilter,
{
    let upstream = Client::connect_over(upstream, &config.upstream).await?;
    terminate_with(Box::new(client), upstream, config, authenticator, filter).await
}

async fn terminate_with<A: Authenticator, F: MessageFilter>(
    client: Boxed,
    upstream: Client,
    config: &ProxyConfig,
    authenticator: A,
    filter: F,
) -> Result<()> {
    let result = Terminated::new(client, config, authenticator, filter, upstream.clone())
        .run()
        .await;
    let _ = upstream.unbind();
    result
}

/// [`terminate`] for an LDAPS client connection.
pub async fn terminate_ldaps<S, A, F>(client: S, config: &ProxyConfig, authenticator: A, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Authenticator,
    F: MessageFilter,
{
    let Some(tls) = &config.tls else {
        return Err(Error::Config(String::from("LDAPS needs ProxyConfig::tls")));
    };
    let client = tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client).await?;
    terminate(client, config, authenticator, filter).await
}

/// A response for the client: its message id there, the message from the server, and whether it is the last.
type Upward = (u32, LdapMessage, bool);

struct Terminated<'a, A, F> {
    client: Boxed,
    config: &'a ProxyConfig,
    authenticator: A,
    filter: F,
    upstream: Client,
    bound: bool,
    /// Requests in flight: the client's message id, and the id on the server connection.
    in_flight: HashMap<u32, Option<u32>>,
    responses: (mpsc::UnboundedSender<Upward>, mpsc::UnboundedReceiver<Upward>),
    buffer: Vec<u8>,
}

impl<'a, A: Authenticator, F: MessageFilter> Terminated<'a, A, F> {
    fn new(client: Boxed, config: &'a ProxyConfig, authenticator: A, filter: F, upstream: Client) -> Self {
        Self {
            client,
            config,
            authenticator,
            filter,
            upstream,
            bound: false,
            in_flight: HashMap::new(),
            responses: mpsc::unbounded_channel(),
            buffer: Vec::new(),
        }
    }

    async fn run(mut self) -> Result<()> {
        let mut read = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                n = self.client.read(&mut read) => {
                    let n = n?;
                    if n == 0 {
                        return Ok(());
                    }
                    self.buffer.extend_from_slice(&read[..n]);
                    while let Some(message) = self.next_message()? {
                        if !self.request(message).await? {
                            let _ = self.client.shutdown().await;
                            return Ok(());
                        }
                    }
                }
                Some((id, message, last)) = self.responses.1.recv() => {
                    if last {
                        self.in_flight.remove(&id);
                    }
                    self.response(id, message).await?;
                }
            }
            self.client.flush().await?;
        }
    }

    fn next_message(&mut self) -> Result<Option<LdapMessage>> {
        let len = match message_len(&self.buffer) {
            Ok(len) => len,
            Err(e) if e.is_incomplete() => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if len > self.config.max_message_len {
            return Err(Error::Protocol(format!("message of {len} bytes")));
        }
        if self.buffer.len() < len {
            return Ok(None);
        }
        let message = decode_exact(&self.buffer[..len])?;
        self.buffer.drain(..len);
        Ok(Some(message))
    }

    async fn reply(&mut self, id: u32, op: ProtocolOp) -> Result<()> {
        let bytes = encode_vec(&LdapMessage::new(id, op))?;
        Ok(self.client.write_all(&bytes).await?)
    }

    /// Handles a request from the client; `false` to close the connection.
    async fn request(&mut self, message: LdapMessage) -> Result<bool> {
        let id = message.message_id;
        let message = match self.filter.filter(Direction::ClientToServer, &message) {
            Verdict::Forward => message,
            Verdict::Rewrite(rewritten) => LdapMessage {
                message_id: id,
                ..rewritten
            },
            Verdict::Deny(result) => {
                if let Some(op) = response_to(&message.protocol_op, result) {
                    self.reply(id, op).await?;
                }
                return Ok(true);
            }
            Verdict::Drop => return Ok(true),
            Verdict::Disconnect => return Ok(false),
        };
        match message.protocol_op {
            ProtocolOp::UnbindRequest => return Ok(false),
            ProtocolOp::BindRequest(request) => {
                let result = match &request.authentication {
                    Authentication::Simple(_) => match self.authenticator.authenticate(&request) {
                        Ok(()) => LdapResult::success(),
                        Err(result) => result,
                    },
                    _ => LdapResult::new(
                        ResultCode::AUTH_METHOD_NOT_SUPPORTED,
                        "the proxy accepts simple binds only",
                    ),
                };
                self.bound = result.is_success();
                let response = BindResponse {
                    result,
                    server_sasl_creds: None,
                };
                self.reply(id, ProtocolOp::BindResponse(response)).await?;
            }
            ProtocolOp::AbandonRequest(request) => {
                if let Some(Some(upstream)) = self.in_flight.get(&request.message_id) {
                    self.upstream.abandon(*upstream)?;
                }
            }
            ProtocolOp::ExtendedRequest(request) if request.request_name == START_TLS_OID => {
                let result = match (&self.config.tls, self.in_flight.is_empty()) {
                    (None, _) => LdapResult::new(ResultCode::UNAVAILABLE, "StartTLS is not available"),
                    (Some(_), false) => LdapResult::new(ResultCode::OPERATIONS_ERROR, "requests are in progress"),
                    (Some(_), true) => LdapResult::success(),
                };
                let start = result.is_success();
                let response = ExtendedResponse {
                    result,
                    response_name: Some(START_TLS_OID.to_owned()),
                    response_value: None,
                };
                self.reply(id, ProtocolOp::ExtendedResponse(response)).await?;
                if let (true, Some(tls)) = (start, &self.config.tls) {
                    if !self.buffer.is_empty() {
                        return Err(Error::Protocol(String::from("the client sent data before TLS started")));
                    }
                    self.client.flush().await?;
                    let client = core::mem::replace(&mut self.client, Box::new(tokio::io::duplex(1).0));
                    self.client = Box::new(tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client).await?);
                }
            }
            op => {
                let root_dse = matches!(&op, ProtocolOp::SearchRequest(search)
                    if search.base_object.is_empty() && search.scope == SearchScope::BaseObject);
                if !self.bound && !root_dse {
                    let result = LdapResult::new(ResultCode::OPERATIONS_ERROR, "bind to the proxy first");
                    if let Some(op) = response_to(&op, result) {
                        self.reply(id, op).await?;
                    }
                    return Ok(true);
                }
                let fallback = response_to(
                    &op,
                    LdapResult::new(ResultCode::UNAVAILABLE, "the connection to the server failed"),
                );
                let mut exchange = match self.upstream.send(op, message.controls) {
                    Ok(exchange) => exchange,
                    Err(error) => {
                        tracing::debug!(%error, "request not sent to the server");
                        if let Some(op) = fallback {
                            self.reply(id, op).await?;
                        }
                        return Ok(true);
                    }
                };
                self.in_flight.insert(id, exchange.message_id());
                let sender = self.responses.0.clone();
                tokio::spawn(async move {
                    loop {
                        match exchange.next().await {
                            Ok(Some(message)) => {
                                let last = is_last(&message.protocol_op);
                                if sender.send((id, message, last)).is_err() || last {
                                    return;
                                }
                            }
                            Ok(None) => return,
                            Err(error) => {
                                tracing::debug!(%error, "the server connection failed");
                                if let Some(op) = fallback {
                                    let _ = sender.send((id, LdapMessage::new(id, op), true));
                                }
                                return;
                            }
                        }
                    }
                });
            }
        }
        Ok(true)
    }

    /// Sends a response from the server to the client, under the client's message id.
    async fn response(&mut self, id: u32, message: LdapMessage) -> Result<()> {
        let final_response = is_last(&message.protocol_op);
        let message = match self.filter.filter(Direction::ServerToClient, &message) {
            Verdict::Forward => message,
            Verdict::Rewrite(rewritten) => rewritten,
            Verdict::Deny(result) if final_response => {
                let mut denied = message;
                if let Some(slot) = result_mut(&mut denied.protocol_op) {
                    *slot = result;
                }
                denied
            }
            Verdict::Deny(_) | Verdict::Drop => return Ok(()),
            Verdict::Disconnect => return Err(Error::Closed(String::from("the filter closed the connection"))),
        };
        let bytes = encode_vec(&LdapMessage {
            message_id: id,
            ..message
        })?;
        Ok(self.client.write_all(&bytes).await?)
    }
}

fn is_last(op: &ProtocolOp) -> bool {
    !matches!(
        op,
        ProtocolOp::SearchResultEntry(_) | ProtocolOp::SearchResultReference(_) | ProtocolOp::IntermediateResponse(_)
    )
}
