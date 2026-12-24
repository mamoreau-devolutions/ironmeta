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
//! bind checked by an [`Authenticator`], or with [`ProxyConfig::client_sasl`] a `GSS-SPNEGO`, `GSSAPI` or Sicily
//! bind with the proxy credentials, NTLM or Kerberos for a service key, with the sealing it negotiates) and talks
//! to the server through a [`Client`] that binds with credentials of its own (`upstream.auth`, or per client
//! [`Authenticator::upstream_auth`] from its verified [`ClientIdentity`]: NTLM, Kerberos, a certificate...), with
//! whatever protection that bind brings. The two sides' security layers and TLS are independent. The client never
//! learns those credentials, and the filter sees every message, because the proxy is an end of both connections.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use ironldap_connector::acceptor::{
    Acceptor, AuthPackage, AuthStep, ChannelBindingCheck, KerberosService, NtlmUser, authenticate_user,
};
use ironldap_connector::{
    CurrentLogon, Direction, GSS_SPNEGO, GSSAPI, MessageFilter, Output, ReceiveBuffer, Relay, RelayOptions,
    StartTlsMode, Verdict, response_to, result_mut,
};
use ironldap_pdu::extended::START_TLS_OID;
use ironldap_pdu::{
    Authentication, BindRequest, BindResponse, Control, ExtendedResponse, LdapMessage, LdapResult, ProtocolOp,
    ResultCode, SearchScope, decode_exact, encode_sicily_response, encode_vec, message_len,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::mpsc;

use crate::client::Unsent;
use crate::config::{Auth, ClientConfig, TlsMode};
use crate::connection::{LAST_READ, MAX_MESSAGE_LEN, Setup};
use crate::transport::{self, BoxedStream as Boxed};
use crate::{Client, Error, Exchange, Result, last_writes, tls};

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
    /// connection instead. A filter that enforces rules (such as a non-empty
    /// [`Policy`](ironldap_connector::Policy)) needs `false`: the messages a layer hides would bypass it.
    pub allow_sasl_layer: bool,
    /// The largest message accepted from either side.
    pub max_message_len: usize,
    /// In [`terminate`], the largest message (or SASL buffer) accepted from a client that has not bound yet:
    /// 256 KiB by default, as Active Directory's limit before authentication. Larger ones close the connection.
    pub max_pre_auth_message_len: usize,
    /// In [`terminate`], the SASL and Sicily binds the proxy accepts from clients; without it, simple binds only.
    pub client_sasl: Option<ClientSasl>,
    /// How long a new client has to finish its TLS handshake (LDAPS) and, in [`terminate`], to send its first
    /// request: Active Directory's `InitRecvTimeout`, 120 s. `None` waits forever.
    pub init_recv_timeout: Option<Duration>,
    /// In [`terminate`], how long a client may stay idle (no request from it, none in progress) before the proxy
    /// closes its connection, or take nothing of the responses sent to it: Active Directory's `MaxConnIdleTime`,
    /// 900 s. `None` keeps it open. (A relay leaves
    /// this to the server, which closes an idle connection, and the relay with it.)
    pub max_idle_time: Option<Duration>,
    /// In [`terminate`], the most requests of a client the proxy has in progress at the server, so that a client
    /// that keeps sending without reading its responses cannot make the proxy hold the answers of all of them.
    /// Beyond it, requests wait for room, in order (up to [`MAX_QUEUED_BYTES`] of them, after which the proxy
    /// stops reading the client); abandons and unbinds never wait. 20 by default, as Active Directory's `MaxActiveQueries`.
    pub max_requests_in_flight: usize,
    /// In [`terminate`], the check of the channel binding of a client's NTLM or Kerberos bind on TLS (LDAPS or
    /// StartTLS) to the proxy's certificate, [`ProxyConfig::tls_certificate`]: as Active Directory's
    /// `LdapEnforceChannelBinding`, a wrong binding is always refused, a missing one only with
    /// [`ChannelBindingCheck::Always`]. `WhenSupported` by default.
    pub client_channel_binding: ChannelBindingCheck,
    /// The certificate (DER) the proxy's TLS presents to clients, for [`ProxyConfig::client_channel_binding`];
    /// [`ProxyConfig::with_tls_certificate`] and [`ProxyConfig::with_tls_certificate_and_client_ca`] set it with
    /// [`ProxyConfig::tls`]. Without it the binding is unknown: with `WhenSupported` bindings are not checked (a
    /// warning is logged), with `Always` NTLM and Kerberos binds on TLS are refused.
    pub tls_certificate: Option<Vec<u8>>,
    /// In [`terminate`] and [`terminate_streams`], the client's stream is already protected by TLS that the
    /// caller ended, such as a gateway's WebSocket over HTTPS: the client's binds are checked as on LDAPS (set
    /// [`ProxyConfig::tls_certificate`] to the certificate the client sees), and StartTLS is refused.
    pub client_transport_is_tls: bool,
}

/// The proxy credentials a client may bind with in [`terminate`], besides simple binds: `GSS-SPNEGO` (NTLM for
/// `users`, Kerberos tickets for `kerberos`), `GSSAPI` (Kerberos tickets for `kerberos`) and Sicily NTLM. The security
/// layer the bind negotiates protects the client's connection to the proxy; among these users,
/// [`Authenticator::authenticate_account`] has the last word.
#[derive(Debug, Clone)]
pub struct ClientSasl {
    /// The proxy's NetBIOS name, in NTLM challenges.
    pub computer_name: String,
    /// The NetBIOS domain of `users` (`DOMAIN\user`; a bare `user` matches too).
    pub domain: String,
    pub users: Vec<NtlmUser>,
    /// The service that Kerberos clients ask for.
    pub kerberos: Option<KerberosService>,
    /// Who may come in with a ticket for `kerberos`: `alice` in the service's own realm, `alice@OTHER.COM` in one that it
    /// trusts, whose `alice` is someone else. `users` do not count here, nor do these for NTLM.
    pub kerberos_users: Vec<String>,
}

impl ClientSasl {
    pub fn new(computer_name: impl Into<String>, domain: impl Into<String>, users: Vec<NtlmUser>) -> Self {
        Self {
            computer_name: computer_name.into(),
            domain: domain.into(),
            users,
            kerberos: None,
            kerberos_users: Vec::new(),
        }
    }

    /// Accepts Kerberos tickets for `service` from these [`users`](Self::kerberos_users).
    pub fn with_kerberos<U: Into<String>>(
        mut self,
        service: KerberosService,
        users: impl IntoIterator<Item = U>,
    ) -> Self {
        self.kerberos = Some(service);
        self.kerberos_users = users.into_iter().map(Into::into).collect();
        self
    }
}

impl ProxyConfig {
    pub fn new(upstream: ClientConfig) -> Self {
        Self {
            upstream,
            tls: None,
            allow_sasl_layer: true,
            max_message_len: MAX_MESSAGE_LEN,
            max_pre_auth_message_len: 256 * 1024,
            client_sasl: None,
            init_recv_timeout: Some(Duration::from_secs(120)),
            max_idle_time: Some(Duration::from_secs(900)),
            max_requests_in_flight: 20,
            client_channel_binding: ChannelBindingCheck::WhenSupported,
            tls_certificate: None,
            client_transport_is_tls: false,
        }
    }

    /// The proxy's TLS for clients from a certificate chain (DER, the proxy's certificate first) and its PKCS#8
    /// key, as [`server_tls_config`](crate::server_tls_config) builds it; the certificate also serves the check
    /// of the clients' channel bindings.
    pub fn with_tls_certificate(mut self, chain: &[Vec<u8>], private_key: &[u8]) -> Result<Self> {
        self.tls = Some(crate::server_tls_config(chain, private_key)?);
        self.tls_certificate = chain.first().cloned();
        Ok(self)
    }

    /// As [`ProxyConfig::with_tls_certificate`], and the proxy asks clients for a certificate issued by
    /// `client_ca`, for SASL `EXTERNAL` (see [`server_tls_config_with_client_ca`](crate::server_tls_config_with_client_ca)).
    pub fn with_tls_certificate_and_client_ca(
        mut self,
        chain: &[Vec<u8>],
        private_key: &[u8],
        client_ca: &[u8],
    ) -> Result<Self> {
        self.tls = Some(crate::server_tls_config_with_client_ca(chain, private_key, client_ca)?);
        self.tls_certificate = chain.first().cloned();
        Ok(self)
    }

    /// The proxy's own TLS. Set [`ProxyConfig::tls_certificate`] as well, or client channel bindings cannot be
    /// checked; [`ProxyConfig::with_tls_certificate`] does both.
    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>) -> Self {
        self.tls = Some(tls);
        self
    }
}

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
    let client = accept_tls(tls, client, config).await?;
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

/// The mechanism name of a Sicily NTLM exchange in progress (not a SASL mechanism, so no SASL bind continues it).
const SICILY: &str = "(Sicily)";

/// The certificate a client presented in the TLS handshake (DER).
fn client_certificate<S>(stream: &tokio_rustls::server::TlsStream<S>) -> Option<Vec<u8>> {
    let (_, connection) = stream.get_ref();
    connection.peer_certificates()?.first().map(|c| c.as_ref().to_vec())
}

/// The TLS handshake of a client, within `config.init_recv_timeout`.
async fn accept_tls<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &Arc<rustls::ServerConfig>,
    client: S,
    config: &ProxyConfig,
) -> Result<tokio_rustls::server::TlsStream<S>> {
    let accept = tokio_rustls::TlsAcceptor::from(Arc::clone(tls)).accept(client);
    match config.init_recv_timeout {
        Some(timeout) => Ok(tokio::time::timeout(timeout, accept)
            .await
            .map_err(|_| Error::Timeout)??),
        None => Ok(accept.await?),
    }
}

/// Opens the connection to the server, with TLS as configured.
async fn connect_upstream(upstream: &ClientConfig) -> Result<Boxed> {
    let connect = async {
        let tcp = transport::open(upstream).await?;
        Ok::<Boxed, Error>(match upstream.tls {
            TlsMode::None => tcp,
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

async fn run_with<F: MessageFilter>(client: Boxed, server: Boxed, config: &ProxyConfig, filter: F) -> Result<()> {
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
    let (mut client, mut server) = (Side::new(client), Side::new(server));
    let mut server_first = false;
    // Why one side could not be written to.
    let mut broken: Option<io::Error> = None;
    loop {
        // Once a side is gone, how long to wait for more of what it sent before; the other gets the time of a side that
        // is left for good.
        let limit = match (client.is_gone, server.is_gone) {
            (false, false) => None,
            (true, _) if server.outgoing.len() < MAX_UNSENT => Some(LAST_READ),
            (_, true) if client.outgoing.len() < MAX_UNSENT => Some(LAST_READ),
            _ => Some(last_writes::PATIENCE),
        };
        // Each side is read while the other is written to: with both waiting for their data to be read, nothing would
        // move again. A side whose data the other does not take is not read further.
        let read = core::future::poll_fn(|cx| {
            for from_server in [false, true] {
                let side = if from_server { &mut server } else { &mut client };
                if let Err(error) = side.poll_send(cx) {
                    return Poll::Ready((from_server, Event::Broken(error)));
                }
            }
            for from_server in [server_first, !server_first] {
                let (from, to) = if from_server {
                    (&mut server, &client)
                } else {
                    (&mut client, &server)
                };
                // The proxy answers some requests itself: a client that does not read these answers is not read either.
                if !to.is_gone
                    && to.outgoing.len() < MAX_UNSENT
                    && from.own < MAX_UNSENT
                    && let Poll::Ready(read) = from.poll_read(cx)
                {
                    return Poll::Ready((from_server, Event::Read(read)));
                }
            }
            Poll::Pending
        });
        let (from_server, event) = match limit {
            Some(limit) => tokio::time::timeout(limit, read)
                .await
                .unwrap_or((server.is_gone, Event::Read(Ok(0)))),
            None => read.await,
        };
        let read = match event {
            Event::Read(read) => read,
            Event::Broken(error) if broken.is_none() => {
                // What this side sent before still goes to the other, as the server's last answers or why it leaves.
                let side = if from_server { &mut server } else { &mut client };
                side.leave();
                broken = Some(error);
                continue;
            }
            Event::Broken(error) => return Err(broken.unwrap_or(error).into()),
        };
        // The other side goes first next, so that neither keeps it waiting.
        server_first = !from_server;
        let len = match read {
            Ok(len) if len > 0 => len,
            ended => {
                // What this side sent last still goes to the other, however its connection ended.
                let to = if from_server { &mut client } else { &mut server };
                to.close().await?;
                return Ok(broken.map_or_else(|| ended.map(|_| ()), Err)?);
            }
        };
        let outputs = if from_server {
            relay.from_server(&server.incoming[..len])
        } else {
            relay.from_client(&client.incoming[..len])
        };
        let outputs = match outputs {
            Ok(outputs) => outputs,
            Err(error) => {
                // What came before still goes where it must.
                let _ = tokio::join!(client.close(), server.close());
                return Err(error.into());
            }
        };
        for output in outputs {
            match output {
                Output::ToServer(bytes) => server.push(bytes),
                Output::ToClient(bytes) => {
                    if !from_server && !client.is_gone {
                        client.own += bytes.len();
                    }
                    client.push(bytes);
                }
                Output::SaslLayer => tracing::debug!("a SASL security layer hides the messages from here on"),
                Output::Close => {
                    let (to_client, to_server) = tokio::join!(client.close(), server.close());
                    return to_client.and(to_server);
                }
                Output::StartTls { upstream } => {
                    if let Some(error) = broken {
                        return Err(error.into());
                    }
                    let limit = config.upstream.connect_timeout;
                    client.send_all(limit).await?;
                    server.send_all(limit).await?;
                    if upstream {
                        let host = config.upstream.host.as_str();
                        let connect = tls::connect(server.stream, host, &config.upstream.tls_options);
                        let tls = tokio::time::timeout(limit, connect)
                            .await
                            .map_err(|_| Error::Timeout)??;
                        server = Side::new(Box::new(tls));
                    }
                    let Some(tls) = &config.tls else {
                        return Err(Error::Config(String::from("StartTLS needs ProxyConfig::tls")));
                    };
                    client = Side::new(Box::new(accept_tls(tls, client.stream, config).await?));
                    relay.tls_started()?;
                }
            }
        }
        if let Err(error) = relay.check() {
            let _ = tokio::join!(client.close(), server.close());
            return Err(error.into());
        }
    }
}

/// What happens to a side of a relay.
enum Event {
    Read(io::Result<usize>),
    /// It takes nothing more.
    Broken(io::Error),
}

/// How much data for one side of a relay may wait before the other is not read any more.
const MAX_UNSENT: usize = 64 * 1024;

/// One side of a relay, which is read and written to at the same time.
struct Side {
    stream: Boxed,
    incoming: Vec<u8>,
    outgoing: VecDeque<u8>,
    /// At most how much of `outgoing` answers this side's own requests.
    own: usize,
    is_flushed: bool,
    /// Set once it could not be written to: only what it sent before counts.
    is_gone: bool,
}

/// Waits for what the client must take, no longer than `limit`.
async fn within<T>(limit: Option<Duration>, sending: impl Future<Output = io::Result<T>>) -> Result<T> {
    match limit {
        Some(limit) => Ok(tokio::time::timeout(limit, sending)
            .await
            .map_err(|_| Error::Timeout)??),
        None => Ok(sending.await?),
    }
}

impl Side {
    fn new(stream: Boxed) -> Self {
        Self {
            stream,
            incoming: vec![0; 16 * 1024],
            outgoing: VecDeque::new(),
            own: 0,
            is_flushed: true,
            is_gone: false,
        }
    }

    fn push(&mut self, bytes: Vec<u8>) {
        if !self.is_gone {
            self.outgoing.extend(bytes);
        }
    }

    /// Writes nothing more to it.
    fn leave(&mut self) {
        self.outgoing.clear();
        self.own = 0;
        self.is_flushed = true;
        self.is_gone = true;
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut buffer = ReadBuf::new(&mut self.incoming);
        Pin::new(&mut self.stream)
            .poll_read(cx, &mut buffer)
            .map_ok(|()| buffer.filled().len())
    }

    /// Writes what it can; the task wakes up when it can write more. `Ready` once everything is sent.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> io::Result<Poll<()>> {
        while !self.outgoing.is_empty() {
            let (bytes, _) = self.outgoing.as_slices();
            let Poll::Ready(written) = Pin::new(&mut self.stream).poll_write(cx, bytes) else {
                return Ok(Poll::Pending);
            };
            let written = written?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.outgoing.drain(..written);
            self.own = self.own.min(self.outgoing.len());
            self.is_flushed = false;
        }
        if !self.is_flushed {
            let Poll::Ready(flushed) = Pin::new(&mut self.stream).poll_flush(cx) else {
                return Ok(Poll::Pending);
            };
            flushed?;
            self.is_flushed = true;
        }
        Ok(Poll::Ready(()))
    }

    /// Writes all that waits, then ends the connection once the peer has it.
    async fn close(&mut self) -> Result<()> {
        if self.is_gone {
            return Ok(());
        }
        if last_writes::close(&mut self.stream, self.outgoing.make_contiguous()).await {
            Ok(())
        } else {
            Err(Error::Closed(String::from(
                "the peer did not take what was left for it",
            )))
        }
    }

    /// Writes all that waits; fails when the peer takes nothing for `limit`.
    async fn send_all(&mut self, limit: Duration) -> Result<()> {
        loop {
            let before = self.outgoing.len();
            let sending = core::future::poll_fn(|cx| match self.poll_send(cx) {
                Ok(Poll::Ready(())) => Poll::Ready(Ok(())),
                Ok(Poll::Pending) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            });
            match tokio::time::timeout(limit, sending).await {
                Ok(sent) => return Ok(sent?),
                Err(_) if self.outgoing.len() < before => {}
                Err(_) => return Err(Error::Timeout),
            }
        }
    }
}

/// How a client authenticated to the proxy in [`terminate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuthMethod {
    /// A simple bind, which [`Authenticator::authenticate`] checked.
    Simple,
    /// NTLM, in a `GSS-SPNEGO` or Sicily bind, for one of [`ClientSasl::users`].
    Ntlm,
    /// A Kerberos ticket for [`ClientSasl::kerberos`], in a `GSS-SPNEGO` or `GSSAPI` bind, of one of
    /// [`ClientSasl::kerberos_users`].
    Kerberos,
    /// A TLS client certificate in a SASL `EXTERNAL` bind, which [`Authenticator::authenticate_certificate`]
    /// accepted.
    Certificate,
}

/// A client the proxy authenticated in [`terminate`]: given to [`Authenticator::authenticate_account`] and
/// [`Authenticator::upstream_auth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub method: ClientAuthMethod,
    /// The bind's name for a simple bind (a DN, `DOMAIN\user` or a UPN, as the client wrote it); the account
    /// name for NTLM and Kerberos; for a certificate, the name [`Authenticator::authenticate_certificate`] gave.
    pub name: String,
    /// The NTLM domain the client sent, or the realm of its Kerberos ticket; empty for a simple bind.
    pub domain: String,
}

/// Decides whether a client that binds to the proxy may use it, in [`terminate`], and with which credentials the
/// proxy binds to the server for it.
pub trait Authenticator: Send {
    /// Accepts the bind (`Ok`), or refuses it with the result the client gets, such as `invalidCredentials`.
    /// Only simple binds with a password get here: the proxy answers an anonymous bind itself (the client stays
    /// unbound), refuses an unauthenticated one (a name without a password), and handles SASL and Sicily binds
    /// with [`ProxyConfig::client_sasl`].
    fn authenticate(&mut self, request: &BindRequest) -> core::result::Result<(), LdapResult>;

    /// Accepts a client that a `GSS-SPNEGO`, `GSSAPI` or Sicily bind authenticated (with
    /// [`ProxyConfig::client_sasl`]); every one is accepted by default. An account name says who it is only with
    /// [`ClientIdentity::domain`]: with users of several realms in [`ClientSasl::kerberos_users`], the `administrator`
    /// of each is someone else.
    fn authenticate_account(&mut self, identity: &ClientIdentity) -> core::result::Result<(), LdapResult> {
        let _ = identity;
        Ok(())
    }

    /// Accepts a client that binds with SASL `EXTERNAL` and the TLS client certificate `certificate` (DER; the
    /// proxy's TLS verified it, see [`server_tls_config_with_client_ca`](crate::server_tls_config_with_client_ca)),
    /// asking to act as `authorization_id` (empty for the certificate's own identity): returns the client's name
    /// for [`ClientIdentity`], or the refusal. Certificates are refused by default (`inappropriateAuthentication`).
    fn authenticate_certificate(
        &mut self,
        certificate: &[u8],
        authorization_id: &str,
    ) -> core::result::Result<String, LdapResult> {
        let _ = (certificate, authorization_id);
        Err(LdapResult::new(
            ResultCode::INAPPROPRIATE_AUTHENTICATION,
            "the proxy does not accept certificates",
        ))
    }

    /// The credentials the proxy binds to the server with for a client it authenticated (after
    /// [`authenticate`](Self::authenticate) or [`authenticate_account`](Self::authenticate_account) accepted it):
    /// `None` for [`ProxyConfig::upstream`]'s `auth` (the default), or an error that refuses the client's bind.
    /// When a client binds again as someone with other credentials, the proxy binds its server connection again.
    fn upstream_auth(&mut self, identity: &ClientIdentity) -> core::result::Result<Option<Auth>, LdapResult> {
        let _ = identity;
        Ok(None)
    }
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
/// message ids. When the server connection fails, the requests in flight get `unavailable`; the next request or
/// bind opens another one, unless the caller gave the connection ([`terminate_streams`]).
///
/// The proxy reaches the server only when it needs to, so that a client that never binds never makes it
/// authenticate: a rootDSE read before the bind opens the server connection without binding, and a client's
/// successful bind binds it (or opens it bound). When that fails, the client's bind gets `unavailable`.
pub async fn terminate<S, A, F>(client: S, config: &ProxyConfig, authenticator: A, filter: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Authenticator,
    F: MessageFilter,
{
    terminate_with(
        Box::new(client),
        false,
        Upstream::Unconnected(None),
        config,
        authenticator,
        filter,
    )
    .await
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
    let upstream = Upstream::Unconnected(Some(Box::new(upstream)));
    terminate_with(Box::new(client), false, upstream, config, authenticator, filter).await
}

/// The proxy's connection to the server in [`terminate`], opened when first needed.
enum Upstream {
    /// Not opened yet: the stream the caller gave, or `None` to dial `config.upstream`.
    Unconnected(Option<Boxed>),
    /// Open, without a bind: for rootDSE reads before the client binds.
    Anonymous(Client),
    /// Bound with `config.upstream.auth`.
    Bound(Client),
    /// The given stream failed to connect: there is none to try again.
    Failed,
}

impl Upstream {
    fn client(&self) -> Option<&Client> {
        match self {
            Self::Anonymous(client) | Self::Bound(client) => Some(client),
            Self::Unconnected(_) | Self::Failed => None,
        }
    }
}

async fn terminate_with<A: Authenticator, F: MessageFilter>(
    client: Boxed,
    client_tls: bool,
    upstream: Upstream,
    config: &ProxyConfig,
    authenticator: A,
    filter: F,
) -> Result<()> {
    let mut terminated = Terminated::new(
        client,
        config,
        authenticator,
        filter,
        upstream,
        CurrentLogon::current()?,
    );
    terminated.client_tls = client_tls || config.client_transport_is_tls;
    finish(terminated).await
}

/// Serves the client, then unbinds the server connection.
async fn finish<A: Authenticator, F: MessageFilter>(mut terminated: Terminated<'_, A, F>) -> Result<()> {
    let result = terminated.run().await;
    if matches!(result, Err(Error::Decode(_) | Error::Protocol(_) | Error::Connector(_))) {
        // The answers to the requests before still get to the client.
        last_writes::close(&mut terminated.client, &[]).await;
    }
    if let Some(upstream) = terminated.upstream.client() {
        let _ = upstream.unbind();
    }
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
    // Before anything that waits, after which this may run on another thread.
    let logon = CurrentLogon::current()?;
    let client = accept_tls(tls, client, config).await?;
    let certificate = client_certificate(&client);
    let mut terminated = Terminated::new(
        Box::new(client),
        config,
        authenticator,
        filter,
        Upstream::Unconnected(None),
        logon,
    );
    terminated.client_tls = true;
    terminated.client_certificate = certificate;
    finish(terminated).await
}

/// A response for the client: its message id there, the [`InFlight::serial`] of its request, the message from the
/// server, and whether it is the last.
type Upward = (u32, u64, LdapMessage, bool);

/// How many bytes of requests may wait for room in [`terminate`] (see [`ProxyConfig::max_requests_in_flight`])
/// before the proxy stops reading the client.
pub const MAX_QUEUED_BYTES: usize = 1024 * 1024;
/// The most bytes of the server's responses the proxy holds for a client, unless
/// [`ClientConfig::max_unread_bytes`](crate::ClientConfig::max_unread_bytes) says otherwise.
const MAX_UNREAD_BYTES: usize = 4 * 1024 * 1024;

/// A request of the client in progress at the server.
struct InFlight {
    /// Tells this request from an earlier, abandoned one with the same message id.
    serial: u64,
    /// Its message id on the server connection.
    upstream: Option<u32>,
    /// The task that relays its responses, and keeps the server connection open.
    task: tokio::task::AbortHandle,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Terminated<'a, A, F> {
    client: Boxed,
    config: &'a ProxyConfig,
    authenticator: A,
    filter: F,
    upstream: Upstream,
    /// Whether the proxy dials the server, and so can open another connection when one closed.
    dials: bool,
    /// The credentials [`Authenticator::upstream_auth`] picked for the client, if not `config.upstream.auth`.
    upstream_auth: Option<Auth>,
    /// Whom the credentials of the current user are for, whichever thread opens the connection to the server.
    logon: Option<CurrentLogon>,
    /// Whether a bound server connection must bind again, with other credentials, before the client's next use.
    rebind_upstream: bool,
    /// Whether the client's connection is on TLS (LDAPS, or after StartTLS), which its binds may bind to.
    client_tls: bool,
    /// The certificate the client presented in the TLS handshake, for SASL `EXTERNAL`.
    client_certificate: Option<Vec<u8>>,
    bound: bool,
    /// Requests in flight, by the client's message id.
    in_flight: HashMap<u32, InFlight>,
    /// The [`InFlight::serial`] of the next request.
    next_serial: u64,
    /// Whether the client has yet to send its first request, and when it or the server last did something.
    first_request: bool,
    active: tokio::time::Instant,
    /// Requests received that wait for room among those in flight, and their size.
    queued: VecDeque<(LdapMessage, usize)>,
    queued_bytes: usize,
    responses: (mpsc::Sender<Upward>, mpsc::Receiver<Upward>),
    /// Bytes from the client as received, and LDAP bytes once the client's security layer unwrapped them.
    raw: Vec<u8>,
    buffer: ReceiveBuffer,
    /// A bind in progress, with its mechanism (`GSS-SPNEGO`, `GSSAPI` or Sicily's package name): a step of
    /// another mechanism starts a new exchange instead of continuing this one.
    negotiation: Option<(String, Acceptor)>,
    /// The security layer of the client's bind to the proxy.
    layer: Option<Acceptor>,
    /// Whether the client wraps its messages in the layer, known from its first bytes after the bind.
    sealed: Option<bool>,
}

impl<'a, A: Authenticator, F: MessageFilter> Terminated<'a, A, F> {
    fn new(
        client: Boxed,
        config: &'a ProxyConfig,
        authenticator: A,
        filter: F,
        upstream: Upstream,
        logon: Option<CurrentLogon>,
    ) -> Self {
        Self {
            client,
            config,
            authenticator,
            filter,
            dials: matches!(upstream, Upstream::Unconnected(None)),
            upstream,
            upstream_auth: None,
            logon,
            rebind_upstream: false,
            client_tls: false,
            client_certificate: None,
            bound: false,
            in_flight: HashMap::new(),
            next_serial: 0,
            first_request: true,
            active: tokio::time::Instant::now(),
            queued: VecDeque::new(),
            queued_bytes: 0,
            responses: mpsc::channel(8),
            raw: Vec::new(),
            buffer: ReceiveBuffer::default(),
            negotiation: None,
            layer: None,
            sealed: None,
        }
    }

    /// The server closed the connection: the next use opens another, unless the caller gave this one.
    fn lose_upstream(&mut self) {
        tracing::debug!(self.dials, "the server closed the connection");
        self.upstream = if self.dials {
            Upstream::Unconnected(None)
        } else {
            Upstream::Failed
        };
    }

    /// Sends a request to the server.
    async fn forward(&mut self, op: ProtocolOp, controls: Vec<Control>) -> Result<Exchange> {
        match self.upstream(self.bound).await?.send_or_return(op, controls) {
            Ok(exchange) => Ok(exchange),
            Err(Unsent::Refused(error)) => Err(error),
            // Closed since it was looked at: the server got nothing. A request that did go out is not sent again, as the
            // server may have run it.
            Err(Unsent::Closed(request)) => {
                let (op, controls) = *request;
                self.lose_upstream();
                self.upstream(self.bound).await?.send(op, controls)
            }
        }
    }

    /// The connection to the server, opened (and, with `bind`, bound) now if it is not yet.
    async fn upstream(&mut self, bind: bool) -> Result<Client> {
        let auth = self
            .upstream_auth
            .clone()
            .unwrap_or_else(|| self.config.upstream.auth.clone())
            .with_logon(self.logon.as_ref());
        let anonymous_server = matches!(auth, Auth::None);
        // Servers close idle connections. Kept, the closed one would fail every request from now on.
        if self.upstream.client().is_some_and(Client::is_closed) {
            self.lose_upstream();
        }
        // Bound already, but as another client; or not yet, for a rootDSE read before the bind.
        let binds_again = bind
            && match &self.upstream {
                Upstream::Anonymous(_) => !anonymous_server,
                Upstream::Bound(_) => self.rebind_upstream,
                Upstream::Unconnected(_) | Upstream::Failed => false,
            };
        if binds_again && let Some(client) = self.upstream.client().cloned() {
            // After a failure, it is bound as nobody.
            self.upstream = Upstream::Anonymous(client.clone());
            let bound = client
                .rebind(if anonymous_server {
                    Auth::Anonymous
                } else {
                    auth.clone()
                })
                .await;
            match bound {
                Ok(()) => {
                    self.rebind_upstream = false;
                    self.upstream = Upstream::Bound(client);
                }
                // The server had closed it, which only shows now: a new connection does.
                Err(Error::Closed(_)) if self.dials => self.lose_upstream(),
                Err(error) => return Err(error),
            }
        }
        match core::mem::replace(&mut self.upstream, Upstream::Failed) {
            Upstream::Unconnected(stream) => {
                let mut config = self.config.upstream.clone();
                config.auth = if bind { auth } else { Auth::None };
                // A client that does not read its responses makes the server wait, not the proxy hold them. Every
                // response goes on to the client, so none is left unread while others wait.
                config.max_unread_bytes.get_or_insert(MAX_UNREAD_BYTES);
                self.rebind_upstream = false;
                let dialed = stream.is_none();
                let connected = match stream {
                    Some(stream) => Client::connect_over(stream, &config).await,
                    None => Client::connect(&config).await,
                };
                let client = match connected {
                    Ok(client) => client,
                    Err(error) => {
                        // A dialed connection can be tried again by the next request; a given stream is spent.
                        if dialed {
                            self.upstream = Upstream::Unconnected(None);
                        }
                        return Err(error);
                    }
                };
                self.upstream = if bind || anonymous_server {
                    Upstream::Bound(client.clone())
                } else {
                    Upstream::Anonymous(client.clone())
                };
                Ok(client)
            }
            Upstream::Failed => Err(Error::Closed(String::from("the connection to the server failed"))),
            other => {
                self.upstream = other;
                self.upstream
                    .client()
                    .cloned()
                    .ok_or_else(|| Error::Closed(String::from("no connection to the server")))
            }
        }
    }

    async fn run(&mut self) -> Result<()> {
        let mut read = vec![0u8; 16 * 1024];
        // The client's first request is due within `init_recv_timeout`; after it, an idle client (nothing in
        // progress) is closed after `max_idle_time`.
        loop {
            let limit = if self.first_request {
                self.config.init_recv_timeout
            } else if self.in_flight.is_empty() {
                self.config.max_idle_time
            } else {
                None
            };
            let deadline = limit.map(|limit| self.active + limit);
            let reading = self.queued_bytes < MAX_QUEUED_BYTES;
            tokio::select! {
                n = self.client.read(&mut read), if reading => {
                    let n = n?;
                    if n == 0 {
                        return Ok(());
                    }
                    self.raw.extend_from_slice(&read[..n]);
                    self.unwrap_layer()?;
                    if !self.requests().await? {
                        last_writes::close(&mut self.client, &[]).await;
                        return Ok(());
                    }
                }
                Some((id, serial, message, last)) = self.responses.1.recv() => {
                    // An abandoned request is no longer in flight: what the server still sends for it is dropped.
                    if self.in_flight.get(&id).is_some_and(|request| request.serial == serial) {
                        if last {
                            self.in_flight.remove(&id);
                        }
                        self.response(id, message).await?;
                        self.active = tokio::time::Instant::now();
                    }
                    // Requests that waited for room.
                    if !self.requests().await? {
                        last_writes::close(&mut self.client, &[]).await;
                        return Ok(());
                    }
                }
                () = sleep_until(deadline) => {
                    tracing::debug!(self.first_request, "the client was idle too long");
                    last_writes::close(&mut self.client, &[]).await;
                    return Ok(());
                }
            }
            within(self.config.max_idle_time, self.client.flush()).await?;
        }
    }

    fn limit(&self) -> usize {
        self.config.max_requests_in_flight.max(1)
    }

    /// Handles the requests received: those there is room for, abandons and unbinds at once, the others queued
    /// up to the limit. `false` to close the connection.
    async fn requests(&mut self) -> Result<bool> {
        loop {
            while self.in_flight.len() < self.limit()
                && let Some((message, size)) = self.queued.pop_front()
            {
                self.queued_bytes -= size;
                if !self.request(message).await? {
                    return Ok(false);
                }
                // Idle from the end of the request on: a bind can take long, when the proxy binds to the server.
                self.active = tokio::time::Instant::now();
            }
            if self.queued_bytes >= MAX_QUEUED_BYTES {
                return Ok(true);
            }
            let before = self.buffer.len();
            let Some(message) = self.next_message()? else {
                return Ok(true);
            };
            let size = before - self.buffer.len();
            self.first_request = false;
            self.active = tokio::time::Instant::now();
            match &message.protocol_op {
                // A request still waiting is dropped with its abandon: the server never saw it.
                ProtocolOp::AbandonRequest(abandon)
                    if self.queued.iter().any(|(q, _)| q.message_id == abandon.message_id) =>
                {
                    let id = abandon.message_id;
                    self.queued.retain(|(q, _)| q.message_id != id);
                    self.queued_bytes = self.queued.iter().map(|(_, size)| size).sum();
                }
                ProtocolOp::AbandonRequest(_) | ProtocolOp::UnbindRequest => {
                    if !self.request(message).await? {
                        return Ok(false);
                    }
                }
                _ => {
                    self.queued_bytes += size;
                    self.queued.push_back((message, size));
                }
            }
        }
    }

    /// The largest message the client may send now: less before it binds.
    fn max_receive(&self) -> usize {
        if self.bound {
            self.config.max_message_len
        } else {
            self.config.max_pre_auth_message_len.min(self.config.max_message_len)
        }
    }

    fn next_message(&mut self) -> Result<Option<LdapMessage>> {
        let len = match message_len(&self.buffer) {
            Ok(len) => len,
            Err(e) if e.is_incomplete() => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if len > self.max_receive() {
            return Err(Error::Protocol(format!("message of {len} bytes")));
        }
        if self.buffer.len() < len {
            return Ok(None);
        }
        let message = decode_exact(&self.buffer[..len])?;
        self.buffer.consume(len);
        Ok(Some(message))
    }

    /// Moves the client's LDAP bytes to `buffer`, unwrapping SASL buffers when its security layer is in use.
    fn unwrap_layer(&mut self) -> Result<()> {
        let max = self.max_receive();
        let Some(layer) = self.layer.as_mut() else {
            self.buffer.tail().append(&mut self.raw);
            return Ok(());
        };
        if self.sealed.is_none()
            && let Some(&first) = self.raw.first()
        {
            self.sealed = Some(first != 0x30);
        }
        if self.sealed != Some(true) {
            self.buffer.tail().append(&mut self.raw);
            return Ok(());
        }
        while let Some(header) = self.raw.get(..4) {
            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
            let len = usize::try_from(len).map_err(|e| Error::Protocol(e.to_string()))?;
            if len > max {
                return Err(Error::Protocol(format!("SASL buffer of {len} bytes")));
            }
            let Some(token) = self.raw.get(4..4 + len) else {
                break;
            };
            let plain = layer
                .unseal(token)
                .map_err(|e| Error::Protocol(format!("the client's SASL buffer: {e}")))?;
            self.buffer.tail().extend(plain);
            self.raw.drain(..4 + len);
        }
        Ok(())
    }

    /// Sends LDAP bytes to the client, in its security layer when it uses one. A client that takes nothing of them for
    /// the idle time is as good as gone.
    async fn send(&mut self, mut bytes: Vec<u8>) -> Result<()> {
        if self.sealed == Some(true)
            && let Some(layer) = self.layer.as_mut()
        {
            bytes = layer
                .wrap(&bytes)
                .map_err(|e| Error::Protocol(format!("sealing for the client: {e}")))?;
        }
        for part in bytes.chunks(16 * 1024) {
            within(self.config.max_idle_time, self.client.write_all(part)).await?;
        }
        Ok(())
    }

    async fn reply(&mut self, id: u32, op: ProtocolOp) -> Result<()> {
        let bytes = encode_vec(&LdapMessage::new(id, op))?;
        self.send(bytes).await
    }

    /// Answers a client bind. Any bind makes the client anonymous and ends its security layer once answered,
    /// unless a `GSS-SPNEGO` or Sicily bind is in progress (the layer stays) or succeeds (its layer replaces it).
    async fn bind(&mut self, id: u32, request: &BindRequest) -> Result<()> {
        // RFC 4511 4.2.1: the requests in progress complete or are abandoned before a bind. Their responses would
        // go out under the old identity, and in clear if the bind sets up a security layer.
        let outstanding: Vec<InFlight> = self.in_flight.drain().map(|(_, request)| request).collect();
        for request in &outstanding {
            self.abandon(request);
        }
        self.bound = false;
        let mut next_layer = Some(None);
        let mut anonymous = false;
        let failed = |message: &str| LdapResult::new(ResultCode::INVALID_CREDENTIALS, message);
        let mut raw_reply = None;
        let mut creds = None;
        // Who the client is, once authenticated.
        let mut identity = None;
        let sasl = self.config.client_sasl.as_ref();
        let result = match (&request.authentication, sasl) {
            // A simple bind without a password authenticates nobody (RFC 4513 5.1.1 and 5.1.2), whatever an
            // authenticator would say: anonymous succeeds and leaves the client unbound, an unauthenticated bind
            // (a name without a password) is refused.
            (Authentication::Sasl(bind), _) if bind.mechanism.eq_ignore_ascii_case("EXTERNAL") => {
                match self.client_certificate.as_deref() {
                    None => LdapResult::new(ResultCode::INAPPROPRIATE_AUTHENTICATION, "no TLS client certificate"),
                    Some(certificate) => {
                        let authorization_id =
                            String::from_utf8_lossy(bind.credentials.as_deref().unwrap_or_default()).into_owned();
                        match self
                            .authenticator
                            .authenticate_certificate(certificate, &authorization_id)
                        {
                            Ok(name) => {
                                identity = Some(ClientIdentity {
                                    method: ClientAuthMethod::Certificate,
                                    name,
                                    domain: String::new(),
                                });
                                LdapResult::success()
                            }
                            Err(result) => result,
                        }
                    }
                }
            }
            (Authentication::Simple(password), _) if password.is_empty() => {
                anonymous = true;
                if request.name.is_empty() {
                    LdapResult::success()
                } else {
                    LdapResult::new(
                        ResultCode::UNWILLING_TO_PERFORM,
                        "unauthenticated binds are not allowed",
                    )
                }
            }
            (Authentication::Simple(_), _) => match self.authenticator.authenticate(request) {
                Ok(()) => {
                    identity = Some(ClientIdentity {
                        method: ClientAuthMethod::Simple,
                        name: request.name.clone(),
                        domain: String::new(),
                    });
                    LdapResult::success()
                }
                Err(result) => result,
            },
            (Authentication::Sasl(bind), Some(sasl))
                if bind.mechanism.eq_ignore_ascii_case(GSS_SPNEGO)
                    || (bind.mechanism.eq_ignore_ascii_case(GSSAPI) && sasl.kerberos.is_some()) =>
            {
                let gssapi = sasl
                    .kerberos
                    .as_ref()
                    .filter(|_| bind.mechanism.eq_ignore_ascii_case(GSSAPI));
                let binding = self.channel_binding();
                let mechanism = bind.mechanism.to_ascii_uppercase();
                let ongoing = self.negotiation.take().filter(|(m, _)| *m == mechanism).map(|(_, a)| a);
                let acceptor = match (ongoing, gssapi) {
                    (Some(acceptor), _) => Ok(acceptor),
                    (None, Some(kerberos)) => Acceptor::gssapi(&sasl.computer_name, kerberos),
                    (None, None) => {
                        Acceptor::new(&sasl.computer_name, &sasl.domain, &sasl.users, sasl.kerberos.as_ref())
                    }
                }
                .map(|mut acceptor| {
                    acceptor.set_max_buffer(self.config.max_message_len);
                    if let Some((data, check)) = binding {
                        acceptor.check_channel_binding(data, check);
                    }
                    acceptor
                });
                let token = bind.credentials.as_deref().unwrap_or_default();
                match acceptor.and_then(|mut acceptor| acceptor.step(token).map(|step| (acceptor, step))) {
                    Ok((acceptor, AuthStep::Continue(token))) => {
                        next_layer = None;
                        self.negotiation = Some((mechanism, acceptor));
                        creds = Some(token);
                        LdapResult::new(ResultCode::SASL_BIND_IN_PROGRESS, "")
                    }
                    Ok((
                        _,
                        AuthStep::Done {
                            account,
                            domain,
                            package,
                            ..
                        },
                    )) if package == AuthPackage::Kerberos
                        && !sasl.kerberos.as_ref().is_some_and(|service| {
                            let mut users = sasl.kerberos_users.iter();
                            users.any(|user| service.is_client(user, &account, &domain))
                        }) =>
                    {
                        // A ticket proves who the client is, not that it may come in.
                        tracing::debug!(account, domain, "a Kerberos client that is no user of the proxy");
                        failed("the client is no user of the proxy")
                    }
                    Ok((
                        acceptor,
                        AuthStep::Done {
                            token,
                            account,
                            domain,
                            package,
                        },
                    )) => {
                        creds = (!token.is_empty()).then_some(token);
                        let client = ClientIdentity {
                            method: match package {
                                AuthPackage::Kerberos => ClientAuthMethod::Kerberos,
                                AuthPackage::Ntlm => ClientAuthMethod::Ntlm,
                            },
                            name: account,
                            domain,
                        };
                        match self.authenticator.authenticate_account(&client) {
                            Ok(()) => {
                                next_layer = Some(Some(acceptor));
                                identity = Some(client);
                                LdapResult::success()
                            }
                            Err(result) => result,
                        }
                    }
                    Err(error) => failed(&error.to_string()),
                }
            }
            (Authentication::SicilyPackageDiscovery(_), Some(_)) => {
                next_layer = None;
                raw_reply = Some(b"NTLM".to_vec());
                LdapResult::success()
            }
            (Authentication::SicilyNegotiate(token), Some(sasl)) => {
                let mut acceptor = Acceptor::ntlm(&sasl.computer_name);
                if let Some((data, check)) = self.channel_binding() {
                    acceptor.check_channel_binding(data, check);
                }
                match acceptor.step(token) {
                    Ok(AuthStep::Continue(challenge)) => {
                        next_layer = None;
                        self.negotiation = Some((String::from(SICILY), acceptor));
                        raw_reply = Some(challenge);
                        LdapResult::success()
                    }
                    Ok(AuthStep::Done { .. }) => failed("unexpected end of the NTLM exchange"),
                    Err(error) => failed(&error.to_string()),
                }
            }
            (Authentication::SicilyResponse(token), Some(sasl)) => {
                match self.sicily_authenticate(sasl.clone(), token) {
                    Ok((acceptor, account, domain)) => {
                        let client = ClientIdentity {
                            method: ClientAuthMethod::Ntlm,
                            name: account,
                            domain,
                        };
                        match self.authenticator.authenticate_account(&client) {
                            Ok(()) => {
                                next_layer = Some(Some(acceptor));
                                identity = Some(client);
                                LdapResult::success()
                            }
                            Err(result) => result,
                        }
                    }
                    Err(message) => failed(&message),
                }
            }
            _ => LdapResult::new(
                ResultCode::AUTH_METHOD_NOT_SUPPORTED,
                if sasl.is_some() {
                    "the proxy accepts simple, GSS-SPNEGO, GSSAPI (with Kerberos) and Sicily binds"
                } else {
                    "the proxy accepts simple binds only"
                },
            ),
        };
        let mut result = result;
        if result.is_success()
            && next_layer.is_some()
            && let Some(identity) = identity
        {
            // The credentials for the server: a change binds the server connection again before its next use.
            match self.authenticator.upstream_auth(&identity) {
                Ok(auth) => {
                    if matches!(self.upstream, Upstream::Bound(_)) && (auth.is_some() || self.upstream_auth.is_some()) {
                        self.rebind_upstream = true;
                    }
                    self.upstream_auth = auth;
                }
                Err(refused) => {
                    result = refused;
                    next_layer = Some(None);
                }
            }
        }
        if result.is_success() && next_layer.is_some() && !anonymous {
            // The client is in: the proxy's own bind to the server, if not done yet. Without it, the client is
            // not bound either.
            if let Err(error) = self.upstream(true).await {
                tracing::debug!(%error, "the proxy could not bind to the server");
                result = LdapResult::new(ResultCode::UNAVAILABLE, "the proxy could not reach the server");
                next_layer = Some(None);
            }
        }
        if next_layer.is_some() {
            self.negotiation = None;
        }
        self.bound = result.is_success() && next_layer.is_some() && !anonymous;
        match raw_reply {
            Some(server_creds) => {
                let bytes = encode_sicily_response(id, result.result_code, "", &server_creds)?;
                self.send(bytes).await?;
            }
            None => {
                let response = BindResponse {
                    result,
                    server_sasl_creds: creds,
                };
                self.reply(id, ProtocolOp::BindResponse(response)).await?;
            }
        }
        if let Some(layer) = next_layer {
            within(self.config.max_idle_time, self.client.flush()).await?;
            // A client that asked for a layer sends nothing in clear from here on (on TLS there is none): what came
            // in clear after its bind is from someone else, and must not run as the client.
            let protected = !self.client_tls && layer.as_ref().is_some_and(Acceptor::is_protected);
            if protected && (!self.buffer.is_empty() || !self.queued.is_empty()) {
                return Err(Error::Protocol(String::from(
                    "a message in clear after a bind with a security layer",
                )));
            }
            self.layer = layer;
            self.sealed = protected.then_some(true);
        }
        Ok(())
    }

    /// The binding the client's NTLM and Kerberos binds must carry, on TLS with the proxy's certificate known.
    fn channel_binding(&self) -> Option<(Vec<u8>, ChannelBindingCheck)> {
        let check = self.config.client_channel_binding;
        if !self.client_tls || check == ChannelBindingCheck::Never {
            return None;
        }
        let Some(certificate) = self.config.tls_certificate.as_deref() else {
            tracing::warn!(
                ?check,
                "ProxyConfig::tls_certificate is not set: the client's channel binding cannot be checked"
            );
            // Under `Always`, an end point without a hash, which no client binding matches: the bind is refused.
            return (check == ChannelBindingCheck::Always).then(|| (b"tls-server-end-point:".to_vec(), check));
        };
        let data = ironldap_connector::tls_server_end_point(&crate::certificate_hash(certificate));
        Some((data, check))
    }

    /// The AUTHENTICATE step of a Sicily bind: the user it names must be one of the proxy credentials.
    fn sicily_authenticate(
        &mut self,
        sasl: ClientSasl,
        token: &[u8],
    ) -> core::result::Result<(Acceptor, String, String), String> {
        let mut acceptor = self
            .negotiation
            .take()
            .filter(|(mechanism, _)| mechanism == SICILY)
            .map(|(_, acceptor)| acceptor)
            .ok_or_else(|| String::from("no Sicily negotiation in progress"))?;
        let (user, domain) =
            authenticate_user(token).ok_or_else(|| String::from("not an NTLM AUTHENTICATE message"))?;
        let known = sasl
            .users
            .iter()
            .find(|known| known.account.eq_ignore_ascii_case(&user))
            .ok_or_else(|| String::from("unknown user"))?;
        acceptor
            .set_ntlm_user(&user, &domain, &known.password)
            .map_err(|e| e.to_string())?;
        match acceptor.step(token) {
            Ok(AuthStep::Done { .. }) => Ok((acceptor, user, domain)),
            Ok(AuthStep::Continue(_)) => Err(String::from("unexpected NTLM step")),
            Err(error) => Err(error.to_string()),
        }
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
            ProtocolOp::BindRequest(request) => self.bind(id, &request).await?,
            ProtocolOp::AbandonRequest(request) => {
                // The client expects nothing more for it ([RFC 4511] 4.11): it no longer takes room.
                if let Some(abandoned) = self.in_flight.remove(&request.message_id) {
                    self.abandon(&abandoned);
                }
            }
            ProtocolOp::ExtendedRequest(request) if request.request_name == START_TLS_OID => {
                let result = match (&self.config.tls, self.in_flight.is_empty()) {
                    _ if self.layer.is_some() => {
                        LdapResult::new(ResultCode::OPERATIONS_ERROR, "a SASL security layer is in effect")
                    }
                    // RFC 4511 4.14.1: TLS is already established.
                    _ if self.client_tls => LdapResult::new(ResultCode::OPERATIONS_ERROR, "TLS is already in effect"),
                    (None, _) => LdapResult::new(ResultCode::UNAVAILABLE, "StartTLS is not available"),
                    // RFC 4511 4.14.1.
                    (Some(_), _) if self.negotiation.is_some() => {
                        LdapResult::new(ResultCode::OPERATIONS_ERROR, "a bind is in progress")
                    }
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
                    // Requests already queued came in clear too: they must not run as if TLS had carried them.
                    if !self.buffer.is_empty() || !self.raw.is_empty() || !self.queued.is_empty() {
                        return Err(Error::Protocol(String::from("the client sent data before TLS started")));
                    }
                    within(self.config.max_idle_time, self.client.flush()).await?;
                    let client = core::mem::replace(&mut self.client, Box::new(tokio::io::duplex(1).0));
                    let client = accept_tls(tls, client, self.config).await?;
                    self.client_certificate = client_certificate(&client);
                    self.client = Box::new(client);
                    self.client_tls = true;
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
                // RFC 4511 4.1.1.1: a message id may not be reused while its request is outstanding.
                if self.in_flight.contains_key(&id) {
                    return Err(Error::Protocol(format!("message id {id} is already in use")));
                }
                let fallback = response_to(
                    &op,
                    LdapResult::new(ResultCode::UNAVAILABLE, "the connection to the server failed"),
                );
                let mut exchange = match self.forward(op, message.controls).await {
                    Ok(exchange) => exchange,
                    Err(error) => {
                        tracing::debug!(%error, "request not sent to the server");
                        if let Some(op) = fallback {
                            self.reply(id, op).await?;
                        }
                        return Ok(true);
                    }
                };
                // The client decides how long it waits: a change notification search may stay quiet for hours.
                exchange.set_timeout(None);
                let upstream = exchange.message_id();
                let sender = self.responses.0.clone();
                let serial = self.next_serial;
                self.next_serial += 1;
                let task = tokio::spawn(async move {
                    loop {
                        match exchange.next().await {
                            Ok(Some(message)) => {
                                let last = is_last(&message.protocol_op);
                                if sender.send((id, serial, message, last)).await.is_err() || last {
                                    return;
                                }
                            }
                            Ok(None) => return,
                            Err(error) => {
                                tracing::debug!(%error, "the server connection failed");
                                if let Some(op) = fallback {
                                    let _ = sender.send((id, serial, LdapMessage::new(id, op), true)).await;
                                }
                                return;
                            }
                        }
                    }
                });
                let task = task.abort_handle();
                self.in_flight.insert(id, InFlight { serial, upstream, task });
            }
        }
        Ok(true)
    }

    /// Stops relaying the responses to a request, and abandons it at the server.
    fn abandon(&mut self, request: &InFlight) {
        request.task.abort();
        if let (Some(upstream), Some(client)) = (request.upstream, self.upstream.client()) {
            // It fails on a closed connection, where there is nothing left to abandon.
            let _ = client.abandon(upstream);
        }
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
        self.send(bytes).await
    }
}

/// Sleeps until `deadline`, or forever without one.
async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => core::future::pending().await,
    }
}

fn is_last(op: &ProtocolOp) -> bool {
    !matches!(
        op,
        ProtocolOp::SearchResultEntry(_) | ProtocolOp::SearchResultReference(_) | ProtocolOp::IntermediateResponse(_)
    )
}
