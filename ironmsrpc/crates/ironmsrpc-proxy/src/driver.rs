//! The Tokio drivers of a proxy.
//!
//! - [`relay`]: forwards the PDUs of one client connection to one server connection and back, through a
//!   [`Relay`] and its [`Filter`]. Both sides are any [`Transport`] of ironmsrpc-tokio: TCP or any byte stream
//!   ([`StreamTransport`], also for a pipe or TLS stream accepted from a client), an SMB named pipe
//!   (`PipeTransport`) or RPC over HTTP (`HttpTransport`) towards the server.
//! - [`reoriginate`]: terminates the client's association on the proxy (an ironmsrpc-server
//!   [`ServerConnection`], authenticating the client or not) and makes each allowed call again on an
//!   association the proxy opened to the server with its own credentials (credential injection). The filter
//!   gets every stub it asks for ([`Filter::wants_stub`]) in the clear, whatever the authentication levels; the
//!   other calls stream through, fragment by fragment, both ways.
//! - [`reoriginate_streams`]: the same over a stream to the server that the caller opened (a gateway's), binding
//!   the outbound association only once the client has authenticated and makes its first call, with the
//!   interfaces it bound: the proxy need not know them in advance.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{ConnectionConfig, Event, IncomingCall, LoginTimer, ServerConnection};
use ironmsrpc_tokio::connector::sspi::ErrorKind;
use ironmsrpc_tokio::connector::{Binder, ConnectorError};
use ironmsrpc_tokio::{
    Error, RpcClient, StreamTransport, StreamingResponse, Transport, TransportReader, TransportWriter,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;

use crate::filter::{ClientIdentity, Filter, RequestInfo, StubVisibility, Verdict};
use crate::relay::{MAX_HELD_STUB, Output, Relay};

/// Why a proxied connection ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProxyError {
    /// A transport failed.
    Transport(Error),
    /// The relay or the terminated association failed.
    Protocol(String),
}

impl core::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport: {e}"),
            Self::Protocol(reason) => write!(f, "{reason}"),
        }
    }
}

impl core::error::Error for ProxyError {}

impl From<Error> for ProxyError {
    fn from(e: Error) -> Self {
        Self::Transport(e)
    }
}

/// How long nothing may move at the end of a connection.
const ENDING_PATIENCE: Duration = Duration::from_secs(5);

/// How long the end of a connection may take, whatever moves.
const LONGEST_ENDING: Duration = Duration::from_secs(30);

/// The sending half of one side, until it is closed.
struct Side<W>(Mutex<Option<W>>);

impl<W: TransportWriter> Side<W> {
    fn new(writer: W) -> Self {
        Self(Mutex::new(Some(writer)))
    }

    async fn send_all(&self, pdus: Vec<Vec<u8>>) -> Result<(), ProxyError> {
        if pdus.is_empty() {
            return Ok(());
        }
        let mut writer = self.0.lock().await;
        let writer = writer.as_mut().ok_or(Error::Closed)?;
        for pdu in pdus {
            writer.send(&pdu).await?;
        }
        Ok(())
    }

    /// Tells the side that nothing more comes. It can still send.
    async fn close(&self) {
        let writer = self.0.lock().await.take();
        if let Some(writer) = writer {
            let _ = writer.close().await;
        }
    }
}

/// Reads what a side still sends, until it closes the connection too. A socket that is closed before it read everything
/// resets the connection, and what was just written may not get there.
async fn drain<R: TransportReader>(reader: &mut R, ending: &Ending) {
    while reader.receive().await.is_ok() {
        ending.passed();
    }
}

/// How a relayed connection ended.
struct Ending {
    /// What the first direction to end gave.
    result: StdMutex<Option<Result<(), ProxyError>>>,
    /// When something last came or passed, once a direction has ended.
    moved: watch::Sender<Option<Instant>>,
}

impl Ending {
    fn new() -> Self {
        Self {
            result: StdMutex::new(None),
            moved: watch::Sender::new(None),
        }
    }

    fn begin(&self, result: Result<(), ProxyError>) {
        self.result
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(result);
        self.moved
            .send_if_modified(|moved| moved.is_none() && moved.replace(Instant::now()).is_none());
    }

    fn passed(&self) {
        self.moved
            .send_if_modified(|moved| moved.is_some() && moved.replace(Instant::now()).is_some());
    }

    /// Waits until the time of the end is over.
    async fn give_up(&self) {
        let mut moved = self.moved.subscribe();
        let mut longest = None;
        loop {
            let last = *moved.borrow_and_update();
            let Some(last) = last else {
                let _ = moved.changed().await;
                continue;
            };
            let deadline = (last + ENDING_PATIENCE).min(*longest.get_or_insert(last + LONGEST_ENDING));
            // First, as something may always have moved.
            if Instant::now() >= deadline {
                return;
            }
            let _ = tokio::time::timeout_at(deadline, moved.changed()).await;
        }
    }
}

/// Relays one connection until either side closes it, or until a denied call on a protected association
/// ([`Output::close`](crate::Output::close)); returns the relay, with its filter.
///
/// What one side wrote last still goes to the other one, which then learns that nothing more comes. That lasts
/// until both close the connection, as long as something moves: 5 seconds at most without anything, 30 in all.
///
/// Fails when the client has not logged in within [`Relay::with_login_timeout`].
pub async fn relay<C, S, F>(client: C, server: S, relay: Relay<F>) -> Result<Relay<F>, ProxyError>
where
    C: Transport,
    S: Transport,
    F: Filter + 'static,
{
    let (mut client_reader, client_writer) = client.split();
    let (mut server_reader, server_writer) = server.split();
    let to_client = Side::new(client_writer);
    let to_server = Side::new(server_writer);
    let ending = Ending::new();
    let deadline = relay
        .login_timeout()
        .and_then(|limit| Instant::now().checked_add(limit));
    let relay = StdMutex::new(relay);
    let process =
        |output: Result<Output, crate::relay::RelayError>| output.map_err(|e| ProxyError::Protocol(e.to_string()));

    let upstream = async {
        let result: Result<(), ProxyError> = async {
            loop {
                let pdu = client_reader.receive().await?;
                let output = process(relay.lock().unwrap_or_else(PoisonError::into_inner).from_client(&pdu))?;
                to_client.send_all(output.to_client).await?;
                to_server.send_all(output.to_server).await?;
                ending.passed();
                if output.close {
                    return Ok(());
                }
            }
        }
        .await;
        // After a denied call that ends the connection, or an error of the relay, nothing passes any more. Else what the
        // server still answers does.
        let is_over = !matches!(result, Err(ProxyError::Transport(_)));
        ending.begin(result);
        if is_over {
            to_client.close().await;
        }
        to_server.close().await;
        drain(&mut client_reader, &ending).await;
    };
    let downstream = async {
        let result: Result<(), ProxyError> = async {
            loop {
                let pdu = server_reader.receive().await?;
                let output = process(relay.lock().unwrap_or_else(PoisonError::into_inner).from_server(&pdu))?;
                to_client.send_all(output.to_client).await?;
                to_server.send_all(output.to_server).await?;
                ending.passed();
            }
        }
        .await;
        ending.begin(result);
        to_client.close().await;
        to_server.close().await;
        drain(&mut server_reader, &ending).await;
    };
    let login_ran_out = async {
        if let Some(deadline) = deadline {
            tokio::time::sleep_until(deadline).await;
            if !relay.lock().unwrap_or_else(PoisonError::into_inner).is_logged_in() {
                return;
            }
        }
        core::future::pending().await
    };
    tokio::select! {
        _ = async { tokio::join!(upstream, downstream) } => {}
        () = ending.give_up() => {}
        () = login_ran_out => return Err(ProxyError::Protocol(LoginTimer::RAN_OUT.to_owned())),
    }
    let relay = relay.into_inner().unwrap_or_else(PoisonError::into_inner);
    let result = ending.result.into_inner().unwrap_or_else(PoisonError::into_inner);
    match result.unwrap_or(Ok(())) {
        Ok(()) | Err(ProxyError::Transport(Error::Closed)) => Ok(relay),
        Err(error) => Err(error),
    }
}

/// [`relay`] between two byte streams: what a gateway hands over (its WebSocket from the client, as a Tokio
/// stream) and the connection it opened to the server.
pub async fn relay_streams<C, S, F>(client: C, server: S, relay: Relay<F>) -> Result<Relay<F>, ProxyError>
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    F: Filter + 'static,
{
    self::relay(StreamTransport::new(client), StreamTransport::new(server), relay).await
}

/// `RPC_S_SERVER_UNAVAILABLE`: the fault of the calls when the proxy could not bind to the server.
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;

/// The fault of the calls of a client when the proxy could not bind to the server. The cause itself is for the log: it may
/// name the account of the proxy.
fn bind_status(error: &Error) -> u32 {
    match error {
        Error::Connector(ConnectorError::NoContextAccepted) => ironmsrpc_pdu::status::NCA_S_UNK_IF,
        Error::Fault { status, .. } | Error::Connector(ConnectorError::Fault { status, .. }) => *status,
        // The KDC could not be reached.
        Error::Connector(ConnectorError::Sspi(e)) if e.error_type == ErrorKind::NoAuthenticatingAuthority => {
            RPC_S_SERVER_UNAVAILABLE
        }
        // The server, or its KDC, does not take the account.
        Error::Connector(ConnectorError::Sspi(_)) => ironmsrpc_pdu::status::ERROR_ACCESS_DENIED,
        _ => RPC_S_SERVER_UNAVAILABLE,
    }
}

/// Where the calls go: an association bound in advance, or one bound at the first call.
trait Outbound {
    type Transport: Transport;

    /// The association, `interfaces` being those the client has bound so far; a fault status if there is none.
    async fn association(
        &mut self,
        client: Option<&ClientIdentity>,
        interfaces: &[SyntaxId],
    ) -> Result<&RpcClient<Self::Transport>, u32>;
}

impl<S: Transport> Outbound for &RpcClient<S> {
    type Transport = S;

    async fn association(&mut self, _: Option<&ClientIdentity>, _: &[SyntaxId]) -> Result<&RpcClient<S>, u32> {
        Ok(*self)
    }
}

/// The outbound association of [`reoriginate_to`]: the connector until the first call.
enum Connecting<U, S: Transport> {
    Pending(U),
    Bound(RpcClient<S>),
    /// The fault of every call.
    Failed(u32),
}

impl<U, S, Fut> Outbound for Connecting<U, S>
where
    S: Transport,
    U: FnOnce(Option<ClientIdentity>, Vec<SyntaxId>) -> Fut,
    Fut: Future<Output = ironmsrpc_tokio::Result<RpcClient<S>>>,
{
    type Transport = S;

    async fn association(
        &mut self,
        client: Option<&ClientIdentity>,
        interfaces: &[SyntaxId],
    ) -> Result<&RpcClient<S>, u32> {
        if let Self::Pending(_) = self {
            let Self::Pending(connect) = core::mem::replace(self, Self::Failed(RPC_S_SERVER_UNAVAILABLE)) else {
                unreachable!("checked above")
            };
            match connect(client.cloned(), interfaces.to_vec()).await {
                Ok(association) => *self = Self::Bound(association),
                Err(error) => {
                    tracing::warn!(%error, ?interfaces, "the proxy could not bind to the server");
                    *self = Self::Failed(bind_status(&error));
                }
            }
        }
        match self {
            Self::Bound(association) => Ok(association),
            Self::Failed(status) => Err(*status),
            Self::Pending(_) => Err(RPC_S_SERVER_UNAVAILABLE),
        }
    }
}

/// The outbound association of [`reoriginate_streams`]: the stream and the binder until the first call.
enum Lazy<U: AsyncRead + AsyncWrite + Unpin + Send + 'static, B> {
    Pending(U, B),
    Bound(RpcClient<StreamTransport<U>>),
    /// The fault of every call.
    Failed(u32),
}

impl<U, B> Outbound for Lazy<U, B>
where
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: FnOnce(&[SyntaxId]) -> ironmsrpc_tokio::Result<Binder>,
{
    type Transport = StreamTransport<U>;

    async fn association(
        &mut self,
        _: Option<&ClientIdentity>,
        interfaces: &[SyntaxId],
    ) -> Result<&RpcClient<StreamTransport<U>>, u32> {
        if let Self::Pending(..) = self {
            let Self::Pending(upstream, binder_for) = core::mem::replace(self, Self::Failed(RPC_S_SERVER_UNAVAILABLE))
            else {
                unreachable!("checked above")
            };
            let bound = match binder_for(interfaces) {
                Ok(binder) => RpcClient::bind(StreamTransport::new(upstream), binder).await,
                Err(error) => Err(error),
            };
            match bound {
                Ok(client) => *self = Self::Bound(client),
                Err(error) => {
                    tracing::warn!(%error, ?interfaces, "the proxy could not bind to the server");
                    *self = Self::Failed(bind_status(&error));
                }
            }
        }
        match self {
            Self::Bound(client) => Ok(client),
            Self::Failed(status) => Err(*status),
            Self::Pending(..) => Err(RPC_S_SERVER_UNAVAILABLE),
        }
    }
}

/// Waits for the server to be connected or to bind, [`ConnectionConfig::outbound_timeout`] at most.
async fn in_time<T>(limit: Option<Duration>, binding: impl Future<Output = Result<T, u32>>) -> Result<T, u32> {
    let Some(limit) = limit else {
        return binding.await;
    };
    tokio::time::timeout(limit, binding).await.unwrap_or_else(|_| {
        tracing::warn!(?limit, "the server did not answer the proxy in time");
        Err(RPC_S_SERVER_UNAVAILABLE)
    })
}

/// Terminates the client's association and makes each call again on `outbound`, which the proxy bound to the
/// server with its own credentials. Runs until the client closes the connection.
///
/// `inbound` says which interfaces the client may bind and how it authenticates to the proxy (without an
/// authenticator, it does not). The stubs are forwarded as they are, so both associations must use the same
/// transfer syntax: the inbound side offers only NDR20 unless `inbound.syntaxes` says otherwise, and the
/// outbound association needs a context of that syntax for each interface (bind it with `with_ndr64(false)`).
///
/// Fails when the client has not logged in within [`ConnectionConfig::login_timeout`]. A call faults with
/// `RPC_S_SERVER_UNAVAILABLE` (1722) when the server does not bind its interface within
/// [`ConnectionConfig::outbound_timeout`]; how long the server takes to answer it is not limited.
pub async fn reoriginate<C, S, F>(
    client: C,
    outbound: &RpcClient<S>,
    inbound: ConnectionConfig,
    filter: &mut F,
) -> Result<(), ProxyError>
where
    C: Transport,
    S: Transport,
    F: Filter,
{
    terminate(client, outbound, inbound, filter).await
}

/// [`reoriginate`] towards a server the proxy reaches over `upstream`, a stream the caller opened (TCP, or a
/// gateway's), for a proxy that does not know in advance which interfaces its clients use.
///
/// The client may bind any interface (`inbound` is given [`ConnectionConfig::with_any_interface`]); whether the
/// server offers it is the server's answer: a call on an interface it refuses faults with `NCA_S_UNK_IF`. Once
/// the client has authenticated to the proxy (as `inbound` requires) and makes its first call, `binder_for`
/// builds the outbound binder for the interfaces the client has bound, with the proxy's credentials for the
/// server, and the outbound association is bound over `upstream`; later interfaces are added with
/// alter_context. Build the binder with `with_ndr64(false)` unless `inbound.syntaxes` offers NDR64. If
/// `binder_for` or the bind fails, every call faults: with `NCA_S_UNK_IF` when the server has none of the interfaces,
/// `ERROR_ACCESS_DENIED` when it does not take the credentials, and `RPC_S_SERVER_UNAVAILABLE` (1722) otherwise, also when
/// the server does not answer within [`ConnectionConfig::outbound_timeout`].
///
/// Binding at the first call rather than at the client's bind keeps a client that has not authenticated from
/// making the proxy authenticate to the server.
pub async fn reoriginate_streams<C, U, B, F>(
    client: C,
    upstream: U,
    binder_for: B,
    inbound: ConnectionConfig,
    filter: &mut F,
) -> Result<(), ProxyError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: FnOnce(&[SyntaxId]) -> ironmsrpc_tokio::Result<Binder>,
    F: Filter,
{
    terminate(
        StreamTransport::new(client),
        Lazy::Pending(upstream, binder_for),
        inbound.with_any_interface(),
        filter,
    )
    .await
}

/// Credential injection: terminates the client's association on the proxy, authenticating the client as
/// `inbound` says, then connects to the server with credentials of the caller's choosing and makes each allowed
/// call again there, protected on each side by that side's security context (signed or sealed again).
///
/// - The client side is any ironmsrpc-tokio [`Transport`]: a TCP connection or any byte stream
///   ([`StreamTransport`]: a gateway's WebSocket, the byte stream of a named pipe an SMB server accepted, TLS),
///   or RPC over HTTP (`ironmsrpc_tokio::http::HttpServerTransport`, from `HttpChannels` or `RpcProxyChannels`).
/// - `inbound` is an ironmsrpc-server [`ConnectionConfig`] with an `Authenticator`: `SspiAuthenticator` accepts
///   NTLM for its users, and also Kerberos and SPNEGO for them with a `KerberosService` (a service key, such as the acceptor key
///   of a gateway's own KDC, or a service account's password), at the connect, integrity and privacy levels;
///   `with_min_auth_level` sets the lowest level a client may use. The client may bind any interface.
/// - Once the client has authenticated and makes its first call, [`Filter::on_client`] gets the verified
///   [`ClientIdentity`] (`false` denies every call), then `connect(identity, interfaces)` returns the outbound
///   association, bound with the interfaces the client has bound so far and the target credentials, over any
///   transport: TCP (`RpcClient::connect_tcp`), a stream (`RpcClient::bind`), an SMB named pipe
///   (`PipeTransport`) or RPC over HTTP (`HttpTransport`). Later interfaces are added with alter_context. Bind
///   it with NDR20 only (`with_ndr64(false)`) unless `inbound.syntaxes` offers NDR64: the stubs are forwarded as
///   they are. If `connect` fails, every call faults: with `NCA_S_UNK_IF` when the server has none of the
///   interfaces, `ERROR_ACCESS_DENIED` when it does not take the credentials, and `RPC_S_SERVER_UNAVAILABLE` (1722)
///   otherwise, also when it takes longer than [`ConnectionConfig::outbound_timeout`]: it is dropped then.
///
/// Runs until the client closes the connection, or fails to log in within [`ConnectionConfig::login_timeout`]. Binding
/// at the first call keeps a client that has not authenticated from making the proxy authenticate to the server.
pub async fn reoriginate_to<C, S, U, Fut, F>(
    client: C,
    connect: U,
    inbound: ConnectionConfig,
    filter: &mut F,
) -> Result<(), ProxyError>
where
    C: Transport,
    S: Transport,
    U: FnOnce(Option<ClientIdentity>, Vec<SyntaxId>) -> Fut,
    Fut: Future<Output = ironmsrpc_tokio::Result<RpcClient<S>>>,
    F: Filter,
{
    terminate(
        client,
        Connecting::Pending(connect),
        inbound.with_any_interface(),
        filter,
    )
    .await
}

async fn terminate<C, O, F>(
    client: C,
    mut outbound: O,
    mut inbound: ConnectionConfig,
    filter: &mut F,
) -> Result<(), ProxyError>
where
    C: Transport,
    O: Outbound,
    F: Filter,
{
    if inbound.syntaxes == ConnectionConfig::new(Vec::new()).syntaxes {
        inbound.syntaxes = vec![NdrSyntax::Ndr20];
    }
    let login = LoginTimer::new(inbound.login_timeout);
    let outbound_timeout = inbound.outbound_timeout;
    let mut connection = ServerConnection::new(Arc::new(inbound), 0x5150);
    // Every request comes fragment by fragment: one whose stub the filter does not want streams to the server.
    connection.set_streaming(Arc::new(|_, _| true));
    let (client_reader, mut writer) = client.split();
    // Read on a task of its own, so that the client is heard while the server is waited for.
    let (pdus, reader) = mpsc::channel(READ_AHEAD);
    let _reading = AbortOnDrop(tokio::spawn(read_pdus(client_reader, pdus)));
    let mut inbound = Inbound {
        connection: &mut connection,
        login: &login,
        outbound_timeout,
        reader,
        pending: VecDeque::new(),
        waiting: 0,
        searched: 0,
    };
    // Boxed: it is large.
    let serving = Box::pin(serve_calls(&mut inbound, &mut writer, &mut outbound, filter));
    let result = tokio::select! {
        result = serving => result,
        () = login.ran_out() => Err(ProxyError::Protocol(LoginTimer::RAN_OUT.to_owned())),
    };
    if !matches!(result, Ok(End::Client) | Err(ProxyError::Transport(_))) {
        // Closing at once could lose what was written last: see `drain`.
        ironmsrpc_server::end_connection(writer, &mut inbound.reader).await;
    }
    result.map(|_| ())
}

/// Who ended a terminated association.
enum End {
    Client,
    Proxy,
}

/// Makes the calls of a client again on `outbound`, to the end of its association.
async fn serve_calls<W, O, F>(
    inbound: &mut Inbound<'_>,
    writer: &mut W,
    outbound: &mut O,
    filter: &mut F,
) -> Result<End, ProxyError>
where
    W: TransportWriter,
    O: Outbound,
    F: Filter,
{
    // The verified client and the filter's answer about it, from the first call on.
    let mut client_checked: Option<(Option<ClientIdentity>, bool)> = None;
    loop {
        let event = match inbound.pop() {
            Some(event) => event,
            None => match inbound.read().await? {
                Some(pdu) => {
                    inbound.take(&pdu)?;
                    continue;
                }
                None => return Ok(End::Client),
            },
        };
        let (call, stub, streamed) = match event {
            Event::Send(pdu) => {
                writer.send(&pdu).await?;
                continue;
            }
            Event::Refuse {
                call_id,
                context_id,
                status,
            } => {
                let fault = inbound
                    .connection
                    .refuse(call_id, context_id, status)
                    .map_err(|e| ProxyError::Protocol(e.to_string()))?;
                writer.send(&fault).await?;
                continue;
            }
            Event::Close => return Ok(End::Proxy),
            Event::Call(call) => {
                let stub = call.stub.clone();
                (call, stub, None)
            }
            Event::StreamStart { call, last } => {
                let info = inbound.info(&call);
                if filter.wants_stub(&info) {
                    // Held until its end, for the filter.
                    let mut stub = call.stub.clone();
                    let mut done = last;
                    while !done {
                        match inbound.next_part(call.call_id).await? {
                            Part::Data(part, last) => {
                                if stub.len() + part.len() > MAX_HELD_STUB {
                                    return Err(ProxyError::Protocol("request too large".to_owned()));
                                }
                                stub.extend_from_slice(&part);
                                done = last;
                            }
                            Part::Aborted => break,
                            Part::Closed => return Ok(End::Client),
                        }
                    }
                    if !done {
                        continue;
                    }
                    (call, stub, None)
                } else {
                    let stub = call.stub.clone();
                    (call, stub, Some(last))
                }
            }
            // Parts of a call that ended.
            Event::StreamPart { .. } | Event::StreamAborted { .. } => continue,
        };
        let info = inbound.info(&call);
        let (identity, client_allowed) = client_checked.get_or_insert_with(|| {
            let identity = inbound.identity();
            let allowed = filter.on_client(identity.as_ref());
            if !allowed {
                tracing::info!(client = ?identity, "the filter refused the client: every call is denied");
            }
            (identity, allowed)
        });
        let identity = identity.clone();
        let verdict = if *client_allowed {
            filter.on_request(&info, streamed.is_none().then_some(stub.as_slice()))
        } else {
            Verdict::Deny(ironmsrpc_pdu::status::ERROR_ACCESS_DENIED)
        };
        let mut interfaces: Vec<SyntaxId> = Vec::new();
        for context in inbound.connection.contexts() {
            if !interfaces.contains(&context.interface) {
                interfaces.push(context.interface);
            }
        }
        let Some(last) = streamed else {
            let stub = match verdict {
                Verdict::Allow => Ok(stub),
                Verdict::Rewrite(stub) => Ok(stub),
                Verdict::Deny(status) => Err(status),
            };
            let result = match stub {
                Ok(stub) => {
                    // Not given up with the call: the next ones need it.
                    let limit = inbound.outbound_timeout;
                    let association = outbound.association(identity.as_ref(), &interfaces);
                    let association = inbound.attend(in_time(limit, association));
                    match association.await? {
                        Some(Ok(association)) => {
                            let forwarded = forward(
                                association,
                                limit,
                                &call.context.interface,
                                call.context.syntax,
                                &info,
                                &stub,
                            );
                            match inbound.attend_unless(Some(call.call_id), forwarded).await? {
                                Attended::Done(result) => result,
                                // Dropped, the outbound call is abandoned too.
                                Attended::Aborted => {
                                    tracing::debug!(call_id = call.call_id, "the client abandoned a call");
                                    continue;
                                }
                                Attended::Closed => return Ok(End::Client),
                            }
                        }
                        Some(Err(status)) => Err(status),
                        None => return Ok(End::Client),
                    }
                }
                Err(status) => Err(status),
            };
            filter.on_response(&info, result.as_ref().map(|s| Some(s.as_slice())).map_err(|s| *s));
            let fragments = inbound
                .connection
                .respond(&call, result)
                .map_err(|e| ProxyError::Protocol(e.to_string()))?;
            for fragment in fragments {
                writer.send(&fragment).await?;
            }
            continue;
        };
        let denied = match verdict {
            Verdict::Allow => None,
            Verdict::Deny(status) => Some(status),
            Verdict::Rewrite(_) => {
                tracing::warn!(opnum = info.opnum, "a streamed request cannot be rewritten: denied");
                Some(ironmsrpc_pdu::status::ERROR_ACCESS_DENIED)
            }
        };
        let association = match denied {
            None => match inbound
                .attend(in_time(
                    inbound.outbound_timeout,
                    outbound.association(identity.as_ref(), &interfaces),
                ))
                .await?
            {
                Some(association) => association,
                None => return Ok(End::Client),
            },
            Some(status) => Err(status),
        };
        let result = match association {
            Ok(association) => inbound.stream(association, &call, last, writer).await?,
            Err(status) => match inbound.skip(call.call_id, last).await? {
                Part::Closed => return Ok(End::Client),
                Part::Aborted => None,
                Part::Data(..) => {
                    let fragments = inbound
                        .connection
                        .fault_fragments(call.call_id, call.context.context_id, status)
                        .map_err(|e| ProxyError::Protocol(e.to_string()))?;
                    for fragment in fragments {
                        writer.send(&fragment).await?;
                    }
                    Some(Err(status))
                }
            },
        };
        match result {
            Some(result) => filter.on_response(&info, result.map(|()| None)),
            None => tracing::debug!(call_id = call.call_id, "the client abandoned a streamed call"),
        }
    }
}

/// The PDUs read ahead of their handling.
const READ_AHEAD: usize = 8;

/// The most that waits for the end of a call, in bytes.
const MAX_WAITING: usize = MAX_HELD_STUB;

/// What an event that waits takes.
fn waiting_size(event: &Event) -> usize {
    let data = match event {
        Event::Send(data) | Event::StreamPart { stub: data, .. } => data.len(),
        Event::Call(call) | Event::StreamStart { call, .. } => call.stub.len(),
        Event::StreamAborted { .. } | Event::Refuse { .. } | Event::Close => 0,
    };
    data + size_of::<Event>()
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads PDUs until the connection fails or nobody wants them.
async fn read_pdus<R: TransportReader>(mut reader: R, pdus: mpsc::Sender<ironmsrpc_tokio::Result<Vec<u8>>>) {
    loop {
        let pdu = reader.receive().await;
        let ended = pdu.is_err();
        if pdus.send(pdu).await.is_err() || ended {
            return;
        }
    }
}

/// What the proxy reads of the client's side of a terminated association.
struct Inbound<'a> {
    connection: &'a mut ServerConnection,
    login: &'a LoginTimer,
    /// How long the server may take to bind.
    outbound_timeout: Option<Duration>,
    reader: mpsc::Receiver<ironmsrpc_tokio::Result<Vec<u8>>>,
    /// Events read, not handled yet (those of other calls, while one goes on).
    pending: VecDeque<Event>,
    /// What `pending` takes ([`waiting_size`]).
    waiting: usize,
    /// How many of the first events of `pending` are known not to be of the call being streamed.
    searched: usize,
}

/// The next piece of a streamed request.
enum Part {
    /// Stub data; `true` for the last.
    Data(Vec<u8>, bool),
    /// The client orphaned the call.
    Aborted,
    /// The client closed the connection.
    Closed,
}

/// How a wait for the server ended.
enum Attended<T> {
    Done(T),
    /// The client orphaned the call.
    Aborted,
    /// The client closed the connection.
    Closed,
}

impl Inbound<'_> {
    /// The next event to handle.
    fn pop(&mut self) -> Option<Event> {
        self.searched = 0;
        let event = self.pending.pop_front()?;
        self.waiting = self.waiting.saturating_sub(waiting_size(&event));
        Some(event)
    }

    /// The client's next PDU; `None` once it closed the connection.
    async fn read(&mut self) -> Result<Option<Vec<u8>>, ProxyError> {
        match self.reader.recv().await {
            Some(Ok(pdu)) => Ok(Some(pdu)),
            None | Some(Err(Error::Closed)) => Ok(None),
            Some(Err(error)) => Err(error.into()),
        }
    }

    /// Adds the events of a PDU to those pending.
    fn take(&mut self, pdu: &[u8]) -> Result<(), ProxyError> {
        let events = self
            .connection
            .receive(pdu)
            .map_err(|e| ProxyError::Protocol(e.to_string()))?;
        self.login.check(self.connection);
        for event in events {
            self.waiting += waiting_size(&event);
            self.pending.push_back(event);
        }
        Ok(())
    }

    /// Waits for the server while reading the client: `None` if the client closes the connection first, which
    /// abandons what the server was asked for.
    async fn attend<T>(&mut self, server: impl Future<Output = T>) -> Result<Option<T>, ProxyError> {
        Ok(match self.attend_unless(None, server).await? {
            Attended::Done(answer) => Some(answer),
            Attended::Aborted | Attended::Closed => None,
        })
    }

    /// The same, until the client orphans call `call_id`.
    async fn attend_unless<T>(
        &mut self,
        call_id: Option<u32>,
        server: impl Future<Output = T>,
    ) -> Result<Attended<T>, ProxyError> {
        let mut server = core::pin::pin!(server);
        loop {
            if self
                .pending
                .iter()
                .any(|event| matches!(event, Event::StreamAborted { call_id: id } if Some(*id) == call_id))
            {
                return Ok(Attended::Aborted);
            }
            // A client that sends too much ahead waits.
            let listen = self.waiting <= MAX_WAITING;
            tokio::select! {
                biased;
                answer = &mut server => return Ok(Attended::Done(answer)),
                pdu = self.read(), if listen => match pdu? {
                    Some(pdu) => self.take(&pdu)?,
                    None => return Ok(Attended::Closed),
                },
            }
        }
    }

    /// The client the terminated association authenticated, if it did.
    fn identity(&self) -> Option<ClientIdentity> {
        Some(ClientIdentity {
            name: self.connection.client_name()?,
            auth_type: self.connection.auth_type()?,
            auth_level: self.connection.auth_level(),
        })
    }

    fn info(&self, call: &IncomingCall) -> RequestInfo {
        RequestInfo {
            call_id: call.call_id,
            context_id: call.context.context_id,
            interface: Some(call.context.interface),
            syntax: Some(call.context.syntax),
            opnum: call.opnum,
            object: call.object,
            auth_level: self.connection.auth_level(),
            // The proxy terminated the association: the stub is in the clear.
            visibility: StubVisibility::Clear,
        }
    }

    /// The next piece of call `call_id`: one read while another call went on, or else from the client, keeping the
    /// events of the other calls for later.
    async fn next_part(&mut self, call_id: u32) -> Result<Part, ProxyError> {
        loop {
            let found = self.pending.iter().skip(self.searched).position(|event| {
                matches!(event, Event::StreamPart { call_id: id, .. } | Event::StreamAborted { call_id: id }
                    if *id == call_id)
            });
            if let Some(event) = found.and_then(|index| {
                self.searched += index;
                self.pending.remove(self.searched)
            }) {
                self.waiting = self.waiting.saturating_sub(waiting_size(&event));
                return Ok(match event {
                    Event::StreamPart { stub, last, .. } => Part::Data(stub, last),
                    _ => Part::Aborted,
                });
            }
            self.searched = self.pending.len();
            if self.waiting > MAX_WAITING {
                return Err(ProxyError::Protocol(
                    "too many calls sent before the end of a request".to_owned(),
                ));
            }
            match self.read().await? {
                Some(pdu) => self.take(&pdu)?,
                None => return Ok(Part::Closed),
            }
        }
    }

    /// Reads the rest of a request that goes nowhere: `Part::Data` once it ended.
    async fn skip(&mut self, call_id: u32, mut last: bool) -> Result<Part, ProxyError> {
        while !last {
            match self.next_part(call_id).await? {
                Part::Data(_, l) => last = l,
                other => return Ok(other),
            }
        }
        Ok(Part::Data(Vec::new(), true))
    }

    /// Streams a call to the server and its response back: `None` if the client abandoned it, else how it ended.
    async fn stream<S: Transport, W: TransportWriter>(
        &mut self,
        outbound: &RpcClient<S>,
        call: &IncomingCall,
        last: bool,
        writer: &mut W,
    ) -> Result<Option<Result<(), u32>>, ProxyError> {
        let interface = call.context.interface;
        let gone = || ProxyError::Transport(Error::Closed);
        // Waits for the server, until the client gives the call up.
        macro_rules! attend {
            ($server:expr) => {
                match self.attend_unless(Some(call.call_id), $server).await? {
                    Attended::Done(answer) => answer,
                    // Dropped, the outbound call is abandoned too.
                    Attended::Aborted => return Ok(None),
                    Attended::Closed => return Err(gone()),
                }
            };
        }
        // Whether the client's request was read to its end.
        let mut done = last;
        let context = outbound_context(outbound, &interface, call.context.syntax);
        let status = match attend!(in_time(self.outbound_timeout, context)) {
            Ok(()) => match attend!(outbound.start_call(&interface, call.opnum, call.object)) {
                Ok(mut request) => {
                    let mut sent = attend!(request.send(&call.stub));
                    while !done {
                        match self.next_part(call.call_id).await? {
                            Part::Data(stub, l) => {
                                done = l;
                                if sent.is_ok() {
                                    sent = attend!(request.send(&stub));
                                }
                            }
                            // Dropped, the outbound call is abandoned too.
                            Part::Aborted => return Ok(None),
                            Part::Closed => return Err(gone()),
                        }
                    }
                    match sent.and_then(|()| request.finish(&[])) {
                        Ok(response) => return self.relay_response(response, call, writer).await,
                        Err(error) => outbound_status(&error),
                    }
                }
                Err(error) => outbound_status(&error),
            },
            Err(status) => status,
        };
        match self.skip(call.call_id, done).await? {
            Part::Aborted => return Ok(None),
            Part::Closed => return Err(gone()),
            Part::Data(..) => {}
        }
        let fragments = self
            .connection
            .fault_fragments(call.call_id, call.context.context_id, status)
            .map_err(|e| ProxyError::Protocol(e.to_string()))?;
        for fragment in fragments {
            writer.send(&fragment).await?;
        }
        Ok(Some(Err(status)))
    }

    /// Sends the response of a streamed call to the client as its fragments come from the server: `None` if the client
    /// abandoned it.
    async fn relay_response<S: Transport, W: TransportWriter>(
        &mut self,
        mut response: StreamingResponse<'_, S>,
        call: &IncomingCall,
        writer: &mut W,
    ) -> Result<Option<Result<(), u32>>, ProxyError> {
        let protocol = |e: ironmsrpc_server::ServerError| ProxyError::Protocol(e.to_string());
        let mut stream = self.connection.start_response(call);
        let (fragments, result) = loop {
            let part = match self.attend_unless(Some(call.call_id), response.next()).await? {
                Attended::Done(part) => part,
                // Dropped, the outbound call is abandoned too.
                Attended::Aborted => return Ok(None),
                Attended::Closed => return Err(ProxyError::Transport(Error::Closed)),
            };
            match part {
                Ok(Some(part)) => {
                    for fragment in self.connection.response_part(&mut stream, &part).map_err(protocol)? {
                        writer.send(&fragment).await?;
                    }
                }
                Ok(None) => break (self.connection.finish_response(stream, &[]).map_err(protocol)?, Ok(())),
                Err(error) => {
                    let status = outbound_status(&error);
                    let fragments = self
                        .connection
                        .fault_fragments(call.call_id, call.context.context_id, status)
                        .map_err(protocol)?;
                    break (fragments, Err(status));
                }
            }
        };
        for fragment in fragments {
            writer.send(&fragment).await?;
        }
        Ok(Some(result))
    }
}

/// The fault for the client of an outbound call that failed.
fn outbound_status(error: &Error) -> u32 {
    match error {
        Error::Fault { status, .. } => *status,
        error => {
            tracing::debug!(%error, "the outbound call failed");
            ironmsrpc_pdu::status::NCA_S_FAULT_UNSPEC
        }
    }
}

/// Makes sure the outbound association has a context for `interface`, in the client's transfer syntax.
async fn outbound_context<S: Transport>(
    outbound: &RpcClient<S>,
    interface: &SyntaxId,
    syntax: NdrSyntax,
) -> Result<(), u32> {
    let context = match outbound.context(interface) {
        Ok(context) => context,
        Err(_) => match outbound.alter_context(*interface, syntax == NdrSyntax::Ndr64).await {
            Ok(context) => context,
            Err(error) => {
                tracing::debug!(%error, "the server does not offer the interface");
                return Err(ironmsrpc_pdu::status::NCA_S_UNK_IF);
            }
        },
    };
    if context.syntax != syntax {
        tracing::warn!(?syntax, outbound = ?context.syntax, "the two associations use different transfer syntaxes");
        return Err(ironmsrpc_pdu::status::NCA_S_UNSUPPORTED_TYPE);
    }
    Ok(())
}

/// Makes a call on the outbound association: its response stub, or a fault status for the client.
async fn forward<S: Transport>(
    outbound: &RpcClient<S>,
    limit: Option<Duration>,
    interface: &SyntaxId,
    syntax: NdrSyntax,
    info: &RequestInfo,
    stub: &[u8],
) -> Result<Vec<u8>, u32> {
    in_time(limit, outbound_context(outbound, interface, syntax)).await?;
    match outbound.call(interface, info.opnum, info.object, stub).await {
        Ok(response) => Ok(response),
        Err(Error::Fault { status, .. }) => Err(status),
        Err(error) => {
            tracing::debug!(%error, "the outbound call failed");
            Err(ironmsrpc_pdu::status::NCA_S_FAULT_UNSPEC)
        }
    }
}
