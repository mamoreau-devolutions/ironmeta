//! The Tokio drivers of a proxy.
//!
//! - [`relay`]: forwards the PDUs of one client connection to one server connection and back, through a
//!   [`Relay`] and its [`Filter`]. Both sides are any [`Transport`] of ironmsrpc-tokio: TCP or any byte stream
//!   ([`StreamTransport`], also for a pipe or TLS stream accepted from a client), an SMB named pipe
//!   (`PipeTransport`) or RPC over HTTP (`HttpTransport`) towards the server.
//! - [`reoriginate`]: terminates the client's association on the proxy (an ironmsrpc-server
//!   [`ServerConnection`], authenticating the client or not) and makes each allowed call again on an
//!   association the proxy opened to the server with its own credentials (credential injection). The filter
//!   sees every stub in the clear, whatever the authentication levels.
//! - [`reoriginate_streams`]: the same over a stream to the server that the caller opened (a gateway's), binding
//!   the outbound association only once the client has authenticated and makes its first call, with the
//!   interfaces it bound: the proxy need not know them in advance.

use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{ConnectionConfig, Event, ServerConnection};
use ironmsrpc_tokio::connector::Binder;
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, TransportReader, TransportWriter};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;

use crate::filter::{Filter, RequestInfo, StubVisibility, Verdict};
use crate::relay::{Output, Relay};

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

async fn send_all<W: TransportWriter>(writer: &Mutex<W>, pdus: Vec<Vec<u8>>) -> Result<(), ProxyError> {
    if pdus.is_empty() {
        return Ok(());
    }
    let mut writer = writer.lock().await;
    for pdu in pdus {
        writer.send(&pdu).await?;
    }
    Ok(())
}

/// Relays one connection until either side closes it, or until a denied call on a protected association
/// ([`Output::close`](crate::Output::close)); returns the relay, with its filter.
pub async fn relay<C, S, F>(client: C, server: S, relay: Relay<F>) -> Result<Relay<F>, ProxyError>
where
    C: Transport,
    S: Transport,
    F: Filter + 'static,
{
    let (mut client_reader, client_writer) = client.split();
    let (mut server_reader, server_writer) = server.split();
    let client_writer = Mutex::new(client_writer);
    let server_writer = Mutex::new(server_writer);
    let relay = StdMutex::new(relay);
    let process =
        |output: Result<Output, crate::relay::RelayError>| output.map_err(|e| ProxyError::Protocol(e.to_string()));

    let upstream = async {
        loop {
            let pdu = client_reader.receive().await?;
            let output = process(relay.lock().unwrap_or_else(PoisonError::into_inner).from_client(&pdu))?;
            send_all(&client_writer, output.to_client).await?;
            send_all(&server_writer, output.to_server).await?;
            if output.close {
                return Ok(());
            }
        }
    };
    let downstream = async {
        loop {
            let pdu = server_reader.receive().await?;
            let output = process(relay.lock().unwrap_or_else(PoisonError::into_inner).from_server(&pdu))?;
            send_all(&client_writer, output.to_client).await?;
            send_all(&server_writer, output.to_server).await?;
        }
    };
    let result: Result<(), ProxyError> = tokio::select! {
        result = upstream => result,
        result = downstream => result,
    };
    let _ = client_writer.into_inner().close().await;
    let _ = server_writer.into_inner().close().await;
    let relay = relay.into_inner().unwrap_or_else(PoisonError::into_inner);
    match result {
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

/// Where the calls go: an association bound in advance, or one bound at the first call.
trait Outbound {
    type Transport: Transport;

    /// The association, `interfaces` being those the client has bound so far; a fault status if there is none.
    async fn association(&mut self, interfaces: &[SyntaxId]) -> Result<&RpcClient<Self::Transport>, u32>;
}

impl<S: Transport> Outbound for &RpcClient<S> {
    type Transport = S;

    async fn association(&mut self, _: &[SyntaxId]) -> Result<&RpcClient<S>, u32> {
        Ok(*self)
    }
}

/// The outbound association of [`reoriginate_streams`]: the stream and the binder until the first call.
enum Lazy<U: AsyncRead + AsyncWrite + Unpin + Send + 'static, B> {
    Pending(U, B),
    Bound(RpcClient<StreamTransport<U>>),
    Failed,
}

impl<U, B> Outbound for Lazy<U, B>
where
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: FnOnce(&[SyntaxId]) -> ironmsrpc_tokio::Result<Binder>,
{
    type Transport = StreamTransport<U>;

    async fn association(&mut self, interfaces: &[SyntaxId]) -> Result<&RpcClient<StreamTransport<U>>, u32> {
        if let Self::Pending(..) = self {
            let Self::Pending(upstream, binder_for) = core::mem::replace(self, Self::Failed) else {
                unreachable!("checked above")
            };
            let bound = match binder_for(interfaces) {
                Ok(binder) => RpcClient::bind(StreamTransport::new(upstream), binder).await,
                Err(error) => Err(error),
            };
            match bound {
                Ok(client) => *self = Self::Bound(client),
                Err(error) => tracing::warn!(%error, ?interfaces, "the proxy could not bind to the server"),
            }
        }
        match self {
            Self::Bound(client) => Ok(client),
            Self::Pending(..) | Self::Failed => Err(RPC_S_SERVER_UNAVAILABLE),
        }
    }
}

/// Terminates the client's association and makes each call again on `outbound`, which the proxy bound to the
/// server with its own credentials. Runs until the client closes the connection.
///
/// `inbound` says which interfaces the client may bind and how it authenticates to the proxy (without an
/// authenticator, it does not). The stubs are forwarded as they are, so both associations must use the same
/// transfer syntax: the inbound side offers only NDR20 unless `inbound.syntaxes` says otherwise, and the
/// outbound association needs a context of that syntax for each interface (bind it with `with_ndr64(false)`).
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
/// `binder_for` or the bind fails, every call faults with `RPC_S_SERVER_UNAVAILABLE` (1722).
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
    let mut connection = ServerConnection::new(Arc::new(inbound), 0x5150);
    let (mut reader, mut writer) = client.split();
    loop {
        let pdu = match reader.receive().await {
            Ok(pdu) => pdu,
            Err(Error::Closed) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let events = connection
            .receive(&pdu)
            .map_err(|e| ProxyError::Protocol(e.to_string()))?;
        for event in events {
            match event {
                Event::Send(pdu) => writer.send(&pdu).await?,
                Event::Close => {
                    let _ = writer.close().await;
                    return Ok(());
                }
                Event::Call(call) => {
                    let info = RequestInfo {
                        call_id: call.call_id,
                        context_id: call.context.context_id,
                        interface: Some(call.context.interface),
                        syntax: Some(call.context.syntax),
                        opnum: call.opnum,
                        object: call.object,
                        auth_level: connection.auth_level(),
                        // The proxy terminated the association: the stub is in the clear.
                        visibility: StubVisibility::Clear,
                    };
                    let stub = match filter.on_request(&info, Some(&call.stub)) {
                        Verdict::Allow => Ok(call.stub.clone()),
                        Verdict::Rewrite(stub) => Ok(stub),
                        Verdict::Deny(status) => Err(status),
                    };
                    let result = match stub {
                        Ok(stub) => {
                            let mut interfaces: Vec<SyntaxId> = Vec::new();
                            for context in connection.contexts() {
                                if !interfaces.contains(&context.interface) {
                                    interfaces.push(context.interface);
                                }
                            }
                            match outbound.association(&interfaces).await {
                                Ok(association) => {
                                    forward(association, &call.context.interface, call.context.syntax, &info, &stub)
                                        .await
                                }
                                Err(status) => Err(status),
                            }
                        }
                        Err(status) => Err(status),
                    };
                    filter.on_response(&info, result.as_ref().map(|s| Some(s.as_slice())).map_err(|s| *s));
                    let fragments = connection
                        .respond(&call, result)
                        .map_err(|e| ProxyError::Protocol(e.to_string()))?;
                    for fragment in fragments {
                        writer.send(&fragment).await?;
                    }
                }
                // The proxy's connections do not stream calls: each request is forwarded whole.
                Event::StreamStart { .. } | Event::StreamPart { .. } | Event::StreamAborted { .. } => {}
            }
        }
    }
}

/// Makes a call on the outbound association: its response stub, or a fault status for the client.
async fn forward<S: Transport>(
    outbound: &RpcClient<S>,
    interface: &SyntaxId,
    syntax: NdrSyntax,
    info: &RequestInfo,
    stub: &[u8],
) -> Result<Vec<u8>, u32> {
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
    match outbound.call(interface, info.opnum, info.object, stub).await {
        Ok(response) => Ok(response),
        Err(Error::Fault { status, .. }) => Err(status),
        Err(error) => {
            tracing::debug!(%error, "the outbound call failed");
            Err(ironmsrpc_pdu::status::NCA_S_FAULT_UNSPEC)
        }
    }
}
