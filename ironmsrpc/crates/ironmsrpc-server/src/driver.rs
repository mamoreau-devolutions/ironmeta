//! The Tokio driver: serves connections over TCP, any byte stream, RPC over HTTP, or any ironmsrpc-tokio
//! transport.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use ironmsrpc_pdu::status;
use ironmsrpc_tokio::http::{HttpChannels, RpcProxyChannels};
use ironmsrpc_tokio::{StreamTransport, Transport, TransportReader, TransportWriter};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::connection::{ConnectionConfig, Event, IncomingCall, ServerConnection};
use crate::service::{CallInfo, InputParts, OutputParts, Services, StubInput, StubOutput};
use crate::{ServerError, ServerResult};

/// An RPC server: its services and how connections are bound.
#[derive(Debug, Clone)]
pub struct Server {
    config: Arc<ConnectionConfig>,
    services: Services,
    next_group: Arc<AtomicU32>,
}

/// What an in-memory connection holds each way before its writer waits, as the buffers of a socket do.
const IN_MEMORY_BUFFER: usize = 64 * 1024;

fn transport_error(error: ironmsrpc_tokio::Error) -> ServerError {
    match error {
        ironmsrpc_tokio::Error::Io(e) => ServerError::Io(e),
        other => ServerError::protocol(other.to_string()),
    }
}

impl Server {
    /// A server of `services`, with the interfaces of `config` set to theirs.
    pub fn new(services: Services, mut config: ConnectionConfig) -> Self {
        config.interfaces = services.interfaces();
        Self {
            config: Arc::new(config),
            services,
            next_group: Arc::new(AtomicU32::new(0x1000)),
        }
    }

    pub fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// Listens on 127.0.0.1 on a free port and serves every connection in the background; `sec_addr` is the
    /// port.
    pub async fn spawn_local(mut self) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        Arc::make_mut(&mut self.config).secondary_address = address.port().to_string();
        let task = tokio::spawn(async move {
            if let Err(error) = self.serve_tcp(listener).await {
                tracing::warn!(%error, "accept failed");
            }
        });
        Ok((address, task))
    }

    /// Serves a connection in memory in the background, and returns its client side: a test needs no socket.
    pub fn connect_in_memory(&self) -> StreamTransport<DuplexStream> {
        let (client, stream) = tokio::io::duplex(IN_MEMORY_BUFFER);
        let server = self.clone();
        tokio::spawn(async move {
            if let Err(error) = server.serve_stream(stream).await {
                tracing::debug!(%error, "in-memory connection ended");
            }
        });
        StreamTransport::new(client)
    }

    /// Like [`connect_in_memory`](Self::connect_in_memory), one connection to the `ncacn_http` endpoint that
    /// [`serve_http`](Self::serve_http) runs. The connections of a virtual connection share `channels`.
    pub fn connect_http_in_memory(&self, channels: &HttpChannels) -> DuplexStream {
        let (client, stream) = tokio::io::duplex(IN_MEMORY_BUFFER);
        let (server, channels) = (self.clone(), channels.clone());
        tokio::spawn(async move {
            if let Err(error) = server.serve_channel(stream, &channels).await {
                tracing::debug!(%error, "in-memory ncacn_http connection ended");
            }
        });
        client
    }

    /// Like [`connect_in_memory`](Self::connect_in_memory), one HTTP connection to the RPC over HTTP proxy that
    /// [`serve_rpc_proxy`](Self::serve_rpc_proxy) runs. The connections of a virtual connection share `channels`.
    pub fn connect_rpc_proxy_in_memory(&self, channels: &RpcProxyChannels) -> DuplexStream {
        let (client, stream) = tokio::io::duplex(IN_MEMORY_BUFFER);
        let (server, channels) = (self.clone(), channels.clone());
        tokio::spawn(async move {
            if let Err(error) = server.serve_proxied(stream, &channels).await {
                tracing::debug!(%error, "in-memory RPC proxy connection ended");
            }
        });
        client
    }

    /// Serves the connections of `listener`, each on a task of its own, until accepting fails.
    pub async fn serve_tcp(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (tcp, peer) = accept(&listener).await?;
            let _ = tcp.set_nodelay(true);
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.serve_stream(tcp).await {
                    tracing::debug!(%peer, %error, "connection ended");
                }
            });
        }
    }

    /// Listens on 127.0.0.1 on a free port for RPC over HTTP v2 (`ncacn_http`, as on port 593) and serves every
    /// virtual connection in the background.
    pub async fn spawn_local_http(mut self) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        Arc::make_mut(&mut self.config).secondary_address = address.port().to_string();
        let task = tokio::spawn(async move {
            if let Err(error) = self.serve_http(listener).await {
                tracing::warn!(%error, "accept failed");
            }
        });
        Ok((address, task))
    }

    /// Serves RPC over HTTP v2 on `listener`: pairs the IN and OUT connections of each virtual connection and
    /// serves it on a task of its own, until accepting fails.
    pub async fn serve_http(&self, listener: TcpListener) -> std::io::Result<()> {
        let channels = HttpChannels::new();
        loop {
            let (tcp, peer) = accept(&listener).await?;
            let _ = tcp.set_nodelay(true);
            let (server, channels) = (self.clone(), channels.clone());
            tokio::spawn(async move {
                if let Err(error) = server.serve_channel(tcp, &channels).await {
                    tracing::debug!(%peer, %error, "ncacn_http connection ended");
                }
            });
        }
    }

    /// Takes one `ncacn_http` connection, and serves the virtual connection that it completes.
    async fn serve_channel<S>(&self, stream: S, channels: &HttpChannels) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        match channels.offer(stream).await.map_err(transport_error)? {
            Some(transport) => self.serve(transport).await,
            None => Ok(()),
        }
    }

    /// Listens on 127.0.0.1 on a free port as an RPC over HTTP proxy (`/rpc/rpcproxy.dll`, plain HTTP) that is
    /// also the server: the clients' virtual connections, authenticated by `channels`, are served here whatever
    /// server their URL names.
    pub async fn spawn_local_rpc_proxy(
        self,
        channels: RpcProxyChannels,
    ) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move {
            if let Err(error) = self.serve_rpc_proxy(listener, channels).await {
                tracing::warn!(%error, "accept failed");
            }
        });
        Ok((address, task))
    }

    /// Serves the virtual connections of RPC over HTTP clients through a proxy on `listener` (see
    /// [`spawn_local_rpc_proxy`](Self::spawn_local_rpc_proxy)), until accepting fails.
    pub async fn serve_rpc_proxy(&self, listener: TcpListener, channels: RpcProxyChannels) -> std::io::Result<()> {
        loop {
            let (tcp, peer) = accept(&listener).await?;
            let _ = tcp.set_nodelay(true);
            let (server, channels) = (self.clone(), channels.clone());
            tokio::spawn(async move {
                if let Err(error) = server.serve_proxied(tcp, &channels).await {
                    tracing::debug!(%peer, %error, "RPC proxy connection ended");
                }
            });
        }
    }

    /// Takes one HTTP connection of an RPC over HTTP client, and serves the virtual connection that it completes.
    async fn serve_proxied<S>(&self, stream: S, channels: &RpcProxyChannels) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        match channels.offer(stream).await.map_err(transport_error)? {
            Some(connection) => {
                tracing::debug!(user = ?connection.user, "RPC proxy virtual connection");
                self.serve(connection.transport).await
            }
            None => Ok(()),
        }
    }

    /// Serves one connection on a byte stream (TCP, a named pipe, a TLS stream...), until the client closes it.
    pub async fn serve_stream<S>(&self, stream: S) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.serve(StreamTransport::new(stream)).await
    }

    /// Serves one connection on any transport, until the client closes it.
    ///
    /// When the server ends it, after it refused a bind for example, it goes on reading until the client closes the
    /// connection too: closing at once could lose what it wrote last. That takes 5 seconds at most without anything
    /// from the client, 30 in all.
    ///
    /// Calls are served one at a time, in order. A streaming call ([`Service::streams`](crate::Service::streams))
    /// runs on a blocking thread while its request comes in and its response goes out; the PDUs of other calls
    /// that arrive meanwhile wait for its end.
    pub async fn serve<T: Transport>(&self, transport: T) -> ServerResult<()> {
        let group = self.next_group.fetch_add(1, Ordering::Relaxed);
        let mut connection = ServerConnection::new(Arc::clone(&self.config), group);
        let services = self.services.clone();
        connection.set_streaming(Arc::new(move |interface, opnum| {
            services.find(interface).is_some_and(|s| s.streams(opnum))
        }));
        let (reader, mut writer) = transport.split();
        // Read on a task of its own, so that reading can be waited for alongside a streaming call's output.
        let (pdus, mut incoming) = mpsc::channel(STREAM_BUFFER);
        let reading = tokio::spawn(read_pdus(reader, pdus));
        let _reading = AbortOnDrop(reading);
        let login = LoginTimer::new(self.config.login_timeout);
        let result = tokio::select! {
            result = self.serve_calls(&mut connection, &mut writer, &mut incoming, &login) => result,
            () = login.ran_out() => Err(ServerError::protocol(LoginTimer::RAN_OUT)),
        };
        match result {
            Ok(End::Client) => return Ok(()),
            Err(ServerError::Io(_)) => {}
            Ok(End::Server) | Err(_) => end_connection(writer, &mut incoming).await,
        }
        result.map(|_| ())
    }

    /// Serves the calls of a connection to its end.
    async fn serve_calls<W: TransportWriter>(
        &self,
        connection: &mut ServerConnection,
        writer: &mut W,
        incoming: &mut mpsc::Receiver<ironmsrpc_tokio::Result<Vec<u8>>>,
        login: &LoginTimer,
    ) -> ServerResult<End> {
        let mut pending: VecDeque<Event> = VecDeque::new();
        loop {
            let event = match pending.pop_front() {
                Some(event) => event,
                None => {
                    let pdu = match incoming.recv().await {
                        Some(Ok(pdu)) => pdu,
                        None | Some(Err(ironmsrpc_tokio::Error::Closed)) => return Ok(End::Client),
                        Some(Err(error)) => return Err(transport_error(error)),
                    };
                    pending.extend(connection.receive(&pdu)?);
                    login.check(connection);
                    continue;
                }
            };
            match event {
                Event::Send(pdu) => writer.send(&pdu).await.map_err(transport_error)?,
                Event::Refuse {
                    call_id,
                    context_id,
                    status,
                } => {
                    let fault = connection.refuse(call_id, context_id, status)?;
                    writer.send(&fault).await.map_err(transport_error)?;
                }
                Event::Close => return Ok(End::Server),
                Event::Call(call) => {
                    // Off the runtime's threads: a service may block, and would stall the other connections, or
                    // the timers and sockets of the whole runtime, with it.
                    let client = connection.client_name();
                    let auth_level = connection.auth_level();
                    let services = self.services.clone();
                    let call = Arc::new(call);
                    let worker = tokio::task::spawn_blocking({
                        let call = Arc::clone(&call);
                        move || {
                            let info = CallInfo {
                                call_id: call.call_id,
                                syntax: call.context.syntax,
                                object: call.object,
                                client: client.as_deref(),
                                auth_level,
                                verified: call.verification.is_some(),
                            };
                            services.dispatch(&call.context.interface, &info, call.opnum, &call.stub)
                        }
                    });
                    let result = worker.await.unwrap_or(Err(status::NCA_S_FAULT_UNSPEC));
                    for fragment in connection.respond(&call, result)? {
                        writer.send(&fragment).await.map_err(transport_error)?;
                    }
                }
                Event::StreamStart { call, last } => {
                    let ended = self
                        .stream_call(connection, writer, incoming, &mut pending, call, last)
                        .await?;
                    if ended {
                        return Ok(End::Client);
                    }
                }
                // Parts of a call that ended.
                Event::StreamPart { .. } | Event::StreamAborted { .. } => {}
            }
        }
    }

    /// Runs a streaming call to its end; `true` when the connection ended meanwhile.
    async fn stream_call<W: TransportWriter>(
        &self,
        connection: &mut ServerConnection,
        writer: &mut W,
        incoming: &mut mpsc::Receiver<ironmsrpc_tokio::Result<Vec<u8>>>,
        pending: &mut VecDeque<Event>,
        call: IncomingCall,
        last: bool,
    ) -> ServerResult<bool> {
        let Some(service) = self.services.find(&call.context.interface).cloned() else {
            for fragment in connection.respond(&call, Err(status::NCA_S_UNK_IF))? {
                writer.send(&fragment).await.map_err(transport_error)?;
            }
            return Ok(false);
        };
        let (input_tx, input) = mpsc::channel(STREAM_BUFFER);
        let (output, mut output_rx) = mpsc::channel(STREAM_BUFFER);
        let client = connection.client_name();
        let auth_level = connection.auth_level();
        let (call_id, syntax, object, opnum) = (call.call_id, call.context.syntax, call.object, call.opnum);
        let worker = tokio::task::spawn_blocking(move || {
            let info = CallInfo {
                call_id,
                syntax,
                object,
                client: client.as_deref(),
                auth_level,
                // Known only at the end of the request.
                verified: false,
            };
            service.call_streaming(
                &info,
                opnum,
                &mut StubInput {
                    parts: InputParts::Bounded(input),
                },
                &mut StubOutput {
                    parts: OutputParts::Bounded(output),
                },
            )
        });
        let mut input_tx = Some(input_tx);
        // Request parts the service has not taken yet: they go to it while its output is sent, so that a service
        // that writes before reading everything never waits on the driver while the driver waits on it.
        let mut backlog: VecDeque<Vec<u8>> = VecDeque::from([call.stub.clone()]);
        let mut request_done = last;
        // What came of this call while another streaming call ran.
        let mut others = VecDeque::with_capacity(pending.len());
        let mut aborted = false;
        for event in pending.drain(..) {
            match event {
                Event::StreamPart {
                    call_id: id,
                    stub,
                    last,
                } if id == call_id && !request_done => {
                    backlog.push_back(stub);
                    request_done = last;
                }
                Event::StreamAborted { call_id: id } if id == call_id => {
                    aborted = true;
                    request_done = true;
                }
                other => others.push_back(other),
            }
        }
        *pending = others;
        let mut waiting: usize = pending.iter().map(waiting_size).sum();
        let mut response = Some(connection.start_response(&call));
        if aborted {
            backlog.clear();
            response = None;
            output_rx.close();
        }
        let mut reading = true;
        loop {
            if request_done && backlog.is_empty() {
                input_tx = None;
            }
            let reserve = input_tx
                .clone()
                .filter(|_| !backlog.is_empty())
                .map(mpsc::Sender::reserve_owned);
            tokio::select! {
                part = output_rx.recv() => match part {
                    Some(part) => {
                        if let Some(stream) = response.as_mut() {
                            for fragment in connection.response_part(stream, &part)? {
                                writer.send(&fragment).await.map_err(transport_error)?;
                            }
                        }
                    }
                    None => break,
                },
                permit = async { reserve.unwrap_or_else(|| unreachable!()).await }, if reserve.is_some() => match permit {
                    Ok(permit) => {
                        if let Some(part) = backlog.pop_front() {
                            permit.send(part);
                        }
                    }
                    // The service stopped reading.
                    Err(_) => {
                        input_tx = None;
                        backlog.clear();
                        request_done = true;
                    }
                },
                pdu = incoming.recv(), if reading
                    && backlog.len() < STREAM_BUFFER
                    // Once this call has its whole request, the client can wait for it to end.
                    && !(request_done && waiting > MAX_WAITING) =>
                {
                    let pdu = match pdu {
                        Some(Ok(pdu)) => pdu,
                        None | Some(Err(ironmsrpc_tokio::Error::Closed)) => {
                            reading = false;
                            input_tx = None;
                            backlog.clear();
                            request_done = true;
                            response = None;
                            // Tells the service, which may write for ever otherwise.
                            output_rx.close();
                            continue;
                        }
                        Some(Err(error)) => return Err(transport_error(error)),
                    };
                    for event in connection.receive(&pdu)? {
                        match event {
                            Event::StreamPart { call_id: id, stub, last } if id == call_id && !request_done => {
                                backlog.push_back(stub);
                                request_done = last;
                            }
                            Event::StreamAborted { call_id: id } if id == call_id => {
                                input_tx = None;
                                backlog.clear();
                                request_done = true;
                                response = None;
                                output_rx.close();
                            }
                            other => {
                                waiting = waiting.saturating_add(waiting_size(&other));
                                pending.push_back(other);
                            }
                        }
                    }
                    if waiting > MAX_WAITING && !request_done {
                        return Err(ServerError::protocol("too many calls sent during a streaming call"));
                    }
                }
            }
        }
        drop(input_tx);
        let result = worker.await.unwrap_or(Err(status::NCA_S_FAULT_UNSPEC));
        if let Some(stream) = response {
            let fragments = match result {
                Ok(()) => connection.finish_response(stream, &[])?,
                Err(status) => connection.fault_fragments(call_id, call.context.context_id, status)?,
            };
            for fragment in fragments {
                writer.send(&fragment).await.map_err(transport_error)?;
            }
        }
        Ok(!reading)
    }
}

/// Who ended a connection.
enum End {
    Client,
    Server,
}

/// The time a client has to log in ([`ConnectionConfig::login_timeout`]).
#[doc(hidden)]
#[derive(Debug)]
pub struct LoginTimer {
    deadline: Option<Instant>,
    logged_in: AtomicBool,
}

impl LoginTimer {
    pub const RAN_OUT: &'static str = "the client did not log in in time";

    pub fn new(limit: Option<Duration>) -> Self {
        Self {
            deadline: limit.and_then(|limit| Instant::now().checked_add(limit)),
            logged_in: AtomicBool::new(false),
        }
    }

    /// To call after each PDU of the client.
    pub fn check(&self, connection: &ServerConnection) {
        if connection.is_logged_in() {
            self.logged_in.store(true, Ordering::Relaxed);
        }
    }

    /// Ends once the time is over, unless the client has logged in: never then.
    pub async fn ran_out(&self) {
        if let Some(deadline) = self.deadline {
            tokio::time::sleep_until(deadline).await;
            if !self.logged_in.load(Ordering::Relaxed) {
                return;
            }
        }
        core::future::pending().await
    }
}

/// How long a client may do nothing at the end of a connection.
const ENDING_PATIENCE: Duration = Duration::from_secs(5);

/// How long the end of a connection may take, whatever the client does.
const LONGEST_ENDING: Duration = Duration::from_secs(30);

/// Ends the sending half, then reads until the client closes the connection too. A socket that is closed before it read
/// everything resets the connection, and what was just written may not get there.
#[doc(hidden)]
pub async fn end_connection<W: TransportWriter>(
    writer: W,
    incoming: &mut mpsc::Receiver<ironmsrpc_tokio::Result<Vec<u8>>>,
) {
    let longest = Instant::now() + LONGEST_ENDING;
    let _ = tokio::time::timeout(ENDING_PATIENCE, writer.close()).await;
    while Instant::now() < longest {
        let deadline = longest.min(Instant::now() + ENDING_PATIENCE);
        if !matches!(
            tokio::time::timeout_at(deadline, incoming.recv()).await,
            Ok(Some(Ok(_)))
        ) {
            break;
        }
    }
}

/// The next connection. Errors of one connection (reset before it was accepted, as Windows reports), or a passing
/// shortage of sockets, file handles or memory, do not end the listener.
async fn accept(listener: &TcpListener) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    // EMFILE, ENFILE, ENOMEM and ENOBUFS.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SHORTAGES: &[i32] = &[24, 23, 12, 105];
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    const SHORTAGES: &[i32] = &[24, 23, 12, 55];
    // WSAEMFILE and WSAENOBUFS.
    #[cfg(not(unix))]
    const SHORTAGES: &[i32] = &[10024, 10055];
    loop {
        match listener.accept().await {
            Ok(accepted) => return Ok(accepted),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                tracing::debug!(%error, "a client left before it was accepted");
            }
            Err(error) if error.raw_os_error().is_some_and(|code| SHORTAGES.contains(&code)) => {
                tracing::debug!(%error, "accepting again shortly");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// The most that waits for the end of a streaming call, in bytes.
pub(crate) const MAX_WAITING: usize = ironmsrpc_connector::MAX_STUB_SIZE;

/// What an event waiting for the end of a streaming call takes.
pub(crate) fn waiting_size(event: &Event) -> usize {
    let data = match event {
        Event::Send(data) | Event::StreamPart { stub: data, .. } => data.len(),
        Event::Call(call) | Event::StreamStart { call, .. } => call.stub.len(),
        Event::StreamAborted { .. } | Event::Refuse { .. } | Event::Close => 0,
    };
    data + size_of::<Event>()
}

/// What the streaming calls and the reading task buffer.
const STREAM_BUFFER: usize = 8;

async fn read_pdus<R: TransportReader>(mut reader: R, pdus: mpsc::Sender<ironmsrpc_tokio::Result<Vec<u8>>>) {
    loop {
        let pdu = reader.receive().await;
        let end = pdu.is_err();
        if pdus.send(pdu).await.is_err() || end {
            return;
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
