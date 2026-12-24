//! A bound association on a transport.

use core::fmt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use ironmsrpc_connector::sspi::network_client::NetworkClient;
use ironmsrpc_connector::{
    Association, BindConfig, BindStep, Binder, Credentials, PresentationContext, Received, RequestStream, SecurityUse,
    security_provider,
};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecode, NdrEncode};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_pdu::status::NCA_S_OUT_ARGS_TOO_BIG;

use tokio::sync::{Mutex, MutexGuard as AsyncMutexGuard, Notify, OwnedMutexGuard, mpsc, oneshot, watch};

use crate::transport::{SessionKey, TcpTransport, Transport, TransportReader, TransportWriter};
use crate::{Error, Result};

/// A binder that authenticates to `spn` (`host/server.example.com` for most servers), with sspi-rs or Windows' own SSPI as
/// [`Credentials::backend`] says.
///
/// The KDC is reached through [`default_network_client`]: with the `kdc-proxy` feature, `credentials.kdc_url`
/// may be a KDC proxy URL (`https://gateway.example.com/KdcProxy`), requested on the current Tokio runtime.
pub fn sspi_binder(config: BindConfig, credentials: &Credentials, spn: &str) -> Result<Binder> {
    sspi_binder_with(config, credentials, spn, default_network_client())
}

/// [`sspi_binder`] with the client that reaches the KDC, such as a
/// [`KdcNetworkClient`](crate::kdc_proxy::KdcNetworkClient) with an extra trusted CA for the KDC proxy.
pub fn sspi_binder_with(
    config: BindConfig,
    credentials: &Credentials,
    spn: &str,
    network: Arc<dyn NetworkClient + Send + Sync>,
) -> Result<Binder> {
    let provider = security_provider(credentials, spn, network, SecurityUse::Rpc)?;
    Ok(Binder::with_security(config, provider)?)
}

/// The client that reaches the KDC by default: KDC proxy URLs on the current Tokio runtime with the `kdc-proxy`
/// feature, and `tcp://` / `udp://` URLs directly.
pub fn default_network_client() -> Arc<dyn NetworkClient + Send + Sync> {
    #[cfg(feature = "kdc-proxy")]
    {
        Arc::new(crate::kdc_proxy::KdcNetworkClient::new(
            crate::kdc_proxy::KdcProxyOptions::default(),
        ))
    }
    #[cfg(not(feature = "kdc-proxy"))]
    {
        Arc::new(ironmsrpc_connector::KdcClient)
    }
}

/// An RPC client: an association bound on a transport. Calls may run concurrently: a reader task routes each
/// response to its call by call ID, and a writer task writes the requests' fragments one call at a time.
///
/// Calls are cancel-safe: a call whose future is dropped (a timeout) is still written whole, so the connection
/// stays in step, and is then abandoned: its answer is discarded and, when the server keeps connections open after
/// an orphaned PDU ([MS-RPCE] 3.3.1.5.10, negotiated at bind time), an orphaned PDU tells it to stop the call.
///
/// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
pub struct RpcClient<T: Transport> {
    shared: Arc<Shared>,
    session_key: Option<SessionKey>,
    transport_encrypts: bool,
    /// The writer task's queue, one entry per call (its fragments), in the order the PDUs were protected.
    outgoing: StdMutex<Option<mpsc::UnboundedSender<Outgoing>>>,
    writer: Option<tokio::task::JoinHandle<T::Writer>>,
    /// One alter_context at a time: held until its answer, even when its caller gave up.
    altering: Arc<Mutex<()>>,
    /// Held while queuing requests: for the whole request of a streaming call, whose fragments must not be
    /// interleaved with other requests' fragments.
    sending: Mutex<()>,
    reader: Option<tokio::task::JoinHandle<()>>,
}

impl<T: Transport> fmt::Debug for RpcClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcClient").finish_non_exhaustive()
    }
}

type Waiter = oneshot::Sender<Result<Received>>;

struct Shared {
    association: StdMutex<Association>,
    waiters: StdMutex<Waiters>,
    /// Whether the connection ended or failed, for those that wait for something else than an answer.
    ended: watch::Sender<bool>,
    /// The client was dropped: what is left to write has [`CLOSE_TIMEOUT`].
    dropped: Notify,
}

type StreamWaiter = mpsc::Sender<Result<Received>>;

/// The response fragments a streaming call buffers before the reader waits for it to read them.
const STREAM_BUFFER: usize = 8;

/// How long [`RpcClient::close`] waits for the server to take what is left to send.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// PDUs for the writer task, with who waits for them to be written.
struct Outgoing {
    pdus: Vec<Vec<u8>>,
    written: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
struct Waiters {
    calls: HashMap<u32, Waiter>,
    /// Calls whose response streams: every fragment goes to them.
    streams: HashMap<u32, StreamWaiter>,
    alter: Option<(u32, Waiter, OwnedMutexGuard<()>)>,
    /// Why the connection is unusable.
    failure: Option<Failure>,
}

#[derive(Clone)]
enum Failure {
    Closed,
    Other(String),
}

impl Failure {
    fn error(&self) -> Error {
        match self {
            Self::Closed => Error::Closed,
            Self::Other(reason) => Error::protocol(format!("the connection failed: {reason}")),
        }
    }
}

fn lock<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Hands an answer to its call: a streaming call gets it through its channel, waited for when full (the
    /// reader then stops reading, which is the backpressure of a streamed response).
    async fn dispatch(&self, call_id: u32, received: Received) {
        let stream = {
            let mut waiters = lock(&self.waiters);
            let ended = !matches!(received, Received::ResponsePart { last: false, .. });
            if ended {
                waiters.streams.remove(&call_id)
            } else {
                waiters.streams.get(&call_id).cloned()
            }
        };
        if let Some(stream) = stream {
            // An error: the call was dropped, and its answer is discarded.
            let _ = stream.send(Ok(received)).await;
            return;
        }
        let mut waiters = lock(&self.waiters);
        if let Some(waiter) = waiters.calls.remove(&call_id) {
            let _ = waiter.send(Ok(received));
        } else if waiters.alter.as_ref().is_some_and(|(id, ..)| *id == call_id)
            && let Some((_, waiter, _turn)) = waiters.alter.take()
        {
            let _ = waiter.send(Ok(received));
        } else {
            tracing::debug!(call_id, "answer to a call nobody waits for");
        }
    }

    fn fail(&self, failure: Failure) {
        let mut waiters = lock(&self.waiters);
        for (_, waiter) in waiters.calls.drain() {
            let _ = waiter.send(Err(failure.error()));
        }
        for (_, stream) in waiters.streams.drain() {
            // A full channel gets its end when the sender is dropped.
            let _ = stream.try_send(Err(failure.error()));
        }
        if let Some((_, waiter, _turn)) = waiters.alter.take() {
            let _ = waiter.send(Err(failure.error()));
        }
        waiters.failure.get_or_insert(failure);
        drop(waiters);
        self.ended.send_replace(true);
    }

    /// Waits until the connection ended or failed.
    async fn ended(&self) {
        // The sender is in `self`: it cannot be gone.
        let _ = self.ended.subscribe().wait_for(|ended| *ended).await;
    }

    /// Waits for `other`, but not longer than the connection lasts.
    async fn unless_ended<R>(&self, other: impl Future<Output = R>) -> Result<R> {
        tokio::select! {
            biased;
            result = other => Ok(result),
            () = self.ended() => Err(lock(&self.waiters).failure.as_ref().map_or(Error::Closed, Failure::error)),
        }
    }

    /// Registers a waiter for `call_id`, an alter_context when it has the turn of one, unless the connection failed.
    fn wait(&self, call_id: u32, alter: Option<OwnedMutexGuard<()>>) -> Result<oneshot::Receiver<Result<Received>>> {
        let mut waiters = lock(&self.waiters);
        if let Some(failure) = &waiters.failure {
            return Err(failure.error());
        }
        let (tx, rx) = oneshot::channel();
        if let Some(turn) = alter {
            waiters.alter = Some((call_id, tx, turn));
        } else {
            waiters.calls.insert(call_id, tx);
        }
        Ok(rx)
    }
}

async fn read_loop<R: TransportReader>(mut reader: R, shared: Arc<Shared>) {
    let failure = loop {
        let pdu = match reader.receive().await {
            Ok(pdu) => pdu,
            Err(Error::Closed) => break Failure::Closed,
            Err(error) => break Failure::Other(error.to_string()),
        };
        let received = lock(&shared.association).receive(&pdu);
        match received {
            Ok(Received::Fragment { .. }) => {}
            Ok(received @ (Received::Response { call_id, .. } | Received::ResponsePart { call_id, .. })) => {
                shared.dispatch(call_id, received).await;
            }
            Ok(Received::Fault { call_id: 0, status }) => {
                break Failure::Other(format!("fault 0x{status:08X} on the connection"));
            }
            Ok(received @ Received::Fault { call_id, .. }) => shared.dispatch(call_id, received).await,
            Ok(received @ Received::ContextsAltered(_)) => {
                let alter = lock(&shared.waiters).alter.take();
                match alter {
                    Some((_, waiter, _turn)) => {
                        let _ = waiter.send(Ok(received));
                    }
                    None => tracing::debug!("alter_context_resp nobody waits for"),
                }
            }
            Ok(Received::Shutdown) => break Failure::Closed,
            Err(error) => break Failure::Other(error.to_string()),
        }
    };
    if let Failure::Other(reason) = &failure {
        tracing::debug!(%reason, "RPC connection failed");
    }
    shared.fail(failure);
}

/// Writes what the calls queue, whole, until the queue closes; returns the writing half. Once the connection ended, a
/// server that no longer reads is not waited for.
async fn write_loop<W: TransportWriter>(
    mut writer: W,
    mut queue: mpsc::UnboundedReceiver<Outgoing>,
    shared: Arc<Shared>,
) -> W {
    let mut given_up = core::pin::pin!(async {
        shared.dropped.notified().await;
        tokio::time::sleep(CLOSE_TIMEOUT).await;
    });
    while let Some(outgoing) = queue.recv().await {
        for pdu in &outgoing.pdus {
            let sent = tokio::select! {
                biased;
                sent = shared.unless_ended(writer.send(pdu)) => sent,
                () = &mut given_up => return writer,
            };
            match sent {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::debug!(%error, "RPC connection failed while writing");
                    shared.fail(Failure::Other(error.to_string()));
                    return writer;
                }
                Err(_) => return writer,
            }
        }
        if let Some(written) = outgoing.written {
            let _ = written.send(());
        }
    }
    writer
}

/// A call sent and not answered yet: dropped before its answer, it abandons the call.
struct Pending<'a, T: Transport> {
    client: &'a RpcClient<T>,
    call_id: u32,
    answered: bool,
}

impl<T: Transport> Drop for Pending<'_, T> {
    fn drop(&mut self) {
        if !self.answered {
            self.client.abandon(self.call_id);
        }
    }
}

impl RpcClient<TcpTransport> {
    /// Connects to `host:port` over TCP and binds.
    pub async fn connect_tcp(host: &str, port: u16, binder: Binder) -> Result<Self> {
        Self::bind(TcpTransport::connect(host, port).await?, binder).await
    }
}

#[cfg(feature = "smb")]
impl RpcClient<crate::transport::PipeTransport> {
    /// Opens `pipe` on a tree connected to `IPC$` and binds.
    pub async fn connect_pipe(ipc: &ironsmb_tokio::Tree, pipe: &str, binder: Binder) -> Result<Self> {
        Self::bind(crate::transport::PipeTransport::open(ipc, pipe).await?, binder).await
    }
}

/// Runs a step of the binder, on a blocking thread when it may talk to the KDC.
async fn run_step<R: Send + 'static>(
    mut binder: Binder,
    f: impl FnOnce(&mut Binder) -> ironmsrpc_connector::ConnectorResult<R> + Send + 'static,
) -> Result<(Binder, R)> {
    if binder.is_authenticated() {
        let (binder, result) = tokio::task::spawn_blocking(move || {
            let result = f(&mut binder);
            (binder, result)
        })
        .await
        .map_err(|e| Error::protocol(format!("the authentication task failed: {e}")))?;
        Ok((binder, result?))
    } else {
        let result = f(&mut binder)?;
        Ok((binder, result))
    }
}

/// The call ID of a PDU.
fn call_id_of(pdu: &[u8]) -> u32 {
    pdu.get(12..16)
        .and_then(|id| id.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

impl<T: Transport> RpcClient<T> {
    /// Binds on `transport`, authenticating if the binder has a security provider, then starts reading.
    pub async fn bind(transport: T, binder: Binder) -> Result<Self> {
        let session_key = transport.session_key();
        let transport_encrypts = transport.is_encrypted();
        let (mut reader, mut writer) = transport.split();
        let (mut binder, bind) = run_step(binder, Binder::start).await?;
        writer.send(&bind).await?;
        let association = loop {
            let reply = reader.receive().await?;
            let (next, step) = run_step(binder, move |b| b.step(&reply)).await?;
            binder = next;
            match step {
                BindStep::Send(pdus) => {
                    for pdu in &pdus {
                        writer.send(pdu).await?;
                    }
                }
                BindStep::Done { auth3, association } => {
                    if let Some(auth3) = auth3 {
                        writer.send(&auth3).await?;
                    }
                    break *association;
                }
            }
        };
        let shared = Arc::new(Shared {
            association: StdMutex::new(association),
            waiters: StdMutex::new(Waiters::default()),
            ended: watch::Sender::new(false),
            dropped: Notify::new(),
        });
        let reader = tokio::spawn(read_loop(reader, Arc::clone(&shared)));
        let (queue, outgoing) = mpsc::unbounded_channel();
        let writer = tokio::spawn(write_loop(writer, outgoing, Arc::clone(&shared)));
        Ok(Self {
            shared,
            session_key,
            transport_encrypts,
            outgoing: StdMutex::new(Some(queue)),
            writer: Some(writer),
            altering: Arc::new(Mutex::new(())),
            sending: Mutex::new(()),
            reader: Some(reader),
        })
    }

    /// The association, locked: do not hold it across an `.await`.
    pub fn association(&self) -> MutexGuard<'_, Association> {
        lock(&self.shared.association)
    }

    /// The session key of the transport: that of SMB over a named pipe, with which some interfaces encrypt
    /// passwords.
    pub fn session_key(&self) -> Option<&SessionKey> {
        self.session_key.as_ref()
    }

    /// Whether the transport itself encrypts the calls, whatever the authentication level of RPC: a named pipe of an
    /// encrypted SMB session or share does.
    pub fn is_transport_encrypted(&self) -> bool {
        self.transport_encrypts
    }

    /// The presentation context of `interface`.
    pub fn context(&self, interface: &SyntaxId) -> Result<PresentationContext> {
        self.association()
            .context(interface)
            .copied()
            .ok_or(Error::InterfaceNotBound)
    }

    /// Waits for the turn to send. A streaming call may keep it for longer than the connection lasts.
    async fn turn(&self) -> Result<AsyncMutexGuard<'_, ()>> {
        self.shared.unless_ended(self.sending.lock()).await
    }

    /// Queues PDUs built under the queue's lock, so that they go out in the order they were protected.
    fn send_with<R>(&self, build: impl FnOnce(&Shared) -> Result<(Vec<Vec<u8>>, R)>) -> Result<R> {
        self.queue_with(build, None)
    }

    fn queue_with<R>(
        &self,
        build: impl FnOnce(&Shared) -> Result<(Vec<Vec<u8>>, R)>,
        written: Option<oneshot::Sender<()>>,
    ) -> Result<R> {
        let outgoing = lock(&self.outgoing);
        let queue = outgoing.as_ref().ok_or(Error::Closed)?;
        let (pdus, result) = build(&self.shared)?;
        queue.send(Outgoing { pdus, written }).map_err(|_| Error::Closed)?;
        Ok(result)
    }

    /// Gives up on a call: its answer is discarded and, when the server keeps the connection open after an
    /// orphaned PDU, an orphaned PDU tells it so.
    fn abandon(&self, call_id: u32) {
        {
            let mut waiters = lock(&self.shared.waiters);
            waiters.calls.remove(&call_id);
            waiters.streams.remove(&call_id);
        }
        let outgoing = lock(&self.outgoing);
        let orphaned = lock(&self.shared.association).orphan(call_id);
        tracing::debug!(call_id, orphaned = orphaned.is_some(), "call abandoned");
        if let (Some(pdu), Some(queue)) = (orphaned, outgoing.as_ref()) {
            let _ = queue.send(Outgoing {
                pdus: vec![pdu],
                written: None,
            });
        }
    }

    /// Whether the connection ended or failed: every call fails from then on.
    pub fn is_closed(&self) -> bool {
        lock(&self.shared.waiters).failure.is_some()
    }

    /// Adds `interface` to the association; fails with [`Error::InterfaceNotBound`] if the server rejects it.
    pub async fn alter_context(&self, interface: SyntaxId, ndr64: bool) -> Result<PresentationContext> {
        let turn = self
            .shared
            .unless_ended(Arc::clone(&self.altering).lock_owned())
            .await?;
        let sending = self.turn().await?;
        let answer = self.send_with(|shared| {
            let pdu = lock(&shared.association).alter_context(interface, ndr64)?;
            let answer = shared.wait(call_id_of(&pdu), Some(turn))?;
            Ok((vec![pdu], answer))
        })?;
        drop(sending);
        match answer.await.map_err(|_| Error::Closed)?? {
            Received::ContextsAltered(added) => added.into_iter().next().ok_or(Error::InterfaceNotBound),
            Received::Fault { status, .. } => Err(Error::Fault { opnum: 0, status }),
            other => Err(Error::protocol(format!("unexpected {other:?} during alter_context"))),
        }
    }

    /// Calls `opnum` of `interface` with a marshaled stub, on `object` (an IPID for DCOM); returns the response
    /// stub.
    pub async fn call(&self, interface: &SyntaxId, opnum: u16, object: Option<Uuid>, stub: &[u8]) -> Result<Vec<u8>> {
        self.call_on(self.context(interface)?, opnum, object, stub).await
    }

    /// Calls on `context`, even if another one replaces it before the request is sent.
    async fn call_on(
        &self,
        context: PresentationContext,
        opnum: u16,
        object: Option<Uuid>,
        stub: &[u8],
    ) -> Result<Vec<u8>> {
        let sending = self.turn().await?;
        let (call_id, answer) = self.send_with(|shared| {
            let call = lock(&shared.association).request(context.context_id, opnum, object, stub)?;
            let answer = shared.wait(call.call_id, None)?;
            Ok((call.fragments, (call.call_id, answer)))
        })?;
        drop(sending);
        let mut pending = Pending {
            client: self,
            call_id,
            answered: false,
        };
        let answer = answer.await;
        // A response that is too large goes on: the call is abandoned.
        pending.answered = !matches!(
            answer,
            Ok(Ok(Received::Fault {
                status: NCA_S_OUT_ARGS_TOO_BIG,
                ..
            }))
        );
        match answer.map_err(|_| Error::Closed)?? {
            Received::Response { stub_data, .. } => Ok(stub_data),
            Received::Fault { status, .. } => Err(Error::Fault { opnum, status }),
            other => Err(Error::protocol(format!("unexpected {other:?} in a call"))),
        }
    }

    /// Calls `opnum` with `request` marshaled in the context's transfer syntax, and decodes the response as `R`.
    pub async fn call_ndr<Q: NdrEncode + ?Sized, R: NdrDecode>(
        &self,
        interface: &SyntaxId,
        opnum: u16,
        request: &Q,
    ) -> Result<R> {
        let context = self.context(interface)?;
        let stub = ironmsrpc_ndr::encode(context.syntax, request)?;
        let response = self.call_on(context, opnum, None, &stub).await?;
        Ok(ironmsrpc_ndr::decode(context.syntax, &response)?)
    }

    /// Starts a call whose request and response stream, for `[in]` and `[out]` pipes: send the request's stub
    /// data in parts with [`StreamingCall::send`] (with [`NdrEncoder::take_written`](ironmsrpc_ndr::NdrEncoder::take_written)
    /// to cut it where NDR allows), end it with [`StreamingCall::finish`], then read the response's stub data
    /// fragment by fragment (with [`StreamDecoder`](ironmsrpc_ndr::StreamDecoder) to decode pipe chunks as they
    /// come).
    ///
    /// Other calls queue their requests until this one's request is finished: the fragments of a request go out
    /// together. [`StreamingCall::send`] waits for the previous send's fragments to be written. Up to 8 response
    /// fragments wait to be read; beyond, the connection stops reading until they are, which holds up the other
    /// calls' responses too.
    pub async fn start_call(
        &self,
        interface: &SyntaxId,
        opnum: u16,
        object: Option<Uuid>,
    ) -> Result<StreamingCall<'_, T>> {
        let context = self.context(interface)?;
        let sending = self.turn().await?;
        let outgoing = lock(&self.outgoing);
        if outgoing.is_none() {
            return Err(Error::Closed);
        }
        let mut association = lock(&self.shared.association);
        let request = association.start_request(context.context_id, opnum, object)?;
        let call_id = request.call_id();
        association.stream_response(call_id)?;
        drop(association);
        let (tx, answers) = mpsc::channel(STREAM_BUFFER);
        {
            let mut waiters = lock(&self.shared.waiters);
            if let Some(failure) = &waiters.failure {
                return Err(failure.error());
            }
            waiters.streams.insert(call_id, tx);
        }
        drop(outgoing);
        Ok(StreamingCall {
            client: self,
            request: Some(request),
            sending: Some(sending),
            answers: Some(answers),
            opnum,
            in_flight: None,
        })
    }

    /// Writes what is queued, stops reading and closes the transport (for a named pipe, the SMB handle). A server that
    /// stopped reading is given up after 10 seconds, with an error.
    pub async fn close(mut self) -> Result<()> {
        let writer = self.writer.take();
        let abort = writer.as_ref().map(tokio::task::JoinHandle::abort_handle);
        let closed = tokio::time::timeout(CLOSE_TIMEOUT, self.close_with(writer)).await;
        closed.unwrap_or_else(|_| {
            if let Some(writer) = abort {
                writer.abort();
            }
            Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the server did not let the connection close",
            )))
        })
    }

    async fn close_with(&mut self, writer: Option<tokio::task::JoinHandle<T::Writer>>) -> Result<()> {
        // The writer task ends once its queue is empty and closed.
        lock(&self.outgoing).take();
        let writer = match writer {
            Some(task) => task.await.ok(),
            None => None,
        };
        if let Some(reader) = self.reader.take() {
            reader.abort();
            // The reader task holds the reading half until it ends.
            let _ = reader.await;
        }
        match writer {
            Some(writer) => writer.close().await,
            None => Ok(()),
        }
    }
}

impl<T: Transport> Drop for RpcClient<T> {
    fn drop(&mut self) {
        if let Some(reader) = &self.reader {
            reader.abort();
        }
        self.shared.dropped.notify_one();
    }
}

/// A call whose request is being sent in parts ([`RpcClient::start_call`]). Dropped before
/// [`finish`](Self::finish), it ends the request with what was sent (the server then fails to unmarshal it)
/// and abandons the call.
pub struct StreamingCall<'a, T: Transport> {
    client: &'a RpcClient<T>,
    request: Option<RequestStream>,
    sending: Option<AsyncMutexGuard<'a, ()>>,
    answers: Option<mpsc::Receiver<Result<Received>>>,
    opnum: u16,
    /// The fragments last queued: the next send waits for them to be written.
    in_flight: Option<oneshot::Receiver<()>>,
}

impl<T: Transport> fmt::Debug for StreamingCall<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingCall")
            .field("opnum", &self.opnum)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Transport> StreamingCall<'a, T> {
    /// Sends more of the request's stub data: the fragments it completes go out (the last one waits for
    /// [`finish`](Self::finish)). It first waits for the fragments of the previous send to be written, so that
    /// a fast producer does not queue more than a send ahead of the connection.
    pub async fn send(&mut self, stub: &[u8]) -> Result<()> {
        if let Some(in_flight) = self.in_flight.take() {
            let written = self.client.shared.unless_ended(in_flight).await?;
            written.map_err(|_| Error::Closed)?;
        }
        let request = self.request.as_mut().ok_or(Error::Closed)?;
        let (written, in_flight) = oneshot::channel();
        self.client.queue_with(
            |shared| {
                let fragments = lock(&shared.association).request_part(request, stub)?;
                Ok((fragments, ()))
            },
            Some(written),
        )?;
        self.in_flight = Some(in_flight);
        Ok(())
    }

    /// Ends the request with its last stub data; the response is read from what this returns.
    pub fn finish(mut self, stub: &[u8]) -> Result<StreamingResponse<'a, T>> {
        let request = self.request.take().ok_or(Error::Closed)?;
        let call_id = request.call_id();
        let result = self.client.send_with(|shared| {
            let fragments = lock(&shared.association).finish_request(request, stub)?;
            Ok((fragments, ()))
        });
        self.sending.take();
        let answers = self.answers.take();
        result?;
        Ok(StreamingResponse {
            client: self.client,
            call_id,
            answers: answers.ok_or(Error::Closed)?,
            opnum: self.opnum,
            done: false,
        })
    }
}

impl<T: Transport> Drop for StreamingCall<'_, T> {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            let call_id = request.call_id();
            let _ = self.client.send_with(|shared| {
                let fragments = lock(&shared.association).finish_request(request, &[])?;
                Ok((fragments, ()))
            });
            self.client.abandon(call_id);
        }
    }
}

/// The response of a streaming call, read fragment by fragment. Dropped before its end, it abandons the call.
pub struct StreamingResponse<'a, T: Transport> {
    client: &'a RpcClient<T>,
    call_id: u32,
    answers: mpsc::Receiver<Result<Received>>,
    opnum: u16,
    done: bool,
}

impl<T: Transport> fmt::Debug for StreamingResponse<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingResponse")
            .field("call_id", &self.call_id)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> StreamingResponse<'_, T> {
    /// The stub data of the next response fragment, `None` after the last one. A fault fails it with
    /// [`Error::Fault`].
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        let received = self.answers.recv().await.ok_or(Error::Closed);
        let received = match received.and_then(|r| r) {
            Ok(received) => received,
            Err(error) => {
                self.done = true;
                return Err(error);
            }
        };
        match received {
            Received::ResponsePart { stub_data, last, .. } => {
                self.done = last;
                Ok(Some(stub_data))
            }
            Received::Fault { status, .. } => {
                self.done = true;
                Err(Error::Fault {
                    opnum: self.opnum,
                    status,
                })
            }
            other => {
                self.done = true;
                Err(Error::protocol(format!("unexpected {other:?} in a streaming call")))
            }
        }
    }

    /// The rest of the response, whole.
    pub async fn collect(mut self) -> Result<Vec<u8>> {
        let mut stub = Vec::new();
        while let Some(part) = self.next().await? {
            stub.extend_from_slice(&part);
        }
        Ok(stub)
    }
}

impl<T: Transport> Drop for StreamingResponse<'_, T> {
    fn drop(&mut self) {
        if !self.done {
            self.client.abandon(self.call_id);
        }
    }
}
