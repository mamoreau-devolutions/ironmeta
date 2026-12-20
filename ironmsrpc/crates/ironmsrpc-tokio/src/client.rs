//! A bound association on a transport.

use core::fmt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};

use ironmsrpc_connector::sspi::network_client::NetworkClient;
use ironmsrpc_connector::{
    Association, BindConfig, BindStep, Binder, Credentials, PresentationContext, Received, SspiProvider,
};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecode, NdrEncode};
use ironmsrpc_pdu::SyntaxId;

use tokio::sync::{Mutex, oneshot};

use crate::transport::{TcpTransport, Transport, TransportReader, TransportWriter};
use crate::{Error, Result};

/// A binder that authenticates with sspi-rs, to `spn` (`host/server.example.com` for most servers).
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
    let provider = SspiProvider::new(credentials, spn, network)?;
    Ok(Binder::with_security(config, Box::new(provider))?)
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
/// response to its call by call ID, and the requests' fragments are written one call at a time.
pub struct RpcClient<T: Transport> {
    shared: Arc<Shared>,
    writer: Mutex<Option<T::Writer>>,
    /// One alter_context at a time.
    altering: Mutex<()>,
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
}

#[derive(Default)]
struct Waiters {
    calls: HashMap<u32, Waiter>,
    alter: Option<(u32, Waiter)>,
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
    fn dispatch(&self, call_id: u32, received: Received) {
        let mut waiters = lock(&self.waiters);
        if let Some(waiter) = waiters.calls.remove(&call_id) {
            let _ = waiter.send(Ok(received));
        } else if waiters.alter.as_ref().is_some_and(|(id, _)| *id == call_id)
            && let Some((_, waiter)) = waiters.alter.take()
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
        if let Some((_, waiter)) = waiters.alter.take() {
            let _ = waiter.send(Err(failure.error()));
        }
        waiters.failure.get_or_insert(failure);
    }

    /// Registers a waiter for `call_id`, unless the connection failed.
    fn wait(&self, call_id: u32, alter: bool) -> Result<oneshot::Receiver<Result<Received>>> {
        let mut waiters = lock(&self.waiters);
        if let Some(failure) = &waiters.failure {
            return Err(failure.error());
        }
        let (tx, rx) = oneshot::channel();
        if alter {
            waiters.alter = Some((call_id, tx));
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
            Ok(received @ Received::Response { call_id, .. }) => shared.dispatch(call_id, received),
            Ok(Received::Fault { call_id: 0, status }) => {
                break Failure::Other(format!("fault 0x{status:08X} on the connection"));
            }
            Ok(received @ Received::Fault { call_id, .. }) => shared.dispatch(call_id, received),
            Ok(received @ Received::ContextsAltered(_)) => {
                let alter = lock(&shared.waiters).alter.take();
                match alter {
                    Some((_, waiter)) => {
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
        });
        let reader = tokio::spawn(read_loop(reader, Arc::clone(&shared)));
        Ok(Self {
            shared,
            writer: Mutex::new(Some(writer)),
            altering: Mutex::new(()),
            reader: Some(reader),
        })
    }

    /// The association, locked: do not hold it across an `.await`.
    pub fn association(&self) -> MutexGuard<'_, Association> {
        lock(&self.shared.association)
    }

    /// The presentation context of `interface`.
    pub fn context(&self, interface: &SyntaxId) -> Result<PresentationContext> {
        self.association()
            .context(interface)
            .copied()
            .ok_or(Error::InterfaceNotBound)
    }

    /// Sends PDUs built under the writer's lock, so that they go out in the order they were protected.
    async fn send_with<R>(&self, build: impl FnOnce(&Shared) -> Result<(Vec<Vec<u8>>, R)>) -> Result<R> {
        let mut writer = self.writer.lock().await;
        let writer = writer.as_mut().ok_or(Error::Closed)?;
        let (pdus, result) = build(&self.shared)?;
        for pdu in &pdus {
            if let Err(error) = writer.send(pdu).await {
                self.shared.fail(Failure::Other(error.to_string()));
                return Err(error);
            }
        }
        Ok(result)
    }

    /// Adds `interface` to the association; fails with [`Error::InterfaceNotBound`] if the server rejects it.
    pub async fn alter_context(&self, interface: SyntaxId, ndr64: bool) -> Result<PresentationContext> {
        let _altering = self.altering.lock().await;
        let answer = self
            .send_with(|shared| {
                let pdu = lock(&shared.association).alter_context(interface, ndr64)?;
                let answer = shared.wait(call_id_of(&pdu), true)?;
                Ok((vec![pdu], answer))
            })
            .await?;
        match answer.await.map_err(|_| Error::Closed)?? {
            Received::ContextsAltered(added) => added.into_iter().next().ok_or(Error::InterfaceNotBound),
            Received::Fault { status, .. } => Err(Error::Fault { opnum: 0, status }),
            other => Err(Error::protocol(format!("unexpected {other:?} during alter_context"))),
        }
    }

    /// Calls `opnum` of `interface` with a marshaled stub, on `object` (an IPID for DCOM); returns the response
    /// stub.
    pub async fn call(&self, interface: &SyntaxId, opnum: u16, object: Option<Uuid>, stub: &[u8]) -> Result<Vec<u8>> {
        let context = self.context(interface)?;
        let answer = self
            .send_with(|shared| {
                let call = lock(&shared.association).request(context.context_id, opnum, object, stub)?;
                let answer = shared.wait(call.call_id, false)?;
                Ok((call.fragments, answer))
            })
            .await?;
        match answer.await.map_err(|_| Error::Closed)?? {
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
        let syntax = self.context(interface)?.syntax;
        let stub = ironmsrpc_ndr::encode(syntax, request)?;
        let response = self.call(interface, opnum, None, &stub).await?;
        Ok(ironmsrpc_ndr::decode(syntax, &response)?)
    }

    /// Stops reading and closes the transport (for a named pipe, the SMB handle).
    pub async fn close(mut self) -> Result<()> {
        let writer = self.writer.lock().await.take();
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
    }
}
