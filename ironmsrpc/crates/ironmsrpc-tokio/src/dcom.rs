//! A DCOM client: activation, ORPC calls on the object exporters, reference counting and pinging.
//!
//! [`DcomClient::activate`] creates an object through `IRemoteSCMActivator` on the object resolver (TCP 135),
//! then connects to the object exporter that the activation names, binding `IRemUnknown2` and the
//! requested interface. While objects are alive, a background task keeps them from being collected with
//! `ComplexPing` and `SimplePing` on the object resolver ([MS-DCOM] 3.2.6.2).

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::BTreeMap;
use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, Weak};
use std::time::Duration;

use ironmsrpc_connector::ndr::NdrSyntax;
use ironmsrpc_connector::{BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::activation::{
    ActivationRequest, ActivationResponse, ActivationResult, OPNUM_REMOTE_ACTIVATION, OPNUM_REMOTE_CREATE_INSTANCE,
    RemoteActivationResponse,
};
use ironmsrpc_dcom::exporter::{
    ComplexPingRequest, ComplexPingResponse, OPNUM_COMPLEX_PING, OPNUM_RESOLVE_OXID2, OPNUM_SIMPLE_PING,
    ResolveOxid2Request, ResolveOxid2Response, simple_ping_stub, status_from_stub,
};
use ironmsrpc_dcom::remunknown::{
    OPNUM_REM_QUERY_INTERFACE, OPNUM_REM_RELEASE, RemQueryInterfaceResponse, RemReleaseResponse,
    rem_query_interface_stub, rem_release_stub,
};
use ironmsrpc_dcom::{
    IACTIVATION, IOBJECT_EXPORTER, IREM_UNKNOWN2, IREMOTE_SCM_ACTIVATOR, OBJECT_RESOLVER_PORT, ObjRef, OrpcThis,
    RemInterfaceRef, StdObjRef, hresult,
};
use ironmsrpc_pdu::{AuthLevel, SyntaxId};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::client::{RpcClient, default_network_client, sspi_binder_with};
use crate::transport::{ByteStream, Connector, StreamTransport, TcpConnector};
use crate::{Error, Result};
use ironmsrpc_connector::sspi::network_client::NetworkClient;

/// `ComplexPing`'s answer when an OID added to a set that exists is unknown; a new set ignores those ([MS-DCOM]
/// 3.1.2.5.1.3).
const OR_INVALID_OID: u32 = 1911;
/// The resolver does not know the ping set, as after it restarted.
const OR_INVALID_SET: u32 = 1912;

/// How often the pinger pings by default: objects are collected after three missed periods of 120 s.
pub const PING_PERIOD: Duration = Duration::from_secs(120);

/// How long a ping may take at least, connection included: a period if that is longer. Then the next one takes another
/// connection.
const MIN_PING_TIMEOUT: Duration = Duration::from_secs(30);

/// A fresh causality ID for an `ORPCTHIS`.
pub fn new_cid() -> Uuid {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let state = RandomState::new();
    let mut bytes = [0; 16];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut hasher = state.build_hasher();
        hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.write_usize(i);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    // Version 4, RFC 4122 variant.
    bytes[7] = (bytes[7] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Uuid::from_le_bytes(bytes)
}

/// The `ORPCTHIS` of a new call.
pub fn orpc_this() -> OrpcThis {
    OrpcThis::new(new_cid())
}

/// A connection of the client. A type of its own, because rustc cannot prove that the futures of an
/// `RpcClient` over a bare `Box<dyn ByteStream>` are `Send`.
struct DcomStream(Box<dyn ByteStream>);

type DcomTransport = StreamTransport<DcomStream>;

impl AsyncRead for DcomStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for DcomStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct Settings {
    host: String,
    /// `None` for unauthenticated connections.
    credentials: Option<Credentials>,
    spn: String,
    auth_level: AuthLevel,
    network: Arc<dyn NetworkClient + Send + Sync>,
    /// The object resolver's port: 135, unless a test server listens elsewhere.
    resolver_port: u16,
    connector: Arc<dyn Connector>,
}

impl Settings {
    async fn connect(&self, port: u16, binder: Binder) -> Result<RpcClient<DcomTransport>> {
        let stream = self.connector.connect(&self.host, port).await?;
        RpcClient::bind(StreamTransport::new(DcomStream(stream)), binder).await
    }

    /// An NDR20 binder for `interfaces`: DCOM interfaces reject NDR64.
    fn binder(&self, interfaces: Vec<SyntaxId>) -> Result<Binder> {
        let config = BindConfig::new(interfaces)
            .with_ndr64(false)
            .with_auth_level(self.auth_level);
        match &self.credentials {
            Some(credentials) if self.auth_level != AuthLevel::NONE => {
                sspi_binder_with(config, credentials, &self.spn, Arc::clone(&self.network))
            }
            _ => Ok(Binder::new(config)?),
        }
    }
}

/// A DCOM client for one server. Cheap to clone.
#[derive(Clone)]
pub struct DcomClient {
    settings: Arc<Settings>,
    pinger: Arc<Pinger>,
    connections: Arc<Connections>,
}

/// The connections a client keeps, as a Windows client does: one to the object resolver for activations and OXID
/// resolutions (the pinger has its own), one per object exporter while one of its objects lives.
#[derive(Default)]
struct Connections {
    resolver: tokio::sync::Mutex<Option<RpcClient<DcomTransport>>>,
    exporters: StdMutex<BTreeMap<u64, Weak<Exporter>>>,
}

impl fmt::Debug for DcomClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DcomClient")
            .field("host", &self.settings.host)
            .finish_non_exhaustive()
    }
}

impl DcomClient {
    /// A client of `host`, authenticating as `credentials` to `host/<host>` at `PKT_PRIVACY`. The current user is that of
    /// the calling thread, for every connection.
    pub fn new(host: impl Into<String>, credentials: Credentials) -> Self {
        let host = host.into();
        Self::with_settings(Settings {
            spn: format!("host/{host}"),
            host,
            credentials: Some(credentials.with_current_logon()),
            auth_level: AuthLevel::PKT_PRIVACY,
            network: default_network_client(),
            resolver_port: OBJECT_RESOLVER_PORT,
            connector: Arc::new(TcpConnector),
        })
    }

    /// A client of `host` whose connections are not authenticated (`RPC_C_AUTHN_LEVEL_NONE`), for servers that
    /// allow it, such as a callback to a client's object sink when the client lowered its security. A client
    /// made with [`new`](Self::new) does the same at [`with_auth_level`](Self::with_auth_level)`(AuthLevel::NONE)`.
    pub fn unauthenticated(host: impl Into<String>) -> Self {
        let host = host.into();
        Self::with_settings(Settings {
            spn: format!("host/{host}"),
            host,
            credentials: None,
            auth_level: AuthLevel::NONE,
            network: default_network_client(),
            resolver_port: OBJECT_RESOLVER_PORT,
            connector: Arc::new(TcpConnector),
        })
    }

    fn with_settings(settings: Settings) -> Self {
        let settings = Arc::new(settings);
        Self {
            pinger: Arc::new(Pinger::new(Arc::clone(&settings), PING_PERIOD)),
            settings,
            connections: Arc::default(),
        }
    }

    fn rebuild(self, f: impl FnOnce(&mut Settings)) -> Self {
        let mut settings = Settings {
            host: self.settings.host.clone(),
            credentials: self.settings.credentials.clone(),
            spn: self.settings.spn.clone(),
            auth_level: self.settings.auth_level,
            network: Arc::clone(&self.settings.network),
            resolver_port: self.settings.resolver_port,
            connector: Arc::clone(&self.settings.connector),
        };
        f(&mut settings);
        let period = self.pinger.period;
        let mut client = Self::with_settings(settings);
        client.pinger = Arc::new(Pinger::new(Arc::clone(&client.settings), period));
        client
    }

    /// The service principal name for Kerberos (by default `host/<host>`). Call before activating.
    #[must_use]
    pub fn with_spn(self, spn: impl Into<String>) -> Self {
        let spn = spn.into();
        self.rebuild(|s| s.spn = spn)
    }

    /// The authentication level of every connection (by default `PKT_PRIVACY`; `NONE` binds without
    /// authentication). Call before activating.
    #[must_use]
    pub fn with_auth_level(self, level: AuthLevel) -> Self {
        self.rebuild(|s| s.auth_level = level)
    }

    /// The client that reaches the KDC (by default [`default_network_client`]), such as a
    /// [`KdcNetworkClient`](crate::kdc_proxy::KdcNetworkClient) with an extra trusted CA for a KDC proxy. Call
    /// before activating.
    #[must_use]
    pub fn with_network_client(self, network: Arc<dyn NetworkClient + Send + Sync>) -> Self {
        self.rebuild(|s| s.network = network)
    }

    /// The port of the object resolver (by default 135), for a server that is not on it, such as ironmsrpc-server's
    /// DCOM test server. The exporters' ports come from the bindings it returns. Call before activating.
    #[must_use]
    pub fn with_resolver_port(self, port: u16) -> Self {
        self.rebuild(|s| s.resolver_port = port)
    }

    /// What opens the connections to the object resolver and the object exporters (by default [`TcpConnector`]),
    /// such as a tunnel or, in tests, a server in memory. It gets the host given to this client, and the port of the
    /// resolver or the one that the server named for an exporter. Call before activating.
    #[must_use]
    pub fn with_connector(self, connector: Arc<dyn Connector>) -> Self {
        self.rebuild(|s| s.connector = connector)
    }

    /// How often to ping the objects (by default [`PING_PERIOD`]). Call before activating.
    #[must_use]
    pub fn with_ping_period(self, period: Duration) -> Self {
        let mut client = self.rebuild(|_| {});
        client.pinger = Arc::new(Pinger::new(Arc::clone(&client.settings), period));
        client
    }

    pub fn host(&self) -> &str {
        &self.settings.host
    }

    /// The number of pings that succeeded so far.
    pub fn pings(&self) -> u64 {
        self.pinger.successes.load(Ordering::Relaxed)
    }

    /// Activates `clsid` (`RemoteCreateInstance`) and returns its `iid` interface.
    pub async fn activate(&self, clsid: Uuid, iid: Uuid) -> Result<ComObject> {
        let result = self.create_instance(clsid, vec![iid]).await?;
        self.activated(result, iid).await
    }

    /// Activates `clsid` with `IActivation::RemoteActivation`, which servers older than COM 5.6 need, and
    /// returns its `iid` interface.
    pub async fn activate_legacy(&self, clsid: Uuid, iid: Uuid) -> Result<ComObject> {
        let result = self.remote_activation(clsid, vec![iid]).await?;
        self.activated(result, iid).await
    }

    async fn activated(&self, result: ActivationResult, iid: Uuid) -> Result<ComObject> {
        let objref = result.interface(&iid).ok_or_else(|| Error::Status {
            operation: "RemoteCreateInstance",
            status: result
                .interfaces
                .iter()
                .find(|i| i.iid == iid)
                .map_or(hresult::E_NOINTERFACE, |i| i.hresult),
        })?;
        let std = *objref
            .std()
            .ok_or_else(|| Error::protocol("the activation returned a non-standard OBJREF"))?;
        let port = result
            .oxid_bindings
            .tcp_binding()
            .and_then(|binding| binding.tcp_port())
            .ok_or_else(|| Error::protocol("the object exporter has no TCP binding"))?;

        let exporter = self
            .connect_exporter(port, result.oxid, result.ipid_rem_unknown, iid)
            .await?;
        Ok(self.object(exporter, iid, std))
    }

    /// The connection to exporter `oxid`, if one of its objects still holds it and it still works, with a
    /// presentation context for `iid`.
    async fn live_exporter(&self, oxid: u64, iid: Uuid) -> Option<Arc<Exporter>> {
        let exporter = self.exporters().get(&oxid).and_then(Weak::upgrade)?;
        exporter.ensure_context(iid).await;
        (!exporter.client.is_closed()).then_some(exporter)
    }

    fn exporters(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Weak<Exporter>>> {
        self.connections
            .exporters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of object exporter connections open, each shared by the live objects of one OXID.
    pub fn exporter_connections(&self) -> usize {
        self.exporters()
            .values()
            .filter(|exporter| exporter.strong_count() > 0)
            .count()
    }

    /// Calls `opnum` of `interface` on the kept object resolver connection: opened (bound to `interface`) if there
    /// is none, the interface added with an alter_context if it lacks it. A call that fails, or that its caller gives
    /// up, drops the connection, which the next call opens again.
    async fn resolver_call(
        &self,
        interface: SyntaxId,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> Result<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let mut resolver = self.connections.resolver.lock().await;
        // Kept again only after the call: its server may have stopped answering.
        let client = match resolver.take() {
            Some(client) if !client.is_closed() => client,
            // None, or one closed while it was idle: opened again, instead of failing this call.
            _ => {
                let binder = self.settings.binder(vec![interface])?;
                self.settings.connect(self.settings.resolver_port, binder).await?
            }
        };
        if client.context(&interface).is_err() {
            client.alter_context(interface, false).await?;
        }
        let syntax = client.context(&interface)?.syntax;
        let request = stub(syntax)?;
        let response = client.call(&interface, opnum, None, &request).await?;
        *resolver = Some(client);
        Ok((syntax, response))
    }

    /// Connects to an object exporter on `port`, binding `IRemUnknown2` and `iid`, unless a live object of `oxid`
    /// holds a connection to it already.
    async fn connect_exporter(&self, port: u16, oxid: u64, ipid_rem_unknown: Uuid, iid: Uuid) -> Result<Arc<Exporter>> {
        if let Some(exporter) = self.live_exporter(oxid, iid).await {
            return Ok(exporter);
        }
        // The bindings name the server by its own names: connect to the address the caller gave instead.
        let binder = self.settings.binder(vec![IREM_UNKNOWN2, SyntaxId::new(iid, 0, 0)])?;
        let client = self.settings.connect(port, binder).await?;
        if client.context(&SyntaxId::new(iid, 0, 0)).is_err() {
            tracing::debug!(%iid, "the object exporter rejected the interface");
        }
        let exporter = Arc::new(Exporter {
            client,
            oxid,
            ipid_rem_unknown,
        });
        let mut exporters = self.exporters();
        exporters.retain(|_, exporter| exporter.strong_count() > 0);
        exporters.insert(oxid, Arc::downgrade(&exporter));
        Ok(exporter)
    }

    fn object(&self, exporter: Arc<Exporter>, iid: Uuid, std: StdObjRef) -> ComObject {
        if std.is_pinged() {
            self.pinger.add(std.oid);
        }
        ComObject {
            dcom: self.clone(),
            exporter,
            iid,
            std,
            released: false,
        }
    }

    /// An object from a standard `OBJREF` that another call returned, on an exporter of this client's host:
    /// its OXID is resolved with `ResolveOxid2` on the object resolver. Objects of an exporter that is
    /// already connected are better unmarshaled with [`ComObject::unmarshal`], which shares the connection.
    pub async fn unmarshal(&self, objref: &ObjRef) -> Result<ComObject> {
        let std = *objref
            .std()
            .ok_or_else(|| Error::protocol("only standard OBJREFs can be unmarshaled"))?;
        if let Some(exporter) = self.live_exporter(std.oxid, objref.iid).await {
            return Ok(self.object(exporter, objref.iid, std));
        }
        let (syntax, stub) = self
            .resolver_call(IOBJECT_EXPORTER, OPNUM_RESOLVE_OXID2, |syntax| {
                Ok(ResolveOxid2Request::new(std.oxid).to_stub(syntax)?)
            })
            .await?;
        let resolved = ResolveOxid2Response::from_stub(syntax, &stub)?;
        if resolved.status != 0 {
            return Err(Error::Status {
                operation: "ResolveOxid2",
                status: resolved.status,
            });
        }
        let port = resolved
            .bindings
            .tcp_binding()
            .and_then(|binding| binding.tcp_port())
            .ok_or_else(|| Error::protocol("the object exporter has no TCP binding"))?;
        let exporter = self
            .connect_exporter(port, std.oxid, resolved.ipid_rem_unknown, objref.iid)
            .await?;
        Ok(self.object(exporter, objref.iid, std))
    }

    /// `IActivation::RemoteActivation` on the object resolver: the raw activation result.
    pub async fn remote_activation(&self, clsid: Uuid, iids: Vec<Uuid>) -> Result<ActivationResult> {
        let request = ActivationRequest::new(clsid, iids);
        let (_, stub) = self
            .resolver_call(IACTIVATION, OPNUM_REMOTE_ACTIVATION, |_| {
                Ok(request.to_remote_activation_stub(&orpc_this(), 0)?)
            })
            .await?;
        let response = RemoteActivationResponse::from_stub(&request.iids, &stub)?;
        if response.status != 0 {
            return Err(Error::Status {
                operation: "RemoteActivation",
                status: response.status,
            });
        }
        response.result.ok_or(Error::Status {
            operation: "RemoteActivation",
            status: response.hresult,
        })
    }

    /// `RemoteCreateInstance` on the object resolver: the raw activation result.
    pub async fn create_instance(&self, clsid: Uuid, iids: Vec<Uuid>) -> Result<ActivationResult> {
        let request = ActivationRequest::new(clsid, iids);
        let (_, stub) = self
            .resolver_call(IREMOTE_SCM_ACTIVATOR, OPNUM_REMOTE_CREATE_INSTANCE, |_| {
                Ok(request.to_stub(&orpc_this(), OPNUM_REMOTE_CREATE_INSTANCE)?)
            })
            .await?;
        ActivationResponse::from_stub(&stub)?
            .result()
            .map_err(|status| Error::Status {
                operation: "RemoteCreateInstance",
                status,
            })?
            .map_err(Error::from)
    }
}

/// A connection to an object exporter (one OXID).
struct Exporter {
    client: RpcClient<DcomTransport>,
    oxid: u64,
    ipid_rem_unknown: Uuid,
}

impl Exporter {
    /// Adds a presentation context for `iid` on the connection if it has none.
    async fn ensure_context(&self, iid: Uuid) {
        let interface = SyntaxId::new(iid, 0, 0);
        let client = &self.client;
        if client.context(&interface).is_err() {
            // IUnknown and the like need no context of their own: only their IPID matters.
            if let Err(error) = client.alter_context(interface, false).await {
                tracing::debug!(%iid, %error, "no presentation context for the interface");
            }
        }
    }
}

/// An interface pointer on a remote object. Release it with [`ComObject::release`]; dropping it leaves the
/// references to the server's garbage collection.
pub struct ComObject {
    dcom: DcomClient,
    exporter: Arc<Exporter>,
    iid: Uuid,
    std: StdObjRef,
    released: bool,
}

impl fmt::Debug for ComObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComObject")
            .field("iid", &self.iid)
            .field("ipid", &self.std.ipid)
            .field("oxid", &self.exporter.oxid)
            .finish_non_exhaustive()
    }
}

impl ComObject {
    pub fn iid(&self) -> Uuid {
        self.iid
    }

    pub fn ipid(&self) -> Uuid {
        self.std.ipid
    }

    pub fn oxid(&self) -> u64 {
        self.exporter.oxid
    }

    pub fn oid(&self) -> u64 {
        self.std.oid
    }

    pub fn std_objref(&self) -> &StdObjRef {
        &self.std
    }

    /// Calls `opnum` of the interface with a stub built by [`ironmsrpc_dcom::orpc_request`]; returns the
    /// response stub, to read with [`ironmsrpc_dcom::OrpcResponse::decode`].
    pub async fn call(&self, opnum: u16, stub: &[u8]) -> Result<Vec<u8>> {
        let interface = SyntaxId::new(self.iid, 0, 0);
        self.exporter
            .client
            .call(&interface, opnum, Some(self.std.ipid), stub)
            .await
    }

    /// `QueryInterface` through `RemQueryInterface`: another interface of the same object.
    pub async fn query_interface(&self, iid: Uuid) -> Result<ComObject> {
        let stub = rem_query_interface_stub(&orpc_this(), self.std.ipid, 1, &[iid])?;
        let stub = self
            .exporter
            .client
            .call(
                &IREM_UNKNOWN2,
                OPNUM_REM_QUERY_INTERFACE,
                Some(self.exporter.ipid_rem_unknown),
                &stub,
            )
            .await?;
        let response = RemQueryInterfaceResponse::from_stub(&stub)?;
        if !hresult::failed(response.hresult) {
            self.ensure_context(iid).await;
        }
        let result = response.results.first().copied().ok_or(Error::Status {
            operation: "RemQueryInterface",
            status: response.hresult,
        })?;
        if hresult::failed(response.hresult) || hresult::failed(result.hresult) {
            return Err(Error::Status {
                operation: "RemQueryInterface",
                status: if hresult::failed(result.hresult) {
                    result.hresult
                } else {
                    response.hresult
                },
            });
        }
        Ok(self.dcom.object(Arc::clone(&self.exporter), iid, result.std))
    }

    /// An object from a standard `OBJREF` that a call on this object returned (an interface pointer out
    /// parameter). On the same exporter (OXID) it shares this object's connection, adding a presentation
    /// context for its interface; otherwise it goes through [`DcomClient::unmarshal`].
    pub async fn unmarshal(&self, objref: &ObjRef) -> Result<ComObject> {
        let std = *objref
            .std()
            .ok_or_else(|| Error::protocol("only standard OBJREFs can be unmarshaled"))?;
        if std.oxid != self.exporter.oxid {
            return self.dcom.unmarshal(objref).await;
        }
        self.ensure_context(objref.iid).await;
        Ok(self.dcom.object(Arc::clone(&self.exporter), objref.iid, std))
    }

    /// Adds a presentation context for `iid` on the exporter connection if it has none.
    async fn ensure_context(&self, iid: Uuid) {
        self.exporter.ensure_context(iid).await;
    }

    fn stop_pinging(&self) {
        if self.std.is_pinged() {
            self.dcom.pinger.remove(self.std.oid);
        }
    }

    /// Releases the references (`RemRelease`) and stops pinging the object.
    pub async fn release(mut self) -> Result<()> {
        self.released = true;
        self.stop_pinging();
        let refs = [RemInterfaceRef {
            ipid: self.std.ipid,
            public_refs: self.std.public_refs,
            private_refs: 0,
        }];
        let stub = rem_release_stub(&orpc_this(), &refs)?;
        let stub = self
            .exporter
            .client
            .call(
                &IREM_UNKNOWN2,
                OPNUM_REM_RELEASE,
                Some(self.exporter.ipid_rem_unknown),
                &stub,
            )
            .await?;
        let response = RemReleaseResponse::from_stub(&stub)?;
        if hresult::failed(response.hresult) {
            return Err(Error::Status {
                operation: "RemRelease",
                status: response.hresult,
            });
        }
        Ok(())
    }
}

impl Drop for ComObject {
    fn drop(&mut self) {
        if !self.released {
            self.stop_pinging();
        }
    }
}

enum PingCommand {
    Add(u64),
    Remove(u64),
}

/// The ping set of a client: a task that pings the OIDs of its live objects on the object resolver.
struct Pinger {
    settings: Arc<Settings>,
    period: Duration,
    successes: Arc<AtomicU64>,
    /// Started on the first object, so that a client built outside a runtime works.
    sender: StdMutex<Option<mpsc::UnboundedSender<PingCommand>>>,
    task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Pinger {
    fn new(settings: Arc<Settings>, period: Duration) -> Self {
        Self {
            settings,
            period,
            successes: Arc::new(AtomicU64::new(0)),
            sender: StdMutex::new(None),
            task: StdMutex::new(None),
        }
    }

    fn send(&self, command: PingCommand) {
        let mut sender = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        if sender.is_none() {
            let (tx, rx) = mpsc::unbounded_channel();
            let state = PingState {
                settings: Arc::clone(&self.settings),
                successes: Arc::clone(&self.successes),
                client: None,
                set_id: 0,
                sequence: 0,
                oids: BTreeMap::new(),
                added: Vec::new(),
                removed: Vec::new(),
            };
            let task = tokio::spawn(state.run(rx, self.period));
            *self.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
            *sender = Some(tx);
        }
        if let Some(sender) = sender.as_ref() {
            // The task ends only when the pinger is dropped.
            let _ = sender.send(command);
        }
    }

    fn add(&self, oid: u64) {
        self.send(PingCommand::Add(oid));
    }

    fn remove(&self, oid: u64) {
        // Never start a task to remove.
        let started = self.sender.lock().map(|s| s.is_some()).unwrap_or(true);
        if started {
            self.send(PingCommand::Remove(oid));
        }
    }
}

impl Drop for Pinger {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut().ok().and_then(Option::take) {
            task.abort();
        }
    }
}

struct PingState {
    settings: Arc<Settings>,
    successes: Arc<AtomicU64>,
    client: Option<RpcClient<DcomTransport>>,
    set_id: u64,
    sequence: u16,
    /// The OIDs in the set with the number of live `ComObject`s on each, and the changes not sent yet.
    oids: BTreeMap<u64, usize>,
    added: Vec<u64>,
    removed: Vec<u64>,
}

impl PingState {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<PingCommand>, period: Duration) {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate: objects are pinged on the first period, not at once.
        interval.tick().await;
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(PingCommand::Add(oid)) => {
                        // An OID is in the set once, however many interfaces share it.
                        let count = self.oids.entry(oid).or_insert(0);
                        *count += 1;
                        if *count == 1 {
                            self.removed.retain(|&o| o != oid);
                            self.added.push(oid);
                        }
                    }
                    Some(PingCommand::Remove(oid)) => {
                        if let Some(count) = self.oids.get_mut(&oid) {
                            *count -= 1;
                            if *count == 0 {
                                self.oids.remove(&oid);
                                self.added.retain(|&o| o != oid);
                                self.removed.push(oid);
                            }
                        }
                    }
                    None => return,
                },
                _ = interval.tick() => {
                    let mut result = self.timely_ping(period).await;
                    if self.set_id != 0 && matches!(
                        result,
                        Err(Error::Status { status: OR_INVALID_OID | OR_INVALID_SET, .. })
                    ) {
                        // An object or the set is gone. A new set takes the others, without waiting for the next period.
                        self.restart_set();
                        result = self.timely_ping(period).await;
                    }
                    match result {
                        Ok(true) => {
                            self.successes.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(false) => {}
                        Err(error) => {
                            tracing::warn!(%error, "DCOM ping failed");
                            // Reconnect next time, and send the whole set again in a new ping set.
                            self.client = None;
                            self.restart_set();
                        }
                    }
                }
            }
        }
    }

    /// The next ping creates a new set, with every OID.
    fn restart_set(&mut self) {
        self.set_id = 0;
        self.added = self.oids.keys().copied().collect();
        self.removed.clear();
    }

    /// [`Self::ping`], which must not wait for ever for a server that does not answer: the objects would go without a ping.
    async fn timely_ping(&mut self, period: Duration) -> Result<bool> {
        tokio::time::timeout(period.max(MIN_PING_TIMEOUT), self.ping())
            .await
            .unwrap_or_else(|_| {
                Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the object resolver did not answer",
                )))
            })
    }

    /// Pings the set; returns `false` when there is nothing to ping.
    async fn ping(&mut self) -> Result<bool> {
        if self.oids.is_empty() && self.removed.is_empty() {
            return Ok(false);
        }
        let client = match &mut self.client {
            Some(client) => client,
            None => {
                let binder = self.settings.binder(vec![IOBJECT_EXPORTER])?;
                let client = self.settings.connect(self.settings.resolver_port, binder).await?;
                self.client.insert(client)
            }
        };
        let syntax = client.context(&IOBJECT_EXPORTER)?.syntax;
        if self.set_id == 0 || !self.added.is_empty() || !self.removed.is_empty() {
            self.sequence = self.sequence.wrapping_add(1);
            let request = ComplexPingRequest {
                set_id: self.set_id,
                sequence_num: self.sequence,
                add_to_set: self.added.clone(),
                del_from_set: self.removed.clone(),
            };
            let stub = client
                .call(&IOBJECT_EXPORTER, OPNUM_COMPLEX_PING, None, &request.to_stub(syntax)?)
                .await?;
            let response = ComplexPingResponse::from_stub(syntax, &stub)?;
            if response.status != 0 {
                return Err(Error::Status {
                    operation: "ComplexPing",
                    status: response.status,
                });
            }
            tracing::debug!(
                set_id = response.set_id,
                added = self.added.len(),
                removed = self.removed.len(),
                "ComplexPing"
            );
            self.set_id = response.set_id;
            self.added.clear();
            self.removed.clear();
        } else {
            let stub = client
                .call(
                    &IOBJECT_EXPORTER,
                    OPNUM_SIMPLE_PING,
                    None,
                    &simple_ping_stub(syntax, self.set_id)?,
                )
                .await?;
            let status = status_from_stub(syntax, &stub)?;
            if status != 0 {
                return Err(Error::Status {
                    operation: "SimplePing",
                    status,
                });
            }
            tracing::debug!(set_id = self.set_id, "SimplePing");
        }
        Ok(true)
    }
}
