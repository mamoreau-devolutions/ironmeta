//! A runtime-agnostic DCOM client ([MS-DCOM]): activation on the object resolver, ORPC calls on the object
//! exporters, `QueryInterface`, unmarshaling and release, over connections a [`Connect`] opens, such as JMUX
//! channels through Devolutions Gateway.
//!
//! Nothing runs in the background: the caller keeps objects alive by calling [`DcomClient::ping`] more often than
//! every 6 minutes (the server collects an object after three missed periods of 2 minutes). The first ping
//! creates the ping set with a `ComplexPing`, later ones send `SimplePing`, or a `ComplexPing` when objects were
//! added or released.
//!
//! [MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/

use core::fmt;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use futures_util::io::{AsyncRead, AsyncWrite};
use futures_util::lock::Mutex as AsyncMutex;
use ironmsrpc_connector::ndr::NdrSyntax;
use ironmsrpc_connector::{AsyncNetworkClient, Binder, ConnectorError, LocalBoxFuture};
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
use ironmsrpc_pdu::SyntaxId;

use crate::{AsyncRpcClient, Error, Result};

/// Opens connections to ports of the server: the object resolver (135) and the object exporters. The bindings
/// that activation returns name the server by its own names, which a browser may not reach; the connector
/// decides where a port is (the gateway's JMUX channel to `tcp://server:port`, for one).
pub trait Connect {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>>;
}

/// Makes the binder of a new association for `interfaces`: its authentication, its level. DCOM interfaces need
/// NDR20 (`BindConfig::with_ndr64(false)`).
pub type MakeBinder = Box<dyn Fn(Vec<SyntaxId>) -> core::result::Result<Binder, ConnectorError>>;

/// A fresh causality ID for an `ORPCTHIS`: a random version 4 UUID.
pub fn new_cid() -> Result<Uuid> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| Error::protocol(format!("no random source: {e}")))?;
    bytes[7] = (bytes[7] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Ok(Uuid::from_le_bytes(bytes))
}

/// The `ORPCTHIS` of a new call.
pub fn orpc_this() -> Result<OrpcThis> {
    Ok(OrpcThis::new(new_cid()?))
}

/// `ComplexPing`'s answer when an OID added to a set that exists is unknown; a new set ignores those ([MS-DCOM]
/// 3.1.2.5.1.3).
const OR_INVALID_OID: u32 = 1911;

/// The OIDs to ping, and what changed since the last ping.
#[derive(Default)]
struct PingSet {
    /// The OIDs, with the number of live objects of each.
    oids: BTreeMap<u64, usize>,
    added: Vec<u64>,
    removed: Vec<u64>,
    set_id: u64,
    sequence: u16,
}

impl PingSet {
    /// The next ping creates a new set, with every OID.
    fn restart(&mut self) {
        self.set_id = 0;
        self.added = self.oids.keys().copied().collect();
        self.removed.clear();
    }

    fn add(&mut self, oid: u64) {
        let count = self.oids.entry(oid).or_insert(0);
        *count += 1;
        if *count == 1 {
            self.removed.retain(|&o| o != oid);
            self.added.push(oid);
        }
    }

    fn remove(&mut self, oid: u64) {
        if let Some(count) = self.oids.get_mut(&oid) {
            *count -= 1;
            if *count == 0 {
                self.oids.remove(&oid);
                self.added.retain(|&o| o != oid);
                self.removed.push(oid);
            }
        }
    }
}

struct Inner<C: Connect> {
    connector: C,
    make_binder: MakeBinder,
    network: Option<Arc<dyn AsyncNetworkClient>>,
    pings: Mutex<PingSet>,
    /// The object resolver connection, kept for the pings, activations and OXID resolutions.
    resolver: AsyncMutex<Option<AsyncRpcClient<C::Stream>>>,
    /// The exporter connections by OXID, shared by the objects of each while one of them lives.
    exporters: Mutex<BTreeMap<u64, Weak<Exporter<C::Stream>>>>,
}

/// A DCOM client of one server. Cheap to clone.
pub struct DcomClient<C: Connect> {
    inner: Arc<Inner<C>>,
}

impl<C: Connect> Clone for DcomClient<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C: Connect> fmt::Debug for DcomClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DcomClient").finish_non_exhaustive()
    }
}

impl<C: Connect> DcomClient<C> {
    /// A client whose connections `connector` opens and `make_binder` binds; `network` reaches the KDC for
    /// Kerberos (through a KDC proxy in a browser).
    pub fn new(connector: C, make_binder: MakeBinder, network: Option<Arc<dyn AsyncNetworkClient>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                connector,
                make_binder,
                network,
                pings: Mutex::default(),
                resolver: AsyncMutex::new(None),
                exporters: Mutex::default(),
            }),
        }
    }

    async fn bind(&self, port: u16, interfaces: Vec<SyntaxId>) -> Result<AsyncRpcClient<C::Stream>> {
        let binder = (self.inner.make_binder)(interfaces)?;
        let stream = self.inner.connector.connect(port).await?;
        AsyncRpcClient::bind(stream, binder, self.inner.network.as_deref()).await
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
        let mut resolver = self.inner.resolver.lock().await;
        // Kept again only after the call: its server may have stopped answering.
        let mut client = resolver.take();
        let answer = self.resolver_call_on(&mut client, interface, opnum, stub).await?;
        *resolver = client;
        Ok(answer)
    }

    async fn resolver_call_on(
        &self,
        resolver: &mut Option<AsyncRpcClient<C::Stream>>,
        interface: SyntaxId,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> Result<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let client = self.resolver_for(resolver, interface).await?;
        let syntax = client.context(&interface)?.syntax;
        let request = stub(syntax)?;
        let response = client.call(&interface, opnum, None, &request).await?;
        Ok((syntax, response))
    }

    /// The kept object resolver connection, opened (bound to `interface`) if there is none, with `interface`
    /// added by an alter_context if it lacks it.
    async fn resolver_for<'r>(
        &self,
        resolver: &'r mut Option<AsyncRpcClient<C::Stream>>,
        interface: SyntaxId,
    ) -> Result<&'r mut AsyncRpcClient<C::Stream>> {
        // The server closes a connection that is idle: a call on it would fail.
        if resolver.as_mut().is_some_and(AsyncRpcClient::is_closed) {
            *resolver = None;
        }
        let client = match resolver {
            Some(client) => client,
            None => resolver.insert(self.bind(OBJECT_RESOLVER_PORT, vec![interface]).await?),
        };
        if client.context(&interface).is_err() {
            client.alter_context(interface, false).await?;
        }
        Ok(client)
    }

    /// Activates `clsid` (`RemoteCreateInstance`) and returns its `iid` interface.
    pub async fn activate(&self, clsid: Uuid, iid: Uuid) -> Result<ComObject<C>> {
        let result = self.create_instance(clsid, vec![iid]).await?;
        self.activated(result, iid).await
    }

    /// Activates `clsid` with `IActivation::RemoteActivation`, for servers older than COM 5.6.
    pub async fn activate_legacy(&self, clsid: Uuid, iid: Uuid) -> Result<ComObject<C>> {
        let result = self.remote_activation(clsid, vec![iid]).await?;
        self.activated(result, iid).await
    }

    /// `RemoteCreateInstance` on the object resolver: the raw activation result.
    pub async fn create_instance(&self, clsid: Uuid, iids: Vec<Uuid>) -> Result<ActivationResult> {
        let request = ActivationRequest::new(clsid, iids);
        let (_, stub) = self
            .resolver_call(IREMOTE_SCM_ACTIVATOR, OPNUM_REMOTE_CREATE_INSTANCE, |_| {
                Ok(request.to_stub(&orpc_this()?, OPNUM_REMOTE_CREATE_INSTANCE)?)
            })
            .await?;
        let result = ActivationResponse::from_stub(&stub)?
            .result()
            .map_err(|status| Error::Status {
                operation: "RemoteCreateInstance",
                status,
            })??;
        Ok(result)
    }

    /// `IActivation::RemoteActivation` on the object resolver: the raw activation result.
    pub async fn remote_activation(&self, clsid: Uuid, iids: Vec<Uuid>) -> Result<ActivationResult> {
        let request = ActivationRequest::new(clsid, iids);
        let (_, stub) = self
            .resolver_call(IACTIVATION, OPNUM_REMOTE_ACTIVATION, |_| {
                Ok(request.to_remote_activation_stub(&orpc_this()?, 0)?)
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

    async fn activated(&self, result: ActivationResult, iid: Uuid) -> Result<ComObject<C>> {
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

    async fn connect_exporter(
        &self,
        port: u16,
        oxid: u64,
        ipid_rem_unknown: Uuid,
        iid: Uuid,
    ) -> Result<Arc<Exporter<C::Stream>>> {
        if let Some(exporter) = self.live_exporter(oxid, iid).await {
            return Ok(exporter);
        }
        let client = self.bind(port, vec![IREM_UNKNOWN2, SyntaxId::new(iid, 0, 0)]).await?;
        if client.context(&SyntaxId::new(iid, 0, 0)).is_err() {
            tracing::debug!(%iid, "the object exporter rejected the interface");
        }
        let exporter = Arc::new(Exporter {
            client: AsyncMutex::new(client),
            failed: AtomicBool::new(false),
            oxid,
            ipid_rem_unknown,
        });
        let mut exporters = self.exporters();
        exporters.retain(|_, exporter| exporter.strong_count() > 0);
        exporters.insert(oxid, Arc::downgrade(&exporter));
        Ok(exporter)
    }

    /// The connection to exporter `oxid`, if one of its objects still holds it and it did not fail, with a
    /// presentation context for `iid`.
    async fn live_exporter(&self, oxid: u64, iid: Uuid) -> Option<Arc<Exporter<C::Stream>>> {
        let exporter = self.exporters().get(&oxid).and_then(Weak::upgrade)?;
        exporter.ensure_context(iid).await;
        (!exporter.failed.load(Ordering::Relaxed)).then_some(exporter)
    }

    fn exporters(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Weak<Exporter<C::Stream>>>> {
        self.inner.exporters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of object exporter connections open, each shared by the live objects of one OXID.
    pub fn exporter_connections(&self) -> usize {
        self.exporters()
            .values()
            .filter(|exporter| exporter.strong_count() > 0)
            .count()
    }

    fn object(&self, exporter: Arc<Exporter<C::Stream>>, iid: Uuid, std: StdObjRef) -> ComObject<C> {
        if std.is_pinged() {
            self.pings().add(std.oid);
        }
        ComObject {
            dcom: self.clone(),
            exporter,
            iid,
            std,
            released: false,
        }
    }

    fn pings(&self) -> std::sync::MutexGuard<'_, PingSet> {
        self.inner.pings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An object from a standard `OBJREF`, on an exporter of this server: its OXID is resolved with
    /// `ResolveOxid2`. Objects of an exporter already connected are better unmarshaled with
    /// [`ComObject::unmarshal`], which shares the connection.
    pub async fn unmarshal(&self, objref: &ObjRef) -> Result<ComObject<C>> {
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

    /// The number of objects being kept alive.
    pub fn live_oids(&self) -> usize {
        self.pings().oids.len()
    }

    /// Pings the live objects on the object resolver; returns `false` when there was nothing to ping. On a
    /// failure the next ping reconnects and creates a new set.
    pub async fn ping(&self) -> Result<bool> {
        let mut resolver = self.inner.resolver.lock().await;
        // Kept again only after the ping, as in `resolver_call`.
        let mut client = resolver.take();
        let mut result = self.ping_on(&mut client).await;
        if matches!(
            result,
            Err(Error::Status {
                status: OR_INVALID_OID,
                ..
            })
        ) && self.pings().set_id != 0
        {
            // An object is gone. A new set takes the others, without waiting for the next ping.
            self.pings().restart();
            result = self.ping_on(&mut client).await;
        }
        match result {
            Ok(_) => *resolver = client,
            Err(_) => self.pings().restart(),
        }
        result
    }

    async fn ping_on(&self, resolver: &mut Option<AsyncRpcClient<C::Stream>>) -> Result<bool> {
        let (set_id, sequence, added, removed) = {
            let mut pings = self.pings();
            if pings.oids.is_empty() && pings.removed.is_empty() {
                return Ok(false);
            }
            let complex = pings.set_id == 0 || !pings.added.is_empty() || !pings.removed.is_empty();
            if complex {
                pings.sequence = pings.sequence.wrapping_add(1);
            }
            let changes = complex.then(|| (pings.added.clone(), pings.removed.clone()));
            (
                pings.set_id,
                pings.sequence,
                changes.as_ref().map(|c| c.0.clone()),
                changes.map(|c| c.1),
            )
        };
        let client = self.resolver_for(resolver, IOBJECT_EXPORTER).await?;
        let syntax = client.context(&IOBJECT_EXPORTER)?.syntax;
        match (added, removed) {
            (Some(added), Some(removed)) => {
                let request = ComplexPingRequest {
                    set_id,
                    sequence_num: sequence,
                    add_to_set: added.clone(),
                    del_from_set: removed.clone(),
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
                tracing::debug!(set_id = response.set_id, "ComplexPing");
                let mut pings = self.pings();
                pings.set_id = response.set_id;
                // What changed while the ping was out stays for the next one.
                pings.added.retain(|oid| !added.contains(oid));
                pings.removed.retain(|oid| !removed.contains(oid));
            }
            _ => {
                let stub = client
                    .call(
                        &IOBJECT_EXPORTER,
                        OPNUM_SIMPLE_PING,
                        None,
                        &simple_ping_stub(syntax, set_id)?,
                    )
                    .await?;
                let status = status_from_stub(syntax, &stub)?;
                if status != 0 {
                    return Err(Error::Status {
                        operation: "SimplePing",
                        status,
                    });
                }
                tracing::debug!(set_id, "SimplePing");
            }
        }
        Ok(true)
    }
}

/// A connection to an object exporter (one OXID), shared by its objects; one call at a time.
struct Exporter<S> {
    client: AsyncMutex<AsyncRpcClient<S>>,
    /// The connection failed: its objects are lost, and the next ones take another.
    failed: AtomicBool,
    oxid: u64,
    ipid_rem_unknown: Uuid,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Exporter<S> {
    /// Takes note of an error that ends the connection, rather than the call alone.
    fn note(&self, error: &Error) {
        if matches!(
            error,
            Error::Io(_) | Error::Closed | Error::Connector(_) | Error::Protocol(_)
        ) {
            self.failed.store(true, Ordering::Relaxed);
        }
    }

    async fn call(&self, interface: &SyntaxId, opnum: u16, ipid: Uuid, stub: &[u8]) -> Result<Vec<u8>> {
        let mut client = self.client.lock().await;
        client
            .call(interface, opnum, Some(ipid), stub)
            .await
            .inspect_err(|error| self.note(error))
    }

    /// Adds a presentation context for `iid` on the connection if it has none.
    async fn ensure_context(&self, iid: Uuid) {
        let interface = SyntaxId::new(iid, 0, 0);
        let mut client = self.client.lock().await;
        if client.is_closed() {
            self.failed.store(true, Ordering::Relaxed);
            return;
        }
        if client.context(&interface).is_err() {
            // IUnknown and the like need no context of their own: only their IPID matters.
            if let Err(error) = client.alter_context(interface, false).await {
                self.note(&error);
                tracing::debug!(%iid, %error, "no presentation context for the interface");
            }
        }
    }
}

/// An interface pointer on a remote object. Release it with [`ComObject::release`]; dropping it only stops
/// pinging it, leaving its references to the server's garbage collection.
pub struct ComObject<C: Connect> {
    dcom: DcomClient<C>,
    exporter: Arc<Exporter<C::Stream>>,
    iid: Uuid,
    std: StdObjRef,
    released: bool,
}

impl<C: Connect> fmt::Debug for ComObject<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComObject")
            .field("iid", &self.iid)
            .field("ipid", &self.std.ipid)
            .field("oxid", &self.exporter.oxid)
            .finish_non_exhaustive()
    }
}

impl<C: Connect> ComObject<C> {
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
        self.exporter.call(&interface, opnum, self.std.ipid, stub).await
    }

    /// `QueryInterface` through `RemQueryInterface`: another interface of the same object.
    pub async fn query_interface(&self, iid: Uuid) -> Result<ComObject<C>> {
        let stub = rem_query_interface_stub(&orpc_this()?, self.std.ipid, 1, &[iid])?;
        let stub = self
            .exporter
            .call(
                &IREM_UNKNOWN2,
                OPNUM_REM_QUERY_INTERFACE,
                self.exporter.ipid_rem_unknown,
                &stub,
            )
            .await?;
        let response = RemQueryInterfaceResponse::from_stub(&stub)?;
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
        self.ensure_context(iid).await;
        Ok(self.dcom.object(Arc::clone(&self.exporter), iid, result.std))
    }

    /// An object from a standard `OBJREF` that a call on this object returned. On the same exporter it shares
    /// this object's connection; otherwise it goes through [`DcomClient::unmarshal`].
    pub async fn unmarshal(&self, objref: &ObjRef) -> Result<ComObject<C>> {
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
            self.dcom.pings().remove(self.std.oid);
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
        let stub = rem_release_stub(&orpc_this()?, &refs)?;
        let stub = self
            .exporter
            .call(&IREM_UNKNOWN2, OPNUM_REM_RELEASE, self.exporter.ipid_rem_unknown, &stub)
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

impl<C: Connect> Drop for ComObject<C> {
    fn drop(&mut self) {
        if !self.released {
            self.stop_pinging();
        }
    }
}

/// Opens each port as a channel of a JMUX connection to `host`.
#[derive(Debug, Clone)]
pub struct JmuxConnect {
    pub jmux: crate::jmux::Jmux,
    pub host: String,
}

impl Connect for JmuxConnect {
    type Stream = crate::jmux::JmuxChannel;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move { self.jmux.open(&format!("tcp://{}:{port}", self.host)).await })
    }
}
