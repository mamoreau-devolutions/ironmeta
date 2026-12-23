//! A DCOM object resolver and object exporter ([MS-DCOM]) on the test server: activation
//! (`IRemoteSCMActivator::RemoteCreateInstance`), `IObjectExporter` (`ResolveOxid2`, the pings, `ServerAlive`),
//! `IRemUnknown` / `IRemUnknown2` (`RemQueryInterface`, `RemAddRef`, `RemRelease`) and ORPC calls on the objects
//! of registered classes.
//!
//! One [`Server`](crate::Server) serves both the resolver and the exporter: the activation names its own endpoint
//! ([`DcomServer::set_endpoint`]) as the exporter's binding. Objects live until their last reference is released,
//! or until their clients stop pinging ([MS-DCOM] 3.1.2.6, 3.1.1.6.2): a ping set not pinged for three ping periods
//! (6 minutes; [`DcomServer::set_ping_timeout`]) is dropped, and an object no ping set holds and not called in that
//! time is reclaimed, its interface pointers with it. Reclamation runs on the server's next DCOM call (a ping from
//! any client, say) or on [`DcomServer::collect_unpinged`].
//!
//! An object can return new objects, as `IWbemLevel1Login::NTLMLogin` returns an `IWbemServices`: it calls
//! [`DcomServer::export`] and writes the [`ObjRef`] as an `MInterfacePointer` out-parameter. Objects reach the
//! server through the [`Weak`] that [`DcomServer::new_cyclic`] hands to the code building the classes, and the
//! interfaces only exported objects implement are declared there too, so that clients can bind to them.
//!
//! [MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
#[cfg(not(feature = "tokio"))]
use std::time::Instant;

#[cfg(feature = "tokio")]
use tokio::time::Instant;

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::activation::{
    ActivatedInterface, ActivationRequest, ActivationResult, OPNUM_REMOTE_CREATE_INSTANCE,
    OPNUM_REMOTE_GET_CLASS_OBJECT,
};
use ironmsrpc_dcom::exporter::{
    ComplexPingRequest, ComplexPingResponse, OPNUM_COMPLEX_PING, OPNUM_RESOLVE_OXID2, OPNUM_SERVER_ALIVE,
    OPNUM_SIMPLE_PING, ResolveOxid2Request, ResolveOxid2Response,
};
use ironmsrpc_dcom::remunknown::{OPNUM_REM_ADD_REF, OPNUM_REM_QUERY_INTERFACE, OPNUM_REM_RELEASE};
use ironmsrpc_dcom::server::{
    RemQueryInterfaceRequest, activation_failure_stub, orpc_call, rem_add_ref_response_stub,
    rem_query_interface_response_stub, rem_refs_from_stub, rem_release_response_stub, simple_ping_set_id, status_stub,
    std_objref,
};
use ironmsrpc_dcom::{
    ComVersion, DualStringArray, IID_IUNKNOWN, IOBJECT_EXPORTER, IREM_UNKNOWN, IREM_UNKNOWN2, IREMOTE_SCM_ACTIVATOR,
    ObjRef, ObjRefKind, RemQiResult, StringBinding, hresult, tower_id,
};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::{SyntaxId, status};

use crate::service::{CallInfo, Service};

/// `REGDB_E_CLASSNOTREG`: the class is not registered.
pub const REGDB_E_CLASSNOTREG: u32 = 0x8004_0154;
/// `RPC_E_INVALID_OBJECT`: no object behind the IPID.
pub const RPC_E_INVALID_OBJECT: u32 = 0x8001_0114;
/// `E_NOTIMPL`.
pub const E_NOTIMPL: u32 = 0x8000_4001;
/// The public references each new interface pointer carries, as Windows gives them.
const PUBLIC_REFS: u32 = 5;
/// How long a ping set lives without a ping, and an object outside every ping set without a call: three ping
/// periods of 2 minutes ([MS-DCOM] 3.1.2.2).
pub const PING_TIMEOUT: Duration = Duration::from_secs(360);

/// A stub that does not decode, or a response that does not encode.
fn bad<E>(_: E) -> u32 {
    status::RPC_X_BAD_STUB_DATA
}

/// An object of a registered class.
pub trait ComObject: Send + Sync {
    /// Runs `opnum` of interface `iid`: `params` is positioned after the `ORPCTHIS`, `results` after the
    /// `ORPCTHAT`. An error is a fault status.
    fn call(
        &self,
        call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32>;
}

type Factory = Box<dyn Fn() -> Arc<dyn ComObject> + Send + Sync>;

/// A class clients may activate: its CLSID, the interfaces of its objects (`IUnknown` is implied) and how to
/// make one.
pub struct ComClass {
    clsid: Uuid,
    iids: Vec<Uuid>,
    create: Factory,
}

impl core::fmt::Debug for ComClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ComClass")
            .field("clsid", &self.clsid)
            .field("iids", &self.iids)
            .finish_non_exhaustive()
    }
}

impl ComClass {
    pub fn new(clsid: Uuid, iids: Vec<Uuid>, create: impl Fn() -> Arc<dyn ComObject> + Send + Sync + 'static) -> Self {
        Self {
            clsid,
            iids,
            create: Box::new(create),
        }
    }

    fn implements(&self, iid: Uuid) -> bool {
        iid == IID_IUNKNOWN || self.iids.contains(&iid)
    }
}

/// An interface pointer.
#[derive(Debug, Clone, Copy)]
struct InterfacePointer {
    oid: u64,
    iid: Uuid,
    refs: u32,
}

struct Object {
    /// The interfaces it implements, `IUnknown` implied.
    iids: Vec<Uuid>,
    object: Arc<dyn ComObject>,
    /// When it was created or last called.
    used: Instant,
}

impl Object {
    fn new(iids: Vec<Uuid>, object: Arc<dyn ComObject>) -> Self {
        Self {
            iids,
            object,
            used: Instant::now(),
        }
    }
}

/// A ping set: the OIDs a client keeps alive, and its last ping.
struct PingSet {
    oids: BTreeSet<u64>,
    pinged: Instant,
}

impl Object {
    fn implements(&self, iid: Uuid) -> bool {
        iid == IID_IUNKNOWN || self.iids.contains(&iid)
    }
}

/// What the server holds, and what tests look at.
#[derive(Default)]
struct State {
    objects: HashMap<u64, Object>,
    ipids: HashMap<Uuid, InterfacePointer>,
    sets: HashMap<u64, PingSet>,
    next_id: u64,
    stats: DcomStats,
    /// [`PING_TIMEOUT`] unless set.
    ping_timeout: Option<Duration>,
}

impl State {
    fn next(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// A new IPID: unique, and recognizable in a capture.
    fn new_ipid(&mut self, oid: u64, iid: Uuid) -> Uuid {
        let n = self.next();
        let ipid = Uuid::new(0x1D1D_0000, 0, 0, n.to_be_bytes());
        self.ipids.insert(
            ipid,
            InterfacePointer {
                oid,
                iid,
                refs: PUBLIC_REFS,
            },
        );
        ipid
    }

    /// Drops the objects no interface pointer refers to.
    fn collect(&mut self) {
        let live: BTreeSet<u64> = self.ipids.values().map(|p| p.oid).collect();
        let before = self.objects.len();
        self.objects.retain(|oid, _| live.contains(oid));
        self.stats.destroyed += before - self.objects.len();
    }

    /// Drops the ping sets not pinged within the time-out, then reclaims the objects no ping set holds that were not
    /// called within it either.
    fn collect_unpinged(&mut self, now: Instant) {
        let timeout = self.ping_timeout.unwrap_or(PING_TIMEOUT);
        let expired = |since: Instant| now.saturating_duration_since(since) >= timeout;
        self.sets.retain(|_, set| !expired(set.pinged));
        let held: BTreeSet<u64> = self.sets.values().flat_map(|set| set.oids.iter().copied()).collect();
        let reclaimed: BTreeSet<u64> = self
            .objects
            .iter()
            .filter(|(oid, object)| !held.contains(oid) && expired(object.used))
            .map(|(oid, _)| *oid)
            .collect();
        if reclaimed.is_empty() {
            return;
        }
        tracing::debug!(?reclaimed, "objects no client pings any more");
        self.objects.retain(|oid, _| !reclaimed.contains(oid));
        self.ipids.retain(|_, pointer| !reclaimed.contains(&pointer.oid));
        self.stats.reclaimed += reclaimed.len();
    }

    /// Marks the object of `oid` used now.
    fn touch(&mut self, oid: u64) {
        if let Some(object) = self.objects.get_mut(&oid) {
            object.used = Instant::now();
        }
    }
}

/// Counters of a [`DcomServer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DcomStats {
    pub activations: usize,
    /// Objects exported with [`DcomServer::export`].
    pub exports: usize,
    pub simple_pings: usize,
    pub complex_pings: usize,
    /// Objects whose last reference was released.
    pub destroyed: usize,
    /// Objects reclaimed because no client pinged them.
    pub reclaimed: usize,
}

/// The DCOM side of a test server: an object resolver and one object exporter.
pub struct DcomServer {
    classes: Vec<ComClass>,
    /// Interfaces of exported objects that no class lists.
    interfaces: Vec<Uuid>,
    oxid: u64,
    ipid_rem_unknown: Uuid,
    bindings: Mutex<DualStringArray>,
    state: Mutex<State>,
}

impl core::fmt::Debug for DcomServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DcomServer")
            .field("classes", &self.classes)
            .field("oxid", &self.oxid)
            .finish_non_exhaustive()
    }
}

impl DcomServer {
    pub fn new(classes: Vec<ComClass>) -> Arc<Self> {
        Self::with_interfaces(classes, Vec::new())
    }

    /// A server whose objects also export objects of the `interfaces` no class lists (the services of
    /// [`services`](Self::services) include them).
    pub fn with_interfaces(classes: Vec<ComClass>, interfaces: Vec<Uuid>) -> Arc<Self> {
        Self::new_cyclic(interfaces, |_| classes)
    }

    /// A server whose classes are built with a [`Weak`] reference to it, for objects that
    /// [`export`](Self::export) others: the factories capture it, and the objects they make upgrade it when called.
    pub fn new_cyclic(interfaces: Vec<Uuid>, classes: impl FnOnce(&Weak<Self>) -> Vec<ComClass>) -> Arc<Self> {
        Arc::new_cyclic(|server| Self {
            classes: classes(server),
            interfaces,
            oxid: 0x0E0E_0000_0000_0001,
            ipid_rem_unknown: Uuid::new(0x1D1D_0000, 0xFFFF, 0, [0; 8]),
            bindings: Mutex::new(DualStringArray::default()),
            state: Mutex::default(),
        })
    }

    /// Registers `object`, implementing `iids` (`IUnknown` implied), as a new object of this exporter and returns
    /// the standard OBJREF of its interface `iid`, with the public references Windows gives, to send as an
    /// `MInterfacePointer` (`MInterfacePointer::from_objref`). Clients then call, query and release it like an
    /// activated object. `E_NOINTERFACE` if `iid` is not among `iids`.
    ///
    /// Call it from [`ComObject::call`]: the server holds no lock while an object runs.
    pub fn export(&self, object: Arc<dyn ComObject>, iids: Vec<Uuid>, iid: Uuid) -> Result<ObjRef, u32> {
        let object = Object::new(iids, object);
        if !object.implements(iid) {
            return Err(hresult::E_NOINTERFACE);
        }
        let mut state = self.state();
        state.stats.exports += 1;
        let oid = state.next();
        state.objects.insert(oid, object);
        let ipid = state.new_ipid(oid, iid);
        drop(state);
        Ok(ObjRef {
            iid,
            kind: ObjRefKind::Standard {
                std: std_objref(self.oxid, oid, ipid, PUBLIC_REFS),
                resolver_address: DualStringArray::default(),
            },
        })
    }

    /// How long a ping set lives without a ping, and an object outside every ping set without a call, before it is
    /// reclaimed ([`PING_TIMEOUT`] by default).
    pub fn set_ping_timeout(&self, timeout: Duration) {
        self.state().ping_timeout = Some(timeout);
    }

    /// Reclaims now the objects whose clients stopped pinging (each DCOM call does it too).
    pub fn collect_unpinged(&self) {
        self.state().collect_unpinged(Instant::now());
    }

    /// The exporter's endpoint, as activation and `ResolveOxid2` return it: `host[port]` over TCP.
    pub fn set_endpoint(&self, host: &str, port: u16) {
        *self.bindings.lock().unwrap_or_else(PoisonError::into_inner) = DualStringArray {
            string_bindings: vec![StringBinding::new(tower_id::NCACN_IP_TCP, format!("{host}[{port}]"))],
            security_bindings: Vec::new(),
        };
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bindings(&self) -> DualStringArray {
        self.bindings.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn stats(&self) -> DcomStats {
        self.state().stats.clone()
    }

    /// The objects alive.
    pub fn live_objects(&self) -> usize {
        self.state().objects.len()
    }

    /// The OIDs in ping sets.
    pub fn pinged_oids(&self) -> BTreeSet<u64> {
        self.state()
            .sets
            .values()
            .flat_map(|set| set.oids.iter().copied())
            .collect()
    }

    /// The services to add to the server: the resolver's, `IRemUnknown` and `IRemUnknown2`, and one per
    /// interface of the registered classes and of the `interfaces` given at construction.
    pub fn services(self: &Arc<Self>) -> Vec<Arc<dyn Service>> {
        let mut services: Vec<Arc<dyn Service>> = vec![
            Arc::new(Part(Arc::clone(self), Role::Activator)),
            Arc::new(Part(Arc::clone(self), Role::Exporter)),
            Arc::new(Part(Arc::clone(self), Role::RemUnknown(IREM_UNKNOWN))),
            Arc::new(Part(Arc::clone(self), Role::RemUnknown(IREM_UNKNOWN2))),
        ];
        let iids: BTreeSet<Uuid> = self
            .classes
            .iter()
            .flat_map(|c| c.iids.iter().copied())
            .chain(self.interfaces.iter().copied())
            .collect();
        for iid in iids {
            services.push(Arc::new(Part(Arc::clone(self), Role::Object(iid))));
        }
        services
    }

    fn activate(&self, stub: &[u8], opnum: u16) -> Result<Vec<u8>, u32> {
        let encoded = |result: ironmsrpc_core::EncodeResult<Vec<u8>>| result.map_err(bad);
        if opnum == OPNUM_REMOTE_GET_CLASS_OBJECT {
            return encoded(activation_failure_stub(E_NOTIMPL));
        }
        let (_, request) = ActivationRequest::from_stub(stub, opnum).map_err(bad)?;
        let Some(class) = self.classes.iter().find(|c| c.clsid == request.clsid) else {
            return encoded(activation_failure_stub(REGDB_E_CLASSNOTREG));
        };
        // Before the state is locked: the class may use this server, to export another object for instance.
        let object = (class.create)();
        let mut state = self.state();
        state.stats.activations += 1;
        let oid = state.next();
        state.objects.insert(oid, Object::new(class.iids.clone(), object));
        let interfaces: Vec<ActivatedInterface> = request
            .iids
            .iter()
            .map(|&iid| {
                if class.implements(iid) {
                    let ipid = state.new_ipid(oid, iid);
                    ActivatedInterface {
                        iid,
                        hresult: hresult::S_OK,
                        objref: Some(ObjRef {
                            iid,
                            kind: ObjRefKind::Standard {
                                std: std_objref(self.oxid, oid, ipid, PUBLIC_REFS),
                                resolver_address: DualStringArray::default(),
                            },
                        }),
                    }
                } else {
                    ActivatedInterface {
                        iid,
                        hresult: hresult::E_NOINTERFACE,
                        objref: None,
                    }
                }
            })
            .collect();
        let any = interfaces.iter().any(|i| i.hresult == hresult::S_OK);
        if !any {
            state.objects.remove(&oid);
        }
        drop(state);
        let result = ActivationResult {
            oxid: self.oxid,
            oxid_bindings: self.bindings(),
            ipid_rem_unknown: self.ipid_rem_unknown,
            authn_hint: 1,
            server_version: ComVersion { major: 5, minor: 7 },
            interfaces,
        };
        encoded(result.to_response_stub(if any { hresult::S_OK } else { hresult::E_NOINTERFACE }))
    }

    fn exporter(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let syntax = call.syntax;
        match opnum {
            OPNUM_SIMPLE_PING => {
                let set_id = simple_ping_set_id(syntax, stub).map_err(bad)?;
                let mut state = self.state();
                state.stats.simple_pings += 1;
                let result = match state.sets.get_mut(&set_id) {
                    Some(set) => {
                        set.pinged = Instant::now();
                        0
                    }
                    // OR_INVALID_SET: unknown, or dropped after missed pings.
                    None => 1912,
                };
                drop(state);
                status_stub(syntax, result).map_err(bad)
            }
            OPNUM_COMPLEX_PING => {
                let request = ComplexPingRequest::from_stub(syntax, stub).map_err(bad)?;
                let mut state = self.state();
                state.stats.complex_pings += 1;
                let set_id = if request.set_id == 0 {
                    state.next()
                } else {
                    request.set_id
                };
                // A set dropped after missed pings is not revived: its OIDs may be gone.
                if request.set_id != 0 && !state.sets.contains_key(&set_id) {
                    drop(state);
                    let response = ComplexPingResponse {
                        set_id,
                        ping_backoff_factor: 0,
                        status: 1912,
                    };
                    return response.to_stub(syntax).map_err(bad);
                }
                // An unknown OID fails the ping of a set that exists; a new set leaves it out.
                let (known, unknown): (Vec<u64>, Vec<u64>) = request
                    .add_to_set
                    .iter()
                    .partition(|oid| state.objects.contains_key(oid));
                if request.set_id != 0 && !unknown.is_empty() {
                    if let Some(set) = state.sets.get_mut(&set_id) {
                        set.oids.extend(known);
                    }
                    drop(state);
                    let response = ComplexPingResponse {
                        set_id,
                        ping_backoff_factor: 0,
                        status: 1911,
                    };
                    return response.to_stub(syntax).map_err(bad);
                }
                let set = state.sets.entry(set_id).or_insert_with(|| PingSet {
                    oids: BTreeSet::new(),
                    pinged: Instant::now(),
                });
                set.pinged = Instant::now();
                set.oids.extend(known);
                for oid in &request.del_from_set {
                    set.oids.remove(oid);
                }
                drop(state);
                let response = ComplexPingResponse {
                    set_id,
                    ping_backoff_factor: 0,
                    status: 0,
                };
                response.to_stub(syntax).map_err(bad)
            }
            OPNUM_SERVER_ALIVE => status_stub(syntax, 0).map_err(bad),
            OPNUM_RESOLVE_OXID2 => {
                let request = ResolveOxid2Request::from_stub(syntax, stub).map_err(bad)?;
                let response = ResolveOxid2Response {
                    bindings: if request.oxid == self.oxid {
                        self.bindings()
                    } else {
                        DualStringArray::default()
                    },
                    ipid_rem_unknown: self.ipid_rem_unknown,
                    authn_hint: 1,
                    com_version: ComVersion { major: 5, minor: 7 },
                    // OR_INVALID_OXID.
                    status: if request.oxid == self.oxid { 0 } else { 1910 },
                };
                response.to_stub(syntax).map_err(bad)
            }
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }

    fn rem_unknown(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if call.object != Some(self.ipid_rem_unknown) {
            return Err(RPC_E_INVALID_OBJECT);
        }
        match opnum {
            OPNUM_REM_QUERY_INTERFACE => {
                let request = RemQueryInterfaceRequest::from_stub(stub).map_err(bad)?;
                let mut state = self.state();
                let Some(pointer) = state.ipids.get(&request.ipid).copied() else {
                    drop(state);
                    return rem_query_interface_response_stub(&[], RPC_E_INVALID_OBJECT).map_err(bad);
                };
                state.touch(pointer.oid);
                let iids = state.objects.get(&pointer.oid).map(|o| o.iids.clone());
                let implements = |iid| iid == IID_IUNKNOWN || iids.as_ref().is_some_and(|i| i.contains(&iid));
                let mut results = Vec::with_capacity(request.iids.len());
                for &iid in &request.iids {
                    if implements(iid) {
                        let ipid = state.new_ipid(pointer.oid, iid);
                        if let Some(p) = state.ipids.get_mut(&ipid) {
                            p.refs = request.refs;
                        }
                        results.push(RemQiResult {
                            hresult: hresult::S_OK,
                            std: std_objref(self.oxid, pointer.oid, ipid, request.refs),
                        });
                    } else {
                        results.push(RemQiResult {
                            hresult: hresult::E_NOINTERFACE,
                            std: std_objref(0, 0, Uuid::default(), 0),
                        });
                    }
                }
                drop(state);
                rem_query_interface_response_stub(&results, hresult::S_OK).map_err(bad)
            }
            OPNUM_REM_ADD_REF => {
                let (_, refs) = rem_refs_from_stub(stub).map_err(bad)?;
                let mut state = self.state();
                let results: Vec<u32> = refs
                    .iter()
                    .map(|r| match state.ipids.get_mut(&r.ipid) {
                        Some(p) => {
                            p.refs = p.refs.saturating_add(r.public_refs);
                            hresult::S_OK
                        }
                        None => RPC_E_INVALID_OBJECT,
                    })
                    .collect();
                drop(state);
                rem_add_ref_response_stub(&results, hresult::S_OK).map_err(bad)
            }
            OPNUM_REM_RELEASE => {
                let (_, refs) = rem_refs_from_stub(stub).map_err(bad)?;
                let mut state = self.state();
                let mut result = hresult::S_OK;
                for r in &refs {
                    match state.ipids.get_mut(&r.ipid) {
                        Some(p) => {
                            p.refs = p.refs.saturating_sub(r.public_refs);
                            if p.refs == 0 {
                                state.ipids.remove(&r.ipid);
                            }
                        }
                        None => result = RPC_E_INVALID_OBJECT,
                    }
                }
                state.collect();
                drop(state);
                rem_release_response_stub(result).map_err(bad)
            }
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }

    fn object_call(&self, call: &CallInfo<'_>, iid: Uuid, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let object = {
            let mut state = self.state();
            let pointer = call
                .object
                .and_then(|ipid| state.ipids.get(&ipid))
                .filter(|p| p.iid == iid)
                .copied()
                .ok_or(RPC_E_INVALID_OBJECT)?;
            let object = state.objects.get_mut(&pointer.oid).ok_or(RPC_E_INVALID_OBJECT)?;
            object.used = Instant::now();
            Arc::clone(&object.object)
        };
        orpc_call(stub, |_, params, results| {
            object.call(call, iid, opnum, params, results)
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum Role {
    Activator,
    Exporter,
    RemUnknown(SyntaxId),
    Object(Uuid),
}

/// One interface of the [`DcomServer`].
struct Part(Arc<DcomServer>, Role);

impl Service for Part {
    fn interface(&self) -> SyntaxId {
        match self.1 {
            Role::Activator => IREMOTE_SCM_ACTIVATOR,
            Role::Exporter => IOBJECT_EXPORTER,
            Role::RemUnknown(interface) => interface,
            Role::Object(iid) => SyntaxId::new(iid, 0, 0),
        }
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.0.state().collect_unpinged(Instant::now());
        match self.1 {
            Role::Activator if opnum == OPNUM_REMOTE_CREATE_INSTANCE || opnum == OPNUM_REMOTE_GET_CLASS_OBJECT => {
                self.0.activate(stub, opnum)
            }
            Role::Activator => Err(status::NCA_S_OP_RNG_ERROR),
            Role::Exporter => self.0.exporter(call, opnum, stub),
            Role::RemUnknown(_) => self.0.rem_unknown(call, opnum, stub),
            Role::Object(iid) => self.0.object_call(call, iid, opnum, stub),
        }
    }
}
