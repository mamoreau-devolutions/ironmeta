//! WMI over DCOM ([MS-WMI]) on the test server, over the same [`Repository`] as the WinRM side: the
//! `WbemLevel1Login` class, and the objects its login returns.
//!
//! - `IWbemLevel1Login::NTLMLogin` to a namespace that holds instances or classes (`//./root/cimv2`);
//! - `IWbemServices`: `OpenNamespace` (a child namespace), `GetObject` (an instance by path, or a class),
//!   `ExecQuery` (the WQL of the WinRM side, `ASSOCIATORS OF` / `REFERENCES OF`, and `__NAMESPACE`),
//!   `CreateInstanceEnum`, `CreateClassEnum`, `ExecMethod` (the repository's method handlers), `PutInstance`
//!   (with `WBEM_FLAG_CREATE_ONLY` / `WBEM_FLAG_UPDATE_ONLY`), `DeleteInstance`, `PutClass` (stored as
//!   CIM-XML), `DeleteClass` (with subclasses and instances), and `ExecNotificationQuery` (the events of
//!   [`Repository::raise_event`]); `WBEM_FLAG_RETURN_IMMEDIATELY` returns an `IWbemCallResult`;
//! - `IEnumWbemClassObject`: `Next`, which answers at once (`WBEM_S_TIMEDOUT` for an event enumerator with no
//!   event), `Skip`, and `Reset` and `Clone` unless the enumeration is forward-only; `NextAsync` is not
//!   supported;
//! - `IWbemFetchSmartEnum` on every enumerator, whose `IWbemWCOSmartEnum` pages the same results as
//!   ObjectArrays, each class sent once;
//! - `IWbemRefreshingServices` on every `IWbemServices`: `AddObjectToRefresher`,
//!   `AddObjectToRefresherByTemplate`, `AddEnumToRefresher` (deep), `GetRemoteRefresher` and
//!   `ReconnectRemoteRefresher`; `RemoveObjectFromRefresher` answers `WBEM_E_NOT_AVAILABLE` as Windows. The
//!   classes the repository defines are refreshed by an `IWbemRemoteRefresher` (`RemoteRefresh`,
//!   `StopRefreshing`), one per refresher id; the others are `WBEM_REFRESH_TYPE_NON_HIPERF`.
//!
//! Objects are typed by the CIM-XML classes of the repository ([`Repository::add_class`]): property types, keys
//! and method signatures. Without a class, properties are strings (date-times and references keep their type)
//! and the class is made from the instance.
//!
//! [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, ObjRefKind};
use ironmsrpc_ndr::{ConformantVaryingArray, NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::status;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer, DcomStats};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, SspiAuthenticator};
use ironmsrpc_tokio::{ByteStream, Connecting, Connector};
use ironwmi_pdu::{
    Bstr, CLSID_WBEM_BACKUP_RESTORE, CLSID_WBEM_LEVEL1_LOGIN, IID_IENUM_WBEM_CLASS_OBJECT, IID_IWBEM_BACKUP_RESTORE,
    IID_IWBEM_BACKUP_RESTORE_EX, IID_IWBEM_CALL_RESULT, IID_IWBEM_FETCH_SMART_ENUM, IID_IWBEM_LEVEL1_LOGIN,
    IID_IWBEM_LOGIN_CLIENT_ID, IID_IWBEM_LOGIN_HELPER, IID_IWBEM_REFRESHING_SERVICES, IID_IWBEM_REMOTE_REFRESHER,
    IID_IWBEM_SERVICES, IID_IWBEM_WCO_SMART_ENUM, ObjectArrayEncoder, RECONNECT_TYPE_ENUM, ReconnectInfo,
    ReconnectResult, RefreshInfo, RefreshedObject, RefresherId, RemoteRefreshResponse, SERVER_REFRESHER_VERSION,
    WbemStatus, class_object_from_interface, class_object_interface, flags,
};
use ironwmi_wmio::{
    CimBaseType, CimType, CimValue, ClassAndMethods, ClassPart, ClassType, Decoration, Encoding, EncodingUnit,
    InstanceType, Method, MethodFlags, ObjectBlock, Property, Qualifier, QualifierFlavor,
};
use ironwmi_wsman::{ClassSchema, Instance, PropertySchema, Value};
use tokio::task::JoinHandle;

use crate::repository::{NAMESPACE_CLASS, Repository, normalize};
use crate::{ServerConfig, responder, wql};

/// The server name of the objects' decoration (`__SERVER`).
const SERVER_NAME: &str = "IRONWMI";

/// `IWbemServices` operations.
mod opnum {
    pub(super) const OPEN_NAMESPACE: u16 = 3;
    pub(super) const GET_OBJECT: u16 = 6;
    pub(super) const PUT_CLASS: u16 = 8;
    pub(super) const DELETE_CLASS: u16 = 10;
    pub(super) const CREATE_CLASS_ENUM: u16 = 12;
    pub(super) const PUT_INSTANCE: u16 = 14;
    pub(super) const DELETE_INSTANCE: u16 = 16;
    pub(super) const CREATE_INSTANCE_ENUM: u16 = 18;
    pub(super) const EXEC_QUERY: u16 = 20;
    pub(super) const EXEC_NOTIFICATION_QUERY: u16 = 22;
    pub(super) const EXEC_METHOD: u16 = 24;
    pub(super) const QUERY_OBJECT_SINK: u16 = 5;
}

fn bad<E>(_: E) -> u32 {
    status::RPC_X_BAD_STUB_DATA
}

/// A WMI test server over DCOM: an RPC server on `127.0.0.1` serving the object resolver and the WMI objects,
/// NTLM with the accounts of a [`ServerConfig`]. Clients reach the resolver on [`WmiDcomServer::address`]'s
/// port instead of 135.
pub struct WmiDcomServer {
    address: SocketAddr,
    server: Server,
    dcom: Arc<DcomServer>,
    repository: Arc<Mutex<Repository>>,
    admin: Arc<Mutex<Admin>>,
    task: JoinHandle<()>,
}

impl core::fmt::Debug for WmiDcomServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WmiDcomServer")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl WmiDcomServer {
    /// Listens on a free port of `127.0.0.1`.
    pub async fn start(config: ServerConfig, repository: Repository) -> std::io::Result<Self> {
        Self::start_shared(config, Arc::new(Mutex::new(repository))).await
    }

    /// As [`WmiDcomServer::start`], over a repository shared with the caller (or with a [`crate::WinRmServer`]).
    pub async fn start_shared(config: ServerConfig, repository: Arc<Mutex<Repository>>) -> std::io::Result<Self> {
        let admin = Arc::<Mutex<Admin>>::default();
        let dcom = dcom_server(Arc::clone(&repository), Arc::clone(&admin));
        let users = config
            .users
            .iter()
            .map(|u| ironmsrpc_server::User::new(u.username.clone(), config.domain.clone(), u.password.clone()))
            .collect();
        let authenticator = SspiAuthenticator::new(config.computer_name.clone(), users);
        let connection = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
        let server = Server::new(ironmsrpc_server::Services::new(dcom.services()), connection);
        let (address, task) = server.clone().spawn_local().await?;
        dcom.set_endpoint("127.0.0.1", address.port());
        Ok(Self {
            address,
            server,
            dcom,
            repository,
            admin,
            task,
        })
    }

    /// The address of the resolver and of the object exporter.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Connects clients to this server in memory, whatever the host and the port, with
    /// [`DcomClient::with_connector`](ironmsrpc_tokio::dcom::DcomClient::with_connector).
    pub fn connector(&self) -> Arc<dyn Connector> {
        Arc::new(InMemory(self.server.clone()))
    }

    /// A connection to this server in memory, as one to any of its ports.
    pub fn connect_in_memory(&self) -> tokio::io::DuplexStream {
        self.server.connect_in_memory().into_inner()
    }

    /// The repository, to change while clients are connected (add instances, raise events).
    pub fn repository(&self) -> Arc<Mutex<Repository>> {
        Arc::clone(&self.repository)
    }

    /// The counters of the DCOM side (activations, exports, pings).
    pub fn stats(&self) -> DcomStats {
        self.dcom.stats()
    }

    /// The DCOM objects alive (logins, `IWbemServices`, enumerators, call results).
    pub fn live_objects(&self) -> usize {
        self.dcom.live_objects()
    }

    /// What clients sent with `IWbemLoginClientID::SetClientInfo`: machine names and numbers, in order.
    pub fn client_infos(&self) -> Vec<(String, i32)> {
        lock_admin(&self.admin).clients.clone()
    }

    /// Whether a client paused the server (`IWbemBackupRestoreEx::Pause`) and did not resume it.
    pub fn is_paused(&self) -> bool {
        lock_admin(&self.admin).paused
    }

    /// The files clients backed the repository up to (`IWbemBackupRestore::Backup`), which this server keeps
    /// in memory.
    pub fn backups(&self) -> Vec<String> {
        let mut files: Vec<String> = lock_admin(&self.admin).backups.keys().cloned().collect();
        files.sort();
        files
    }
}

/// What fits in an in-memory connection that is not read, in octets.
const IN_MEMORY_BUFFER: usize = 64 * 1024;

/// See [`WmiDcomServer::connector`].
struct InMemory(Server);

impl Connector for InMemory {
    fn connect<'a>(&'a self, _host: &'a str, _port: u16) -> Connecting<'a> {
        let (client, stream) = tokio::io::duplex(IN_MEMORY_BUFFER);
        let server = self.0.clone();
        Box::pin(async move {
            tokio::spawn(async move {
                if let Err(error) = server.serve_stream(stream).await {
                    tracing::debug!(%error, "in-memory connection failed");
                }
            });
            Ok(Box::new(client) as Box<dyn ByteStream>)
        })
    }
}

/// The state of the administrative interfaces: client information, backups, pause, and the generation of the
/// repository, which a restore increments so that the `IWbemServices` of earlier logins fail with
/// `WBEM_E_INVALID_NAMESPACE` ([MS-WMI] 3.1.4.10.2: the namespace connections are deleted).
#[derive(Debug, Default)]
struct Admin {
    clients: Vec<(String, i32)>,
    backups: HashMap<String, crate::repository::Snapshot>,
    paused: bool,
    generation: u64,
}

/// The backups, and the client records, a server keeps.
const MAX_ADMIN_ENTRIES: usize = 64;

fn lock_admin(admin: &Mutex<Admin>) -> MutexGuard<'_, Admin> {
    admin.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for WmiDcomServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The DCOM side of a WMI test server, to add to an [`ironmsrpc_server::Server`] of the caller's (its
/// [`DcomServer::services`]); call [`DcomServer::set_endpoint`] with the server's address.
pub fn wmi_dcom_server(repository: Arc<Mutex<Repository>>) -> Arc<DcomServer> {
    dcom_server(repository, Arc::default())
}

fn dcom_server(repository: Arc<Mutex<Repository>>, admin: Arc<Mutex<Admin>>) -> Arc<DcomServer> {
    let interfaces = vec![
        IID_IWBEM_LOGIN_CLIENT_ID,
        IID_IWBEM_LOGIN_HELPER,
        IID_IWBEM_BACKUP_RESTORE,
        IID_IWBEM_BACKUP_RESTORE_EX,
        IID_IWBEM_SERVICES,
        IID_IENUM_WBEM_CLASS_OBJECT,
        IID_IWBEM_FETCH_SMART_ENUM,
        IID_IWBEM_WCO_SMART_ENUM,
        IID_IWBEM_CALL_RESULT,
        IID_IWBEM_REFRESHING_SERVICES,
        IID_IWBEM_REMOTE_REFRESHER,
        ironwmi_pdu::IID_IWBEM_OBJECT_SINK,
    ];
    DcomServer::new_cyclic(interfaces, move |dcom| {
        let context = Context {
            dcom: Weak::clone(dcom),
            repository,
            refreshers: Arc::default(),
            operations: Arc::default(),
            admin,
        };
        let backup_context = context.clone();
        vec![
            ComClass::new(
                CLSID_WBEM_LEVEL1_LOGIN,
                vec![
                    IID_IWBEM_LEVEL1_LOGIN,
                    IID_IWBEM_LOGIN_CLIENT_ID,
                    IID_IWBEM_LOGIN_HELPER,
                ],
                move || Arc::new(Login(context.clone())),
            ),
            ComClass::new(
                CLSID_WBEM_BACKUP_RESTORE,
                vec![IID_IWBEM_BACKUP_RESTORE, IID_IWBEM_BACKUP_RESTORE_EX],
                move || Arc::new(BackupRestore(backup_context.clone())),
            ),
        ]
    })
}

/// What every object reaches: the DCOM server (to export the objects it returns) and the repository.
#[derive(Clone)]
struct Context {
    dcom: Weak<DcomServer>,
    repository: Arc<Mutex<Repository>>,
    /// The remote refreshers, by refresher id (`m_guidRefresherId`).
    refreshers: Arc<Mutex<Refreshers>>,
    /// The asynchronous operations in progress, by the IPID of their sink: whether they were cancelled.
    operations: Arc<Mutex<HashMap<Uuid, bool>>>,
    admin: Arc<Mutex<Admin>>,
}

impl Context {
    fn repository(&self) -> MutexGuard<'_, Repository> {
        self.repository.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn export(&self, object: Arc<dyn ComObject>, iid: Uuid) -> Result<MInterfacePointer, u32> {
        self.export_as(object, vec![iid], iid)
    }

    /// Exports `object`, which implements `iids`, as `iid`.
    fn export_as(&self, object: Arc<dyn ComObject>, iids: Vec<Uuid>, iid: Uuid) -> Result<MInterfacePointer, u32> {
        let dcom = self.dcom.upgrade().ok_or(status::RPC_X_BAD_STUB_DATA)?;
        let objref: ObjRef = dcom.export(object, iids, iid)?;
        Ok(MInterfacePointer::from_objref(&objref))
    }

    fn admin(&self) -> MutexGuard<'_, Admin> {
        lock_admin(&self.admin)
    }

    fn services(&self, namespace: String) -> Result<MInterfacePointer, u32> {
        self.export_as(
            Arc::new(Services {
                context: self.clone(),
                namespace,
                generation: self.admin().generation,
            }),
            vec![IID_IWBEM_SERVICES, IID_IWBEM_REFRESHING_SERVICES],
            IID_IWBEM_SERVICES,
        )
    }

    /// An `IEnumWbemClassObject` (and its `IWbemFetchSmartEnum`) over `source`.
    fn enumerator(&self, source: Source, flags: i32) -> Result<MInterfacePointer, u32> {
        self.export_as(
            Arc::new(Enumerator {
                context: self.clone(),
                source: Arc::new(Mutex::new(source)),
                forward_only: flags & flags::FORWARD_ONLY != 0,
            }),
            vec![IID_IENUM_WBEM_CLASS_OBJECT, IID_IWBEM_FETCH_SMART_ENUM],
            IID_IENUM_WBEM_CLASS_OBJECT,
        )
    }
}

/// A failed operation: its `WBEM_E_*` status.
type WbemResult<T> = Result<T, u32>;

const fn wbem(status: WbemStatus) -> u32 {
    status.0
}

/// `//server/root/cimv2`, `\\.\root\cimv2` and `root\cimv2` are the namespace `root/cimv2`.
fn login_namespace(namespace: &str) -> String {
    let namespace = namespace.replace('\\', "/");
    let local = match namespace.strip_prefix("//") {
        Some(rest) => rest.split_once('/').map_or("", |(_, path)| path),
        None => namespace.as_str(),
    };
    normalize(local)
}

/// `IWbemLevel1Login`.
struct Login(Context);

impl ComObject for Login {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        match (iid, opnum) {
            (IID_IWBEM_LEVEL1_LOGIN, ironwmi_pdu::OPNUM_NTLM_LOGIN) => {}
            (IID_IWBEM_LOGIN_CLIENT_ID, ironwmi_pdu::OPNUM_SET_CLIENT_INFO) => {
                let (machine, process_id) = ironwmi_pdu::read_set_client_info(params).map_err(bad)?;
                let Some(machine) = machine else {
                    results.write_u32(wbem(WbemStatus::WBEM_E_INVALID_PARAMETER));
                    return Ok(());
                };
                // A record of the clients that said who they are: the latest ones, bounded.
                let mut admin = self.0.admin();
                if admin.clients.len() >= MAX_ADMIN_ENTRIES {
                    admin.clients.remove(0);
                }
                admin.clients.push((machine, process_id));
                results.write_u32(0);
                return Ok(());
            }
            // `EstablishPosition` does nothing; `LocaleVersion` 1 says that `NTLMLogin` ignores an unknown locale,
            // as this server does ([MS-WMI] 3.1.4.1.1).
            (IID_IWBEM_LEVEL1_LOGIN, 3) => {
                results.write_u32(1);
                results.write_u32(0);
                return Ok(());
            }
            // `RequestChallenge` and `WBEMLogin` do nothing: `WBEM_E_NOT_SUPPORTED` ([MS-WMI] 3.1.4.1.2, 3.1.4.1.3).
            (IID_IWBEM_LEVEL1_LOGIN, 4) => {
                results
                    .write_value(&ConformantVaryingArray {
                        max_count: 16,
                        offset: 0,
                        items: vec![0u8; 16],
                    })
                    .map_err(bad)?;
                results.write_u32(wbem(WbemStatus::WBEM_E_NOT_SUPPORTED));
                return Ok(());
            }
            (IID_IWBEM_LEVEL1_LOGIN, 5) => {
                results.write_value(&None::<MInterfacePointer>).map_err(bad)?;
                results.write_u32(wbem(WbemStatus::WBEM_E_NOT_SUPPORTED));
                return Ok(());
            }
            // `SetEvent` does nothing ([MS-WMI] 3.1.4.9.1).
            (IID_IWBEM_LOGIN_HELPER, ironwmi_pdu::OPNUM_SET_EVENT) => {
                results.write_u32(0);
                return Ok(());
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        let namespace: Option<WideString> = params.read_value().map_err(bad)?;
        let _locale: Option<WideString> = params.read_value().map_err(bad)?;
        let _flags = params.read_i32().map_err(bad)?;
        let _context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
        let namespace = login_namespace(&namespace.map(|n| n.0).unwrap_or_default());
        let known = self.0.repository().has_namespace(&namespace);
        let (pointer, result) = if known {
            (Some(self.0.services(namespace)?), 0)
        } else {
            (None, wbem(WbemStatus::WBEM_E_INVALID_NAMESPACE))
        };
        results.write_value(&pointer).map_err(bad)?;
        results.write_u32(result);
        Ok(())
    }
}

/// `[in, out, unique] T**`: whether the client passed the pointer, so that the response carries it.
type InOut = Option<Option<MInterfacePointer>>;

fn write_in_out(results: &mut NdrEncoder, requested: bool, value: Option<MInterfacePointer>) -> Result<(), u32> {
    let value: InOut = requested.then_some(value);
    results.write_value(&value).map_err(bad)
}

/// `IWbemServices` of one namespace.
struct Services {
    context: Context,
    namespace: String,
    /// The generation of the repository at the login: a restore since ends this connection.
    generation: u64,
}

/// The `IWbemObjectSink` of `QueryObjectSink`: each instance indicated is raised as an event of the namespace,
/// for its event subscriptions.
struct EventSink {
    context: Context,
    namespace: String,
}

impl ComObject for EventSink {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != ironwmi_pdu::IID_IWBEM_OBJECT_SINK {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let status = match opnum {
            ironwmi_pdu::OPNUM_INDICATE => {
                let indicate = ironwmi_pdu::Indicate::decode(params).map_err(bad)?;
                let events: Option<Vec<Instance>> = indicate
                    .objects
                    .iter()
                    .map(|object| from_wmio(object, &self.namespace))
                    .collect();
                match events {
                    Some(events) => {
                        let mut repository = self.context.repository();
                        for event in events {
                            repository.raise_event(&self.namespace, event);
                        }
                        WbemStatus::WBEM_S_NO_ERROR
                    }
                    None => WbemStatus::WBEM_E_INVALID_PARAMETER,
                }
            }
            ironwmi_pdu::OPNUM_SET_STATUS => {
                ironwmi_pdu::SetStatus::decode(params).map_err(bad)?;
                WbemStatus::WBEM_S_NO_ERROR
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        };
        results.write_u32(wbem(status));
        Ok(())
    }
}

/// `WbemBackupRestore`: `IWbemBackupRestore` and `IWbemBackupRestoreEx`. Backups are snapshots of the
/// repository kept in memory by file name.
struct BackupRestore(Context);

impl ComObject for BackupRestore {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        use ironwmi_pdu::{OPNUM_BACKUP, OPNUM_PAUSE, OPNUM_RESTORE, OPNUM_RESUME};

        let ex = iid == IID_IWBEM_BACKUP_RESTORE_EX;
        if !ex && iid != IID_IWBEM_BACKUP_RESTORE {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let hresult = match opnum {
            OPNUM_BACKUP => {
                let (file, _flags) = ironwmi_pdu::read_file_request(params).map_err(bad)?;
                // Each backup is a whole copy of the repository, kept in memory: bounded.
                let file = file.to_ascii_lowercase();
                let full = {
                    let admin = self.0.admin();
                    admin.backups.len() >= MAX_ADMIN_ENTRIES && !admin.backups.contains_key(&file)
                };
                if full {
                    WbemStatus::WBEM_E_QUOTA_VIOLATION
                } else {
                    let snapshot = self.0.repository().snapshot();
                    self.0.admin().backups.insert(file, snapshot);
                    WbemStatus::WBEM_S_NO_ERROR
                }
            }
            OPNUM_RESTORE => {
                let (file, flags) = ironwmi_pdu::read_file_request(params).map_err(bad)?;
                let mut admin = self.0.admin();
                match admin.backups.get(&file.to_ascii_lowercase()) {
                    _ if flags & flags::BACKUP_RESTORE_FORCE_SHUTDOWN == 0 => WbemStatus::WBEM_E_INVALID_PARAMETER,
                    None => WbemStatus::WBEM_E_NOT_FOUND,
                    Some(snapshot) => {
                        self.0.repository().restore(snapshot.clone());
                        admin.generation = admin.generation.wrapping_add(1);
                        WbemStatus::WBEM_S_NO_ERROR
                    }
                }
            }
            OPNUM_PAUSE | OPNUM_RESUME if ex => {
                let pause = opnum == OPNUM_PAUSE;
                let mut admin = self.0.admin();
                if admin.paused == pause {
                    WbemStatus::WBEM_E_INVALID_OPERATION
                } else {
                    admin.paused = pause;
                    WbemStatus::WBEM_S_NO_ERROR
                }
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        };
        results.write_u32(wbem(hresult));
        Ok(())
    }
}

impl ComObject for Services {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if self.generation != self.context.admin().generation {
            // The repository was restored since the login: the connection is gone (as a fault, whatever the
            // response of the call would carry).
            return Err(wbem(WbemStatus::WBEM_E_INVALID_NAMESPACE));
        }
        if iid == IID_IWBEM_REFRESHING_SERVICES {
            return self.refreshing(opnum, params, results);
        }
        if iid != IID_IWBEM_SERVICES {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        if let Some(result) = self.asynchronous(opnum, params, results) {
            return result;
        }
        let text = |params: &mut NdrDecoder<'_>| Bstr::read(params).map(|b| b.0).map_err(bad);
        let header = |params: &mut NdrDecoder<'_>| -> Result<i32, u32> {
            let flags = params.read_i32().map_err(bad)?;
            let _context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
            Ok(flags)
        };
        let in_out = |params: &mut NdrDecoder<'_>| -> Result<bool, u32> {
            let pointer: InOut = params.read_value().map_err(bad)?;
            Ok(pointer.is_some())
        };
        match opnum {
            // An `IWbemObjectSink` whose objects become events of the namespace ([MS-WMI] 3.1.4.3.3).
            opnum::QUERY_OBJECT_SINK => {
                let _flags = params.read_i32().map_err(bad)?;
                let sink = self.context.export(
                    Arc::new(EventSink {
                        context: self.context.clone(),
                        namespace: self.namespace.clone(),
                    }),
                    ironwmi_pdu::IID_IWBEM_OBJECT_SINK,
                )?;
                results.write_value(&Some(sink)).map_err(bad)?;
                results.write_u32(0);
            }
            opnum::OPEN_NAMESPACE => {
                let child = text(params)?;
                let flags = header(params)?;
                let (wants_services, wants_result) = (in_out(params)?, in_out(params)?);
                let namespace = format!("{}/{}", self.namespace, normalize(&child));
                let result = if self.context.repository().has_namespace(&namespace) {
                    Ok(namespace)
                } else {
                    Err(wbem(WbemStatus::WBEM_E_INVALID_NAMESPACE))
                };
                if semisync(flags) {
                    write_in_out(results, wants_services, None)?;
                    let call_result = CallResult::new(self.context.clone(), result.map(Outcome::Services));
                    write_in_out(results, wants_result, Some(call_result.export()?))?;
                    results.write_u32(0);
                    return Ok(());
                }
                let (services, hresult) = match result {
                    Ok(namespace) => (Some(self.context.services(namespace)?), 0),
                    Err(e) => (None, e),
                };
                write_in_out(results, wants_services, services)?;
                write_in_out(results, wants_result, None)?;
                results.write_u32(hresult);
            }
            opnum::GET_OBJECT => {
                let path = text(params)?;
                let flags = header(params)?;
                let (wants_object, wants_result) = (in_out(params)?, in_out(params)?);
                let result = self.get_object(&path);
                self.object_response(results, flags, wants_object, wants_result, result)?;
            }
            opnum::EXEC_METHOD => {
                let path = text(params)?;
                let method = text(params)?;
                let flags = params.read_i32().map_err(bad)?;
                let context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                let input: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                let (wants_object, wants_result) = (in_out(params)?, in_out(params)?);
                let result = context_values(context.as_ref())
                    .and_then(|context| self.exec_method(&path, &method, input.as_ref(), &context));
                self.object_response(results, flags, wants_object, wants_result, result)?;
            }
            opnum::PUT_INSTANCE | opnum::DELETE_INSTANCE | opnum::PUT_CLASS | opnum::DELETE_CLASS => {
                let result = if matches!(opnum, opnum::PUT_INSTANCE | opnum::PUT_CLASS) {
                    let object: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                    let flags = header(params)?;
                    if opnum == opnum::PUT_INSTANCE {
                        (self.put_instance(object.as_ref(), flags).map(Outcome::Path), flags)
                    } else {
                        (self.put_class(object.as_ref(), flags).map(|()| Outcome::Done), flags)
                    }
                } else {
                    let path = text(params)?;
                    let flags = header(params)?;
                    let result = if opnum == opnum::DELETE_INSTANCE {
                        self.delete_instance(&path)
                    } else {
                        self.delete_class(&path)
                    };
                    (result.map(|()| Outcome::Done), flags)
                };
                let (result, flags) = result;
                let wants_result = in_out(params)?;
                if semisync(flags) {
                    let call_result = CallResult::new(self.context.clone(), result);
                    write_in_out(results, wants_result, Some(call_result.export()?))?;
                    results.write_u32(0);
                } else {
                    write_in_out(results, wants_result, None)?;
                    results.write_u32(result.err().unwrap_or(0));
                }
            }
            opnum::CREATE_INSTANCE_ENUM
            | opnum::CREATE_CLASS_ENUM
            | opnum::EXEC_QUERY
            | opnum::EXEC_NOTIFICATION_QUERY => {
                let (result, flags) = match opnum {
                    opnum::CREATE_INSTANCE_ENUM => {
                        let class = text(params)?;
                        let flags = header(params)?;
                        (Ok(self.instances(&class, flags)), flags)
                    }
                    opnum::CREATE_CLASS_ENUM => {
                        let superclass = text(params)?;
                        let flags = header(params)?;
                        (self.classes(&superclass, flags), flags)
                    }
                    _ => {
                        let language = text(params)?;
                        let query = text(params)?;
                        let flags = header(params)?;
                        let result = if !language.eq_ignore_ascii_case("WQL") {
                            Err(wbem(WbemStatus::WBEM_E_INVALID_QUERY_TYPE))
                        } else if opnum == opnum::EXEC_QUERY {
                            self.query(&query, flags).map(Source::objects)
                        } else {
                            self.notification_query(&query)
                        };
                        (result, flags)
                    }
                };
                let (pointer, hresult) = match result {
                    Ok(source) => (Some(self.context.enumerator(source, flags)?), 0),
                    Err(e) => (None, e),
                };
                results.write_value(&pointer).map_err(bad)?;
                results.write_u32(hresult);
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(())
    }
}

/// The properties of the `IWbemContext` of a call, as text, for the method handlers; an `IWbemContext` that
/// is not a context buffer is an invalid parameter.
fn context_values(pointer: Option<&MInterfacePointer>) -> WbemResult<Vec<(String, String)>> {
    use ironwmi_pdu::{ContextValue, WbemContext};

    fn text(value: &ContextValue) -> String {
        match value {
            ContextValue::Null => String::new(),
            ContextValue::I1(v) => v.to_string(),
            ContextValue::Ui1(v) => v.to_string(),
            ContextValue::I2(v) => v.to_string(),
            ContextValue::Ui2(v) => v.to_string(),
            ContextValue::Bool(v) => v.to_string(),
            ContextValue::I4(v) => v.to_string(),
            ContextValue::Ui4(v) => v.to_string(),
            ContextValue::R4(v) => v.to_string(),
            ContextValue::R8(v) => v.to_string(),
            ContextValue::Bstr(v) => v.clone(),
            ContextValue::Array(items) => items.iter().map(text).collect::<Vec<_>>().join(","),
        }
    }
    let Some(pointer) = pointer else {
        return Ok(Vec::new());
    };
    let context = WbemContext::from_interface(pointer).map_err(|_| wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?;
    Ok(context
        .properties
        .iter()
        .map(|(name, value)| (name.clone(), text(value)))
        .collect())
}

fn semisync(flags: i32) -> bool {
    flags & flags::RETURN_IMMEDIATELY != 0
}

impl Services {
    /// The response of `GetObject` or `ExecMethod`: the object, or an `IWbemCallResult` holding it.
    fn object_response(
        &self,
        results: &mut NdrEncoder,
        flags: i32,
        wants_object: bool,
        wants_result: bool,
        result: WbemResult<Option<EncodingUnit>>,
    ) -> Result<(), u32> {
        if semisync(flags) {
            write_in_out(results, wants_object, None)?;
            let call_result = CallResult::new(
                self.context.clone(),
                result.map(|object| Outcome::Object(object.map(Box::new))),
            );
            write_in_out(results, wants_result, Some(call_result.export()?))?;
            results.write_u32(0);
            return Ok(());
        }
        let (object, hresult) = match result {
            Ok(object) => (object.as_ref().map(class_object_interface).transpose().map_err(bad)?, 0),
            Err(e) => (None, e),
        };
        write_in_out(results, wants_object, object)?;
        write_in_out(results, wants_result, None)?;
        results.write_u32(hresult);
        Ok(())
    }

    fn decorate(&self, object: ObjectBlock) -> EncodingUnit {
        EncodingUnit::new(ObjectBlock {
            decoration: Some(Decoration {
                server: SERVER_NAME.to_owned(),
                namespace: self.namespace.replace('/', "\\").to_uppercase(),
            }),
            ..object
        })
    }

    fn instance_unit(&self, repository: &Repository, instance: &Instance) -> EncodingUnit {
        self.decorate(ObjectBlock::instance(to_wmio(repository, &self.namespace, instance)))
    }

    /// `GetObject`: a class (`Win32_Process`) or an instance (`Win32_Process.Handle="4"`).
    fn get_object(&self, path: &str) -> WbemResult<Option<EncodingUnit>> {
        let repository = self.context.repository();
        if !path.contains(['.', '=']) {
            let class = class_type(&repository, &self.namespace, path).ok_or(wbem(WbemStatus::WBEM_E_NOT_FOUND))?;
            return Ok(Some(self.decorate(ObjectBlock::class(class))));
        }
        let instance = find(&repository, &self.namespace, path)?;
        Ok(Some(self.instance_unit(&repository, instance)))
    }

    /// `CreateInstanceEnum`: the instances of `class` and, unless `WBEM_FLAG_SHALLOW`, of its subclasses.
    fn instances(&self, class: &str, flags: i32) -> Source {
        let repository = self.context.repository();
        let deep = flags & flags::SHALLOW == 0;
        Source::objects::<Vec<_>>(
            repository
                .instances_of(&self.namespace, class, deep)
                .map(|instance| self.instance_unit(&repository, instance))
                .collect(),
        )
    }

    /// `CreateClassEnum`: the subclasses of `superclass` (of the classes without known superclass when it is
    /// empty), all their descendants unless `WBEM_FLAG_SHALLOW`, as WMI. An unknown superclass is
    /// `WBEM_E_INVALID_CLASS`.
    fn classes(&self, superclass: &str, flags: i32) -> WbemResult<Source> {
        let repository = self.context.repository();
        let schemas: Vec<ClassSchema> = repository.classes_in(&self.namespace).filter_map(schema_of).collect();
        if !superclass.is_empty() && !schemas.iter().any(|s| s.name.eq_ignore_ascii_case(superclass)) {
            return Err(wbem(WbemStatus::WBEM_E_INVALID_CLASS));
        }
        let shallow = flags & flags::SHALLOW != 0;
        let selected = schemas.iter().filter(|schema| {
            let chain = ancestors(&repository, &self.namespace, schema);
            if superclass.is_empty() {
                // A known superclass makes a class a subclass rather than a root.
                !shallow || chain.is_empty()
            } else if shallow {
                chain
                    .first()
                    .is_some_and(|parent| parent.eq_ignore_ascii_case(superclass))
            } else {
                chain.iter().any(|ancestor| ancestor.eq_ignore_ascii_case(superclass))
            }
        });
        Ok(Source::objects::<Vec<_>>(
            selected
                .map(|schema| {
                    self.decorate(ObjectBlock::class(class_with_ancestors(
                        &repository,
                        &self.namespace,
                        schema,
                    )))
                })
                .collect(),
        ))
    }

    /// `ExecQuery`: `SELECT`, `ASSOCIATORS OF`, `REFERENCES OF`, and the child namespaces (`__NAMESPACE`).
    fn query(&self, text: &str, flags: i32) -> WbemResult<VecDeque<EncodingUnit>> {
        let invalid = wbem(WbemStatus::WBEM_E_INVALID_QUERY);
        let repository = self.context.repository();
        if responder::is_association_query(text) {
            let query = wql::parse_association(text).ok_or(invalid)?;
            if !repository.has_class(&self.namespace, &query.class) {
                return Err(wbem(WbemStatus::WBEM_E_INVALID_CLASS));
            }
            return Ok(responder::association_results(&repository, &self.namespace, &query)
                .iter()
                .map(|instance| self.instance_unit(&repository, instance))
                .collect());
        }
        let query = wql::parse(text).ok_or(invalid)?;
        let namespaces: Vec<Instance>;
        let instances: Vec<&Instance> = if query.class.eq_ignore_ascii_case(NAMESPACE_CLASS) {
            namespaces = repository.child_instances(&self.namespace);
            namespaces.iter().collect()
        } else {
            // As WMI, a query on a class also selects the instances of its subclasses.
            repository.instances_of(&self.namespace, &query.class, true).collect()
        };
        if !repository.has_class(&self.namespace, &query.class) {
            return Err(wbem(WbemStatus::WBEM_E_INVALID_CLASS));
        }
        Ok(instances
            .into_iter()
            .filter(|instance| query.selects(instance))
            .map(|instance| {
                let selected = query.properties.as_ref().map(|names| {
                    let mut names = names.clone();
                    if flags & flags::ENSURE_LOCATABLE != 0 {
                        let class = instance.class_name.as_deref().unwrap_or_default();
                        names.extend_from_slice(repository.keys(&self.namespace, class));
                    }
                    names
                });
                self.decorate(ObjectBlock::instance(select_wmio(
                    &repository,
                    &self.namespace,
                    instance,
                    selected.as_deref(),
                )))
            })
            .collect())
    }

    fn notification_query(&self, text: &str) -> WbemResult<Source> {
        let query = wql::parse(text).ok_or(wbem(WbemStatus::WBEM_E_INVALID_QUERY))?;
        Ok(Source::Events {
            namespace: self.namespace.clone(),
            query,
            cursor: self.context.repository().event_cursor(),
        })
    }

    fn exec_method(
        &self,
        path: &str,
        method: &str,
        input: Option<&MInterfacePointer>,
        call_context: &[(String, String)],
    ) -> WbemResult<Option<EncodingUnit>> {
        let repository = self.context.repository();
        let (class, selectors) = if path.contains(['.', '=']) {
            let (class, selectors) =
                wql::parse_object_path(path).ok_or(wbem(WbemStatus::WBEM_E_INVALID_OBJECT_PATH))?;
            (class, Some(selectors))
        } else {
            (path.to_owned(), None)
        };
        let handler = repository
            .method(&self.namespace, &class, method)
            .ok_or(wbem(WbemStatus::WBEM_E_INVALID_METHOD))?;
        let target = match &selectors {
            Some(_) => Some(find(&repository, &self.namespace, path)?),
            None => None,
        };
        let input = match input {
            Some(pointer) => {
                let unit =
                    class_object_from_interface(pointer).map_err(|_| wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?;
                from_wmio(&unit, &self.namespace).ok_or(wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?
            }
            None => Instance::default(),
        };
        let output = handler(target, &input, call_context)
            .map_err(|fault| fault.wsman_code.unwrap_or(wbem(WbemStatus::WBEM_E_FAILED)))?;
        let schema = repository
            .class(&self.namespace, &class)
            .and_then(schema_of)
            .and_then(|schema| schema.method(method).cloned());
        let output = Instance {
            properties: output,
            ..Instance::new("__PARAMETERS", "")
        };
        let output = output_parameters(&repository, &self.namespace, schema.as_ref(), &output);
        Ok(output.map(|o| self.decorate(ObjectBlock::instance(o))))
    }

    /// `PutClass`: stores the class as CIM-XML, as [`Repository::add_class`] takes it.
    fn put_class(&self, pointer: Option<&MInterfacePointer>, flags: i32) -> WbemResult<()> {
        let invalid = wbem(WbemStatus::WBEM_E_INVALID_PARAMETER);
        let unit = class_object_from_interface(pointer.ok_or(invalid)?).map_err(|_| invalid)?;
        let class = unit.object.as_class().ok_or(invalid)?;
        let name = class
            .current
            .class
            .name
            .clone()
            .ok_or(wbem(WbemStatus::WBEM_E_INVALID_CLASS))?;
        let mut repository = self.context.repository();
        match repository.class(&self.namespace, &name) {
            Some(_) if flags & flags::CREATE_ONLY != 0 => return Err(wbem(WbemStatus::WBEM_E_ALREADY_EXISTS)),
            None if flags & flags::UPDATE_ONLY != 0 => return Err(wbem(WbemStatus::WBEM_E_NOT_FOUND)),
            _ => {}
        }
        repository
            .add_class(&self.namespace, &class_to_cim_xml(class))
            .map_err(|_| wbem(WbemStatus::WBEM_E_INVALID_CLASS))
    }

    /// `DeleteClass`: the class, its subclasses and their instances.
    fn delete_class(&self, class: &str) -> WbemResult<()> {
        if self.context.repository().remove_class(&self.namespace, class) {
            Ok(())
        } else {
            Err(wbem(WbemStatus::WBEM_E_NOT_FOUND))
        }
    }

    /// `PutInstance`: creates or updates the instance; the path of the instance, as `IWbemCallResult`
    /// gives it (`Win32_Service.Name="Later"`; empty when the class has no key the instance sets).
    fn put_instance(&self, pointer: Option<&MInterfacePointer>, flags: i32) -> WbemResult<String> {
        let invalid = wbem(WbemStatus::WBEM_E_INVALID_PARAMETER);
        let unit = class_object_from_interface(pointer.ok_or(invalid)?).map_err(|_| invalid)?;
        let instance = from_wmio(&unit, &self.namespace).ok_or(invalid)?;
        let class = instance.class_name.clone().ok_or(invalid)?;
        let mut repository = self.context.repository();
        let keys = repository.keys(&self.namespace, &class).to_vec();
        let selectors: Vec<(String, String)> = instance
            .properties
            .iter()
            .filter(|(name, _)| keys.is_empty() || keys.iter().any(|k| k.eq_ignore_ascii_case(name)))
            .filter_map(|(name, value)| Some((name.clone(), crate::repository::key_text(value)?)))
            .collect();
        match repository.find_mut(&self.namespace, &class, &selectors) {
            Some(_) if flags & flags::CREATE_ONLY != 0 => Err(wbem(WbemStatus::WBEM_E_ALREADY_EXISTS)),
            Some(existing) => {
                for (name, value) in instance.properties {
                    match existing
                        .properties
                        .iter_mut()
                        .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                    {
                        Some((_, current)) => *current = value,
                        None => existing.properties.push((name, value)),
                    }
                }
                let updated = existing.clone();
                Ok(path_of(&repository, &self.namespace, &updated).unwrap_or_default())
            }
            None if flags & flags::UPDATE_ONLY != 0 => Err(wbem(WbemStatus::WBEM_E_NOT_FOUND)),
            None => {
                let path = path_of(&repository, &self.namespace, &instance).unwrap_or_default();
                repository.add(&self.namespace, instance);
                Ok(path)
            }
        }
    }

    fn delete_instance(&self, path: &str) -> WbemResult<()> {
        let mut repository = self.context.repository();
        let (class, selectors) = resolve_path(&repository, &self.namespace, path)?;
        // The path of the class: every instance of it would match.
        if selectors.is_empty() && !path.contains('=') {
            return Err(wbem(WbemStatus::WBEM_E_INVALID_OBJECT_PATH));
        }
        if repository.remove(&self.namespace, &class, &selectors) {
            Ok(())
        } else {
            Err(wbem(WbemStatus::WBEM_E_NOT_FOUND))
        }
    }
}

/// What an `IWbemRefreshingServices` call adds to a refresher.
enum Target {
    Object(String),
    Template(Option<MInterfacePointer>),
    Enum(String),
}

impl Services {
    /// `IWbemRefreshingServices`.
    fn refreshing(&self, opnum: u16, params: &mut NdrDecoder<'_>, results: &mut NdrEncoder) -> Result<(), u32> {
        use ironwmi_pdu::{
            OPNUM_ADD_ENUM_TO_REFRESHER, OPNUM_ADD_OBJECT_BY_TEMPLATE, OPNUM_ADD_OBJECT_TO_REFRESHER,
            OPNUM_GET_REMOTE_REFRESHER, OPNUM_RECONNECT_REMOTE_REFRESHER, OPNUM_REMOVE_OBJECT_FROM_REFRESHER,
        };
        let id: RefresherId = params.read_value().map_err(bad)?;
        match opnum {
            OPNUM_ADD_OBJECT_TO_REFRESHER | OPNUM_ADD_OBJECT_BY_TEMPLATE | OPNUM_ADD_ENUM_TO_REFRESHER => {
                let target = match opnum {
                    OPNUM_ADD_OBJECT_BY_TEMPLATE => Target::Template(params.read_value().map_err(bad)?),
                    OPNUM_ADD_OBJECT_TO_REFRESHER => Target::Object(params.read_value::<WideString>().map_err(bad)?.0),
                    _ => Target::Enum(params.read_value::<WideString>().map_err(bad)?.0),
                };
                let _flags = params.read_i32().map_err(bad)?;
                let _context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                let _version = params.read_u32().map_err(bad)?;
                let (info, result) = match self
                    .add_to_refresher(&id, target)
                    .and_then(|added| self.describe(&added))
                {
                    Ok(info) => (info, 0),
                    Err(error) => (RefreshInfo::invalid(WbemStatus(error)), error),
                };
                results.write_value(&info).map_err(bad)?;
                results.write_u32(SERVER_REFRESHER_VERSION);
                results.write_u32(result);
            }
            OPNUM_REMOVE_OBJECT_FROM_REFRESHER => {
                let _id = params.read_i32().map_err(bad)?;
                results.write_u32(SERVER_REFRESHER_VERSION);
                results.write_u32(wbem(WbemStatus::WBEM_E_NOT_AVAILABLE));
            }
            OPNUM_GET_REMOTE_REFRESHER => {
                let refresher = self.remote_refresher(&id);
                let pointer = refresher.export(&self.context)?;
                results.write_value(&Some(pointer)).map_err(bad)?;
                results.write_value(&refresher.guid).map_err(bad)?;
                results.write_u32(SERVER_REFRESHER_VERSION);
                results.write_u32(0);
            }
            OPNUM_RECONNECT_REMOTE_REFRESHER => {
                let _flags = params.read_i32().map_err(bad)?;
                let _count = params.read_i32().map_err(bad)?;
                let _version = params.read_u32().map_err(bad)?;
                let objects: Vec<ReconnectInfo> = params.read_value().map_err(bad)?;
                let _results: Vec<ReconnectResult> = params.read_value().map_err(bad)?;
                let reconnected: Vec<ReconnectResult> = objects
                    .iter()
                    .map(|object| {
                        let path = object.path.as_ref().map(|p| p.0.clone()).unwrap_or_default();
                        let target = if object.kind == RECONNECT_TYPE_ENUM {
                            Target::Enum(path)
                        } else {
                            Target::Object(path)
                        };
                        match self.add_to_refresher(&id, target) {
                            Ok(added) => ReconnectResult {
                                id: added.cancel_id,
                                status: 0,
                            },
                            Err(error) => ReconnectResult { id: 0, status: error },
                        }
                    })
                    .collect();
                results.write_value(&reconnected).map_err(bad)?;
                results.write_u32(SERVER_REFRESHER_VERSION);
                results.write_u32(0);
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(())
    }

    /// The remote refresher of `id` in this namespace, created on first use.
    fn remote_refresher(&self, id: &RefresherId) -> Arc<RemoteRefresher> {
        let mut refreshers = self.context.refreshers.lock().unwrap_or_else(PoisonError::into_inner);
        let known = refreshers
            .used
            .iter()
            .position(|(known, refresher)| *known == id.refresher_id && refresher.namespace == self.namespace);
        let refresher = if let Some(index) = known {
            refreshers.used.remove(index).1
        } else {
            if refreshers.used.len() >= MAX_REFRESHERS {
                refreshers.used.remove(0);
            }
            let guid = generated_guid(refreshers.created);
            refreshers.created = refreshers.created.wrapping_add(1);
            Arc::new(RemoteRefresher {
                context: self.context.clone(),
                namespace: self.namespace.clone(),
                guid,
                entries: Mutex::default(),
            })
        };
        refreshers.used.push((id.refresher_id, Arc::clone(&refresher)));
        refresher
    }

    /// Adds `target` to the refresher of `id`: refreshed remotely when the repository defines its class,
    /// `WBEM_REFRESH_TYPE_NON_HIPERF` otherwise.
    fn add_to_refresher(&self, id: &RefresherId, target: Target) -> WbemResult<Added> {
        let (target, class) = {
            let repository = self.context.repository();
            match target {
                Target::Enum(class) => {
                    let defined = repository.class(&self.namespace, &class).is_some();
                    if !defined && repository.instances(&self.namespace, &class).next().is_none() {
                        return Err(wbem(WbemStatus::WBEM_E_INVALID_CLASS));
                    }
                    (Refreshed::Enum(class.clone()), class)
                }
                Target::Object(path) => {
                    let instance = find(&repository, &self.namespace, &path)?;
                    let class = instance.class_name.clone().unwrap_or_default();
                    (Refreshed::Object(path), class)
                }
                Target::Template(pointer) => {
                    let unit = pointer
                        .as_ref()
                        .and_then(|p| class_object_from_interface(p).ok())
                        .ok_or(wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?;
                    let instance =
                        from_wmio(&unit, &self.namespace).ok_or(wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?;
                    let class = instance.class_name.clone().unwrap_or_default();
                    let path = path_of(&repository, &self.namespace, &instance)?;
                    find(&repository, &self.namespace, &path)?;
                    (Refreshed::Object(path), class)
                }
            }
        };
        let repository = self.context.repository();
        let hiperf = repository.class(&self.namespace, &class).is_some();
        let template = class_type(&repository, &self.namespace, &class)
            .ok_or(wbem(WbemStatus::WBEM_E_INVALID_CLASS))?
            .spawn_instance();
        let unit = self.decorate(ObjectBlock::instance(template.clone()));
        drop(repository);
        let refresher = self.remote_refresher(id);
        let cancel_id = refresher
            .add(target, template.class, hiperf)
            .ok_or(wbem(WbemStatus::WBEM_E_QUOTA_VIOLATION))?;
        Ok(Added {
            refresher,
            cancel_id,
            template: unit,
            remote: hiperf,
        })
    }

    /// What the client gets for `added`, with a new reference to its remote refresher.
    fn describe(&self, added: &Added) -> WbemResult<RefreshInfo> {
        if added.remote {
            let pointer = added.refresher.export(&self.context)?;
            let objref = pointer.objref().map_err(bad)?;
            RefreshInfo::remote(&objref, &added.template, added.refresher.guid, added.cancel_id).map_err(bad)
        } else {
            RefreshInfo::non_hiperf(&self.namespace.replace('/', "\\"), &added.template, added.cancel_id).map_err(bad)
        }
    }
}

/// The remote refreshers kept: the one not used for the longest is dropped beyond.
const MAX_REFRESHERS: usize = 64;

/// The objects and enumerations of a refresher.
const MAX_REFRESHER_ENTRIES: usize = 256;

/// The remote refreshers of a server.
#[derive(Default)]
struct Refreshers {
    /// By refresher id, the last used at the end.
    used: Vec<(Uuid, Arc<RemoteRefresher>)>,
    /// How many were made.
    created: u32,
}

/// An entry just added to a refresher.
struct Added {
    refresher: Arc<RemoteRefresher>,
    cancel_id: i32,
    template: EncodingUnit,
    remote: bool,
}

/// A refresher id the server makes: `count`, then `IRONWMI` and a NUL.
fn generated_guid(count: u32) -> Uuid {
    Uuid::new(count, 0x1F00, 0x4E1D, *b"IRONWMI\0")
}

/// The path of a repository instance, from the keys of its class (or all its properties).
fn path_of(repository: &Repository, namespace: &str, instance: &Instance) -> WbemResult<String> {
    let class = instance.class_name.clone().unwrap_or_default();
    let keys: Vec<String> = repository
        .class(namespace, &class)
        .and_then(schema_of)
        .map(|schema| {
            schema
                .properties
                .iter()
                .filter(|p| p.key)
                .map(|p| p.name.clone())
                .collect()
        })
        .unwrap_or_default();
    let selected: Vec<String> = instance
        .properties
        .iter()
        .filter(|(name, _)| keys.is_empty() || keys.iter().any(|k| k.eq_ignore_ascii_case(name)))
        .filter_map(|(name, value)| {
            let text = crate::repository::key_text(value)?;
            Some(format!(
                "{name}=\"{}\"",
                text.replace('\\', r"\\").replace('"', r#"\""#)
            ))
        })
        .collect();
    if selected.is_empty() {
        return Err(wbem(WbemStatus::WBEM_E_INVALID_OBJECT_PATH));
    }
    Ok(format!("{class}.{}", selected.join(",")))
}

/// What one entry of a refresher reads.
#[derive(Clone)]
enum Refreshed {
    Object(String),
    Enum(String),
}

#[derive(Clone)]
struct RefresherEntry {
    id: i32,
    target: Refreshed,
    /// The class of the template the client received, which decodes the refreshed instances.
    class: ClassPart,
    /// Refreshed by `RemoteRefresh` (the others are read by the client with `GetObject` or
    /// `CreateInstanceEnum`).
    remote: bool,
}

/// `IWbemRemoteRefresher` of one refresher id.
struct RemoteRefresher {
    context: Context,
    namespace: String,
    guid: Uuid,
    entries: Mutex<(i32, Vec<RefresherEntry>)>,
}

impl RemoteRefresher {
    /// A new reference to the refresher. Each answer exports it again (a new OID with its own references),
    /// so that a client releasing the reference of an earlier answer keeps the later ones.
    fn export(self: &Arc<Self>, context: &Context) -> Result<MInterfacePointer, u32> {
        context.export(Arc::clone(self) as Arc<dyn ComObject>, IID_IWBEM_REMOTE_REFRESHER)
    }

    /// The number of the new entry; `None` when there are too many.
    fn add(&self, target: Refreshed, class: ClassPart, remote: bool) -> Option<i32> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.1.len() >= MAX_REFRESHER_ENTRIES {
            return None;
        }
        entries.0 += 1;
        let id = entries.0;
        entries.1.push(RefresherEntry {
            id,
            target,
            class,
            remote,
        });
        Some(id)
    }

    /// The current value of one entry.
    fn refresh(&self, entry: &RefresherEntry) -> RefreshedObject {
        let repository = self.context.repository();
        let project = |instance: &Instance| {
            let source = to_wmio(&repository, &self.namespace, instance);
            let mut projected = InstanceType::of_class(entry.class.clone());
            for property in &entry.class.properties {
                if let Some(value) = source.get(&property.name) {
                    let _ = projected.set(&property.name, value.clone());
                }
            }
            projected.instance
        };
        let encoded = match &entry.target {
            Refreshed::Object(path) => match find(&repository, &self.namespace, path) {
                Ok(instance) => RefreshedObject::single(entry.id, &project(instance), &entry.class),
                Err(_) => return RefreshedObject::error(entry.id),
            },
            Refreshed::Enum(class) => {
                let instances: Vec<_> = repository
                    .instances_of(&self.namespace, class, true)
                    .map(project)
                    .collect();
                RefreshedObject::enumeration(entry.id, &instances, &entry.class)
            }
        };
        encoded.unwrap_or_else(|_| RefreshedObject::error(entry.id))
    }
}

impl ComObject for RemoteRefresher {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IWBEM_REMOTE_REFRESHER {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        match opnum {
            ironwmi_pdu::OPNUM_REMOTE_REFRESH => {
                let _flags = params.read_i32().map_err(bad)?;
                let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner).1.clone();
                let objects = entries.iter().filter(|e| e.remote).map(|e| self.refresh(e)).collect();
                RemoteRefreshResponse {
                    objects,
                    status: WbemStatus::WBEM_S_NO_ERROR,
                }
                .encode(results)
                .map_err(bad)
            }
            ironwmi_pdu::OPNUM_STOP_REFRESHING => {
                let _count = params.read_i32().map_err(bad)?;
                let ids: Vec<i32> = params.read_value().map_err(bad)?;
                let _flags = params.read_i32().map_err(bad)?;
                let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
                let before = entries.1.len();
                entries.1.retain(|e| !ids.contains(&e.id));
                let all = before - entries.1.len() == ids.len();
                results.write_u32(if all { 0 } else { wbem(WbemStatus::WBEM_E_NOT_FOUND) });
                Ok(())
            }
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

/// The class and selectors of an instance path; an unnamed key (`Class="value"`) names the class's only key.
fn resolve_path(repository: &Repository, namespace: &str, path: &str) -> WbemResult<(String, Vec<(String, String)>)> {
    let (class, mut selectors) = wql::parse_object_path(path).ok_or(wbem(WbemStatus::WBEM_E_INVALID_OBJECT_PATH))?;
    if let ([(name, _)], [key]) = (selectors.as_mut_slice(), repository.keys(namespace, &class))
        && name.is_empty()
    {
        name.clone_from(key);
    }
    Ok((class, selectors))
}

fn find<'a>(repository: &'a Repository, namespace: &str, path: &str) -> WbemResult<&'a Instance> {
    let (class, selectors) = resolve_path(repository, namespace, path)?;
    repository
        .find(namespace, &class, &selectors)
        .ok_or(wbem(WbemStatus::WBEM_E_NOT_FOUND))
}

/// What an enumerator returns.
#[derive(Clone)]
enum Source {
    /// The results of a query or enumeration, and the position of the next one.
    Objects {
        objects: Vec<EncodingUnit>,
        position: usize,
    },
    /// The events of the namespace its query selects, as they are raised.
    Events {
        namespace: String,
        query: wql::Query,
        /// The sequence number of the next event to look at.
        cursor: u64,
    },
}

impl Source {
    fn objects<T: Into<Vec<EncodingUnit>>>(objects: T) -> Self {
        Self::Objects {
            objects: objects.into(),
            position: 0,
        }
    }
}

/// The objects of a page of `Next` (or of `Skip`), and its status.
struct Taken {
    objects: Vec<EncodingUnit>,
    status: WbemStatus,
}

impl Context {
    /// Takes up to `count` objects of `source`: `WBEM_S_FALSE` when its results end first, `WBEM_S_TIMEDOUT`
    /// when there are not as many events (the enumerator does not wait for more).
    fn take(&self, source: &mut Source, count: usize) -> Taken {
        let (objects, short) = match source {
            Source::Objects { objects, position } => {
                let end = position.saturating_add(count).min(objects.len());
                let taken = objects[(*position).min(end)..end].to_vec();
                *position = end;
                (taken, WbemStatus::WBEM_S_FALSE)
            }
            Source::Events {
                namespace,
                query,
                cursor,
            } => (
                self.events(namespace, query, cursor, count),
                WbemStatus::WBEM_S_TIMEDOUT,
            ),
        };
        let status = if objects.len() == count {
            WbemStatus::WBEM_S_NO_ERROR
        } else {
            short
        };
        Taken { objects, status }
    }

    /// Takes up to `count` pending events of `namespace` that `query` selects.
    fn events(&self, namespace: &str, query: &wql::Query, cursor: &mut u64, count: usize) -> Vec<EncodingUnit> {
        let repository = self.repository();
        let selected = repository.take_events(namespace, query, cursor, count);
        selected
            .iter()
            .map(|event| {
                let selected = query.properties.as_deref();
                EncodingUnit::new(ObjectBlock::instance(select_wmio(
                    &repository,
                    namespace,
                    event,
                    selected,
                )))
            })
            .collect()
    }
}

/// `IEnumWbemClassObject` and `IWbemFetchSmartEnum`. A forward-only enumerator (`WBEM_FLAG_FORWARD_ONLY`)
/// refuses `Reset` and `Clone`, as do event enumerators.
struct Enumerator {
    context: Context,
    /// Shared with the `IWbemWCOSmartEnum` of the enumerator, which pages the same results.
    source: Arc<Mutex<Source>>,
    forward_only: bool,
}

fn lock(source: &Mutex<Source>) -> MutexGuard<'_, Source> {
    source.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Enumerator {
    /// Whether `Reset` and `Clone` are allowed.
    fn rewindable(&self) -> bool {
        !self.forward_only && matches!(*lock(&self.source), Source::Objects { .. })
    }
}

impl ComObject for Enumerator {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid == IID_IWBEM_FETCH_SMART_ENUM {
            if opnum != ironwmi_pdu::OPNUM_GET_SMART_ENUM {
                return Err(status::NCA_S_OP_RNG_ERROR);
            }
            let smart = SmartEnum {
                context: self.context.clone(),
                source: Arc::clone(&self.source),
                encoder: Mutex::default(),
            };
            let pointer = self.context.export(Arc::new(smart), IID_IWBEM_WCO_SMART_ENUM)?;
            results.write_value(&Some(pointer)).map_err(bad)?;
            results.write_u32(0);
            return Ok(());
        }
        if iid != IID_IENUM_WBEM_CLASS_OBJECT {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let invalid = wbem(WbemStatus::WBEM_E_INVALID_OPERATION);
        match opnum {
            ironwmi_pdu::OPNUM_ENUM_RESET => {
                let status = if self.rewindable() {
                    if let Source::Objects { position, .. } = &mut *lock(&self.source) {
                        *position = 0;
                    }
                    0
                } else {
                    invalid
                };
                results.write_u32(status);
            }
            ironwmi_pdu::OPNUM_ENUM_NEXT => {
                let _timeout = params.read_i32().map_err(bad)?;
                let count = params.read_u32().map_err(bad)? as usize;
                let Taken { objects, status } = self.context.take(&mut lock(&self.source), count);
                let items = objects
                    .iter()
                    .map(|object| class_object_interface(object).map(Some))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(bad)?;
                let returned = u32::try_from(items.len()).map_err(bad)?;
                results
                    .write_value(&ConformantVaryingArray {
                        max_count: count,
                        offset: 0,
                        items,
                    })
                    .map_err(bad)?;
                results.write_u32(returned);
                results.write_u32(wbem(status));
            }
            // NextAsync: the page goes to the client's IWbemObjectSink (an event enumerator waits for `count`
            // events); a count of zero is `WBEM_S_FALSE`.
            ironwmi_pdu::OPNUM_ENUM_NEXT_ASYNC => {
                let count = params.read_u32().map_err(bad)? as usize;
                let sink = ironwmi_pdu::read_sink(params).map_err(bad)?;
                if count == 0 {
                    results.write_u32(wbem(WbemStatus::WBEM_S_FALSE));
                } else {
                    let events = matches!(*lock(&self.source), Source::Events { .. });
                    let delivery = if events {
                        Delivery::EventPage(Arc::clone(&self.source), count)
                    } else {
                        let Taken { objects, status } = self.context.take(&mut lock(&self.source), count);
                        Delivery::Page(objects, status)
                    };
                    results.write_u32(start_delivery(&self.context, sink, Ok(delivery)));
                }
            }
            ironwmi_pdu::OPNUM_ENUM_CLONE => {
                let (pointer, status) = if self.rewindable() {
                    let copy = Enumerator {
                        context: self.context.clone(),
                        source: Arc::new(Mutex::new(lock(&self.source).clone())),
                        forward_only: false,
                    };
                    let iids = vec![IID_IENUM_WBEM_CLASS_OBJECT, IID_IWBEM_FETCH_SMART_ENUM];
                    let pointer = self
                        .context
                        .export_as(Arc::new(copy), iids, IID_IENUM_WBEM_CLASS_OBJECT)?;
                    (Some(pointer), 0)
                } else {
                    (None, invalid)
                };
                results.write_value(&pointer).map_err(bad)?;
                results.write_u32(status);
            }
            ironwmi_pdu::OPNUM_ENUM_SKIP => {
                let _timeout = params.read_i32().map_err(bad)?;
                let count = params.read_u32().map_err(bad)? as usize;
                let Taken { status, .. } = self.context.take(&mut lock(&self.source), count);
                results.write_u32(wbem(status));
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(())
    }
}

/// `IWbemWCOSmartEnum`: the results of its enumerator as ObjectArrays, each class sent once.
struct SmartEnum {
    context: Context,
    source: Arc<Mutex<Source>>,
    encoder: Mutex<ObjectArrayEncoder>,
}

impl ComObject for SmartEnum {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IWBEM_WCO_SMART_ENUM || opnum != ironwmi_pdu::OPNUM_SMART_ENUM_NEXT {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let _proxy_guid: Uuid = params.read_value().map_err(bad)?;
        let _timeout = params.read_i32().map_err(bad)?;
        let count = params.read_u32().map_err(bad)? as usize;
        let Taken { objects, status } = self.context.take(&mut lock(&self.source), count);
        let buffer = if objects.is_empty() {
            None
        } else {
            let mut encoder = self.encoder.lock().unwrap_or_else(PoisonError::into_inner);
            Some(encoder.encode(&objects).map_err(bad)?)
        };
        results.write_u32(u32::try_from(objects.len()).map_err(bad)?);
        results.write_u32(u32::try_from(buffer.as_ref().map_or(0, Vec::len)).map_err(bad)?);
        results.write_value(&buffer).map_err(bad)?;
        results.write_u32(wbem(status));
        Ok(())
    }
}

/// The result an `IWbemCallResult` holds.
enum Outcome {
    Object(Option<Box<EncodingUnit>>),
    Services(String),
    /// The path of the instance a `PutInstance` wrote.
    Path(String),
    Done,
}

/// `IWbemCallResult` of a semisynchronous call, whose operation is already complete.
struct CallResult {
    context: Context,
    result: WbemResult<Outcome>,
}

impl CallResult {
    fn new(context: Context, result: WbemResult<Outcome>) -> Arc<Self> {
        Arc::new(Self { context, result })
    }

    fn export(self: Arc<Self>) -> Result<MInterfacePointer, u32> {
        let context = self.context.clone();
        context.export(self, IID_IWBEM_CALL_RESULT)
    }

    fn status(&self) -> u32 {
        self.result.as_ref().err().copied().unwrap_or(0)
    }
}

impl ComObject for CallResult {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IWBEM_CALL_RESULT {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let _timeout = params.read_i32().map_err(bad)?;
        match opnum {
            ironwmi_pdu::OPNUM_GET_RESULT_OBJECT => {
                let (object, hresult) = match &self.result {
                    Ok(Outcome::Object(Some(object))) => (Some(class_object_interface(object).map_err(bad)?), 0),
                    Ok(_) => (None, wbem(WbemStatus::WBEM_E_NOT_FOUND)),
                    Err(e) => (None, *e),
                };
                results.write_value(&object).map_err(bad)?;
                results.write_u32(hresult);
            }
            ironwmi_pdu::OPNUM_GET_RESULT_STRING => {
                // MS-WMI 3.1.4.5.2: the path a PutInstance assigned; no result string is an invalid operation.
                let (path, hresult) = match &self.result {
                    Ok(Outcome::Path(path)) if !path.is_empty() => (path.as_str(), 0),
                    Ok(_) => ("", wbem(WbemStatus::WBEM_E_INVALID_OPERATION)),
                    Err(e) => ("", *e),
                };
                Bstr::from(path).write(results).map_err(bad)?;
                results.write_u32(hresult);
            }
            ironwmi_pdu::OPNUM_GET_RESULT_SERVICES => {
                let (services, hresult) = match &self.result {
                    Ok(Outcome::Services(namespace)) => (Some(self.context.services(namespace.clone())?), 0),
                    Ok(_) => (None, wbem(WbemStatus::WBEM_E_INVALID_OPERATION)),
                    Err(e) => (None, *e),
                };
                results.write_value(&services).map_err(bad)?;
                results.write_u32(hresult);
            }
            ironwmi_pdu::OPNUM_GET_CALL_STATUS => {
                results.write_u32(self.status());
                results.write_u32(0);
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(())
    }
}

fn schema_of(xml: &str) -> Option<ClassSchema> {
    ClassSchema::from_element(&ironwmi_wsman::xml::parse(xml).ok()?).ok()
}

fn qualifier(name: &str, value: CimValue) -> Qualifier {
    let cim_type = match &value {
        CimValue::Boolean(_) => CimBaseType::Boolean,
        CimValue::Sint32(_) => CimBaseType::Sint32,
        _ => CimBaseType::String,
    };
    Qualifier::new(name, QualifierFlavor::empty(), cim_type.into(), value)
}

/// A class part named `name` with `properties` (name, type, qualifiers), in declaration order.
fn class_part(name: &str, superclass: Option<&str>, properties: Vec<(String, CimType, Vec<Qualifier>)>) -> ClassPart {
    let mut part = ClassPart {
        name: Some(name.to_owned()),
        derivation: superclass.map(str::to_owned).into_iter().collect(),
        ..ClassPart::default()
    };
    for (order, (property, cim_type, qualifiers)) in properties.into_iter().enumerate() {
        let mut property = Property::new(property, cim_type, u16::try_from(order).unwrap_or(u16::MAX), 0);
        property.qualifiers = qualifiers;
        part.properties.push(property);
    }
    part.sort_properties();
    part
}

fn property_type(property: &PropertySchema) -> CimType {
    if property.embedded {
        CimType {
            base: CimBaseType::Object,
            array: property.ty.array,
        }
    } else {
        property.ty
    }
}

/// The parameters class (`__PARAMETERS`) of a method signature.
fn parameters_class(properties: Vec<(String, CimType, Vec<Qualifier>)>) -> Option<ObjectBlock> {
    if properties.is_empty() {
        return None;
    }
    Some(ObjectBlock::class(ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: class_part("__PARAMETERS", None, properties),
            methods: Vec::new(),
        },
    }))
}

/// Whether the CIM-XML definition of a class says that it has a single instance.
fn is_singleton(definition: &str) -> bool {
    ironwmi_wsman::xml::parse(definition).is_ok_and(|class| {
        class.children_named("QUALIFIER").any(|q| {
            q.attribute("NAME")
                .is_some_and(|name| name.eq_ignore_ascii_case("singleton"))
                && q.child("VALUE")
                    .is_none_or(|v| !v.text.trim().eq_ignore_ascii_case("false"))
        })
    })
}

/// Clients make the path of an instance from its keys.
fn key_qualifier(property: &PropertySchema) -> Option<Qualifier> {
    property.key.then(|| qualifier("key", CimValue::Boolean(true)))
}

/// The `CIMTYPE` qualifier naming the class of a reference (`ref:Class`) or embedded object (`object:Class`).
fn cim_type_qualifier(property: &PropertySchema) -> Option<Qualifier> {
    let class = property.class.as_deref()?;
    let kind = match property_type(property).base {
        CimBaseType::Reference => "ref",
        CimBaseType::Object => "object",
        _ => return None,
    };
    Some(qualifier("CIMTYPE", CimValue::String(format!("{kind}:{class}"))))
}

fn input_signature(method: &ironwmi_wsman::MethodSchema) -> Vec<(String, CimType, Vec<Qualifier>)> {
    method
        .parameters
        .iter()
        .enumerate()
        .filter(|(_, p)| p.input)
        .map(|(id, p)| {
            let id = i32::try_from(id).unwrap_or(i32::MAX);
            (
                p.name.clone(),
                property_type(p),
                [
                    qualifier("ID", CimValue::Sint32(id)),
                    qualifier("In", CimValue::Boolean(true)),
                ]
                .into_iter()
                .chain(cim_type_qualifier(p))
                .collect(),
            )
        })
        .collect()
}

fn output_signature(method: &ironwmi_wsman::MethodSchema) -> Vec<(String, CimType, Vec<Qualifier>)> {
    let out = || vec![qualifier("Out", CimValue::Boolean(true))];
    let mut properties: Vec<_> = method
        .return_type
        .map(|ty| ("ReturnValue".to_owned(), ty, out()))
        .into_iter()
        .collect();
    properties.extend(method.parameters.iter().filter(|p| p.output).map(|p| {
        let qualifiers = out().into_iter().chain(cim_type_qualifier(p)).collect();
        (p.name.clone(), property_type(p), qualifiers)
    }));
    properties
}

/// The superclasses of `schema` that `namespace` defines, nearest first (`__SUPERCLASS` and `__DERIVATION`).
fn ancestors(repository: &Repository, namespace: &str, schema: &ClassSchema) -> Vec<String> {
    let mut chain = Vec::new();
    let mut parent = schema.superclass.clone();
    while let Some(name) = parent.take() {
        if chain.len() > 64 || chain.iter().any(|c: &String| c.eq_ignore_ascii_case(&name)) {
            break;
        }
        let Some(definition) = repository.class(namespace, &name).and_then(schema_of) else {
            break;
        };
        parent = definition.superclass.clone();
        chain.push(definition.name);
    }
    chain
}

/// [`class_from_schema`] with the derivation of the class in `namespace` (the superclasses it defines, then
/// the declared superclass if it defines none) and, as [MS-WMIO] encodes a class, the properties and methods
/// it inherits from them, root class first; the parent part is the superclass.
fn class_with_ancestors(repository: &Repository, namespace: &str, schema: &ClassSchema) -> ClassType {
    let mut class = class_without_parent(repository, namespace, schema);
    if let Some(parent) = class
        .current
        .class
        .derivation
        .first()
        .and_then(|name| repository.class(namespace, name))
        .and_then(schema_of)
    {
        class.parent = class_without_parent(repository, namespace, &parent).current;
    }
    class
}

/// [`class_with_ancestors`] without the parent part.
fn class_without_parent(repository: &Repository, namespace: &str, schema: &ClassSchema) -> ClassType {
    let mut class = class_from_schema(schema);
    let chain = ancestors(repository, namespace, schema);
    if chain.is_empty() {
        return class;
    }
    let depth = u32::try_from(chain.len()).unwrap_or(u32::MAX);
    let own = std::mem::take(&mut class.current.class.properties);
    let mut own_methods = std::mem::take(&mut class.current.methods);
    let mut properties: Vec<Property> = Vec::new();
    let mut methods: Vec<Method> = Vec::new();
    // ClassOfOrigin counts from the root class (0); the class itself is the length of the derivation.
    for (origin, name) in (0..depth).zip(chain.iter().rev()) {
        let Some(ancestor) = repository.class(namespace, name).and_then(schema_of) else {
            continue;
        };
        let ancestor = class_from_schema(&ancestor);
        for mut property in ancestor.current.class.properties {
            if !properties.iter().any(|p| p.name.eq_ignore_ascii_case(&property.name)) {
                property.inherited = true;
                property.class_of_origin = origin;
                properties.push(property);
            }
        }
        for mut method in ancestor.current.methods {
            if let Some(existing) = methods.iter_mut().find(|m| m.name.eq_ignore_ascii_case(&method.name)) {
                method.origin = existing.origin;
                *existing = method;
            } else {
                method.origin = origin;
                methods.push(method);
            }
        }
    }
    let mut own: Vec<Property> = own;
    own.sort_by_key(|p| p.declaration_order);
    for mut property in own {
        property.class_of_origin = depth;
        match properties
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&property.name))
        {
            // A redeclared property keeps its origin and stays inherited.
            Some(existing) => {
                property.inherited = existing.inherited;
                property.class_of_origin = existing.class_of_origin;
                *existing = property;
            }
            None => properties.push(property),
        }
    }
    for method in &mut own_methods {
        method.origin = depth;
    }
    for method in own_methods {
        match methods.iter_mut().find(|m| m.name.eq_ignore_ascii_case(&method.name)) {
            Some(existing) => {
                let origin = existing.origin;
                *existing = Method { origin, ..method };
            }
            None => methods.push(method),
        }
    }
    // Declaration order follows the derivation: the root class's properties first.
    properties.sort_by_key(|p| p.class_of_origin);
    for (order, property) in properties.iter_mut().enumerate() {
        property.declaration_order = u16::try_from(order).unwrap_or(u16::MAX);
    }
    class.current.class.properties = properties;
    class.current.class.sort_properties();
    class.current.class.derivation = chain;
    class.current.methods = methods;
    class
}

/// A class with its methods, from its CIM-XML definition.
fn class_from_schema(schema: &ClassSchema) -> ClassType {
    let properties = schema
        .properties
        .iter()
        .map(|p| {
            let qualifiers = key_qualifier(p).into_iter().chain(cim_type_qualifier(p)).collect();
            (p.name.clone(), property_type(p), qualifiers)
        })
        .collect();
    let methods = schema
        .methods
        .iter()
        .map(|method| Method {
            name: method.name.clone(),
            flags: MethodFlags::empty(),
            origin: 0,
            qualifiers: if method.is_static {
                vec![qualifier("Static", CimValue::Boolean(true))]
            } else {
                Vec::new()
            },
            input: parameters_class(input_signature(method)),
            output: parameters_class(output_signature(method)),
        })
        .collect();
    ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: class_part(&schema.name, schema.superclass.as_deref(), properties),
            methods,
        },
    }
}

/// The type of a value without a class: strings, but date-times, references, embedded objects and arrays keep
/// their kind.
fn untyped(value: &Value) -> CimType {
    let base = |value: &Value| match value {
        Value::DateTime(_) | Value::Interval(_) => CimBaseType::DateTime,
        Value::Reference(_) => CimBaseType::Reference,
        Value::Instance(_) => CimBaseType::Object,
        _ => CimBaseType::String,
    };
    match value {
        Value::Array(items) => CimType {
            base: items.first().map_or(CimBaseType::String, base),
            array: true,
        },
        other => base(other).into(),
    }
}

/// The class of `class` in `namespace`: its definition, or one made from its first instance.
fn class_type(repository: &Repository, namespace: &str, class: &str) -> Option<ClassType> {
    if let Some(schema) = repository.class(namespace, class).and_then(schema_of) {
        return Some(class_with_ancestors(repository, namespace, &schema));
    }
    let instance = repository.instances(namespace, class).next()?;
    let name = instance.class_name.as_deref().unwrap_or(class);
    let properties = instance
        .properties
        .iter()
        .map(|(n, v)| (n.clone(), untyped(v), Vec::new()))
        .collect();
    Some(ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: class_part(name, None, properties),
            methods: Vec::new(),
        },
    })
}

/// `value` as a CIM value of type `ty`; embedded instances become embedded objects.
fn cim_value(repository: &Repository, namespace: &str, value: &Value, ty: CimType) -> Option<CimValue> {
    match value {
        Value::Instance(inner) => Some(CimValue::Object(Box::new(ObjectBlock::instance(to_wmio(
            repository, namespace, inner,
        ))))),
        Value::Array(items) if ty.base == CimBaseType::Object => Some(CimValue::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::Null => Some(CimValue::Null),
                    item => cim_value(repository, namespace, item, CimBaseType::Object.into()),
                })
                .collect::<Option<_>>()?,
        )),
        // Without a NULL among numbers, which the encoding cannot have.
        other => other.to_cim(ty)?.conform(ty).ok(),
    }
}

/// An instance of the repository as a WMIO instance, typed by its class when the repository has it.
fn to_wmio(repository: &Repository, namespace: &str, instance: &Instance) -> InstanceType {
    select_wmio(repository, namespace, instance, None)
}

/// [`to_wmio`] with only the properties that a query selects, in the class too, as Windows does; all of them for `None`.
fn select_wmio(
    repository: &Repository,
    namespace: &str,
    instance: &Instance,
    selected: Option<&[String]>,
) -> InstanceType {
    let class = instance.class_name.as_deref().unwrap_or_default();
    let definition = repository.class(namespace, class);
    let schema = definition.and_then(schema_of);
    let keys = repository.keys(namespace, class);
    let properties = instance
        .properties
        .iter()
        .map(|(name, value)| {
            let ty = schema
                .as_ref()
                .and_then(|s| s.property(name))
                .map_or_else(|| untyped(value), property_type);
            let is_key = keys.iter().any(|key| key.eq_ignore_ascii_case(name));
            let key = is_key.then(|| qualifier("key", CimValue::Boolean(true)));
            (name.clone(), ty, key.into_iter().collect())
        })
        .collect::<Vec<_>>();
    // The class's own properties first (all of them, NULL when the instance does not carry them).
    let mut declared: Vec<(String, CimType, Vec<Qualifier>)> = schema
        .as_ref()
        .map(|s| {
            s.properties
                .iter()
                .map(|p| (p.name.clone(), property_type(p), key_qualifier(p).into_iter().collect()))
                .collect()
        })
        .unwrap_or_default();
    for property in properties {
        if !declared.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&property.0)) {
            declared.push(property);
        }
    }
    if let Some(selected) = selected {
        declared.retain(|(name, _, _)| selected.iter().any(|s| s.eq_ignore_ascii_case(name)));
    }
    let mut wmio = InstanceType::of_class(class_part(
        class,
        schema.as_ref().and_then(|s| s.superclass.as_deref()),
        declared,
    ));
    if keys.is_empty() && definition.is_some_and(is_singleton) {
        let singleton = qualifier("singleton", CimValue::Boolean(true));
        wmio.class.qualifiers.push(singleton);
    }
    for (name, value) in &instance.properties {
        let Some(ty) = wmio.class.property(name).map(|p| p.cim_type) else {
            continue;
        };
        if let Some(value) = cim_value(repository, namespace, value, ty) {
            // A value that does not fit its declared type stays NULL.
            let _ = wmio.set(name, value);
        }
    }
    wmio
}

/// A WMIO instance (an input object) as an instance of the repository.
fn from_wmio(unit: &EncodingUnit, namespace: &str) -> Option<Instance> {
    let Encoding::Instance(instance) = &unit.object.encoding else {
        return None;
    };
    let mut converted = Instance::new(instance.class_name(), "");
    for (name, value) in instance.properties() {
        if let Some(value) = value {
            converted
                .properties
                .push((name.to_owned(), Value::from_cim_in(value, namespace)?));
        }
    }
    Some(converted)
}

/// The output parameters of a call, typed by the method's signature when known; `None` when there are none.
fn output_parameters(
    repository: &Repository,
    namespace: &str,
    method: Option<&ironwmi_wsman::MethodSchema>,
    output: &Instance,
) -> Option<InstanceType> {
    let signature: Vec<(String, CimType, Vec<Qualifier>)> = match method {
        Some(method) => output_signature(method),
        None => output
            .properties
            .iter()
            .map(|(n, v)| (n.clone(), untyped(v), Vec::new()))
            .collect(),
    };
    if signature.is_empty() {
        return None;
    }
    let mut parameters = InstanceType::of_class(class_part("__PARAMETERS", None, signature));
    for (name, value) in &output.properties {
        let Some(ty) = parameters.class.property(name).map(|p| p.cim_type) else {
            continue;
        };
        if let Some(value) = cim_value(repository, namespace, value, ty) {
            let _ = parameters.set(name, value);
        }
    }
    Some(parameters)
}

/// The CIM-XML name of a CIM type.
fn type_name(base: CimBaseType) -> &'static str {
    match base {
        CimBaseType::Sint8 => "sint8",
        CimBaseType::Uint8 => "uint8",
        CimBaseType::Sint16 => "sint16",
        CimBaseType::Uint16 => "uint16",
        CimBaseType::Sint32 => "sint32",
        CimBaseType::Uint32 => "uint32",
        CimBaseType::Sint64 => "sint64",
        CimBaseType::Uint64 => "uint64",
        CimBaseType::Real32 => "real32",
        CimBaseType::Real64 => "real64",
        CimBaseType::Boolean => "boolean",
        CimBaseType::Char16 => "char16",
        CimBaseType::DateTime => "datetime",
        CimBaseType::Reference => "reference",
        CimBaseType::String | CimBaseType::Object => "string",
    }
}

fn find_qualifier<'a>(qualifiers: &'a [Qualifier], name: &str) -> Option<&'a CimValue> {
    qualifiers
        .iter()
        .find(|q| q.name.eq_ignore_ascii_case(name))
        .map(|q| &q.value)
}

fn is_set(qualifiers: &[Qualifier], name: &str) -> bool {
    !matches!(find_qualifier(qualifiers, name), None | Some(CimValue::Boolean(false)))
}

fn true_qualifier(name: &str) -> String {
    format!(r#"<QUALIFIER NAME="{name}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#)
}

/// A property or parameter as CIM-XML (`element` is `PROPERTY` or `PARAMETER`), with `extra` qualifiers.
fn property_xml(element: &str, property: &Property, extra: &[&str]) -> String {
    let name = ironwmi_wsman::xml::escape(&property.name);
    // `CIMTYPE` names the class of a reference (`ref:Class`) or of an embedded object (`object:Class`).
    let class = match find_qualifier(&property.qualifiers, "CIMTYPE") {
        Some(CimValue::String(cim_type)) => cim_type.split_once(':').map(|(_, class)| class.to_owned()),
        _ => None,
    };
    let mut qualifiers: String = extra.iter().map(|q| true_qualifier(q)).collect();
    if is_set(&property.qualifiers, "key") {
        qualifiers.push_str(&true_qualifier("key"));
    }
    let ty = property.cim_type;
    let (tag, attributes) = if ty.base == CimBaseType::Reference {
        let tag = if ty.array { "REFARRAY" } else { "REFERENCE" };
        let class = class.map(|c| format!(r#" REFERENCECLASS="{}""#, ironwmi_wsman::xml::escape(&c)));
        (format!("{element}.{tag}"), class.unwrap_or_default())
    } else {
        if ty.base == CimBaseType::Object {
            qualifiers.push_str(&match &class {
                Some(class) => format!(
                    r#"<QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>{}</VALUE></QUALIFIER>"#,
                    ironwmi_wsman::xml::escape(class)
                ),
                None => true_qualifier("EmbeddedObject"),
            });
        }
        let tag = if ty.array {
            format!("{element}.ARRAY")
        } else {
            element.to_owned()
        };
        let attribute = if element == "PARAMETER" { "PARAMTYPE" } else { "TYPE" };
        (tag, format!(r#" {attribute}="{}""#, type_name(ty.base)))
    };
    format!(r#"<{tag} NAME="{name}"{attributes}>{qualifiers}</{tag}>"#)
}

fn signature(block: Option<&ObjectBlock>) -> Vec<Property> {
    let mut properties = block
        .and_then(ObjectBlock::as_class)
        .map(|class| class.current.class.properties.clone())
        .unwrap_or_default();
    properties.sort_by_key(|p| p.declaration_order);
    properties
}

/// A WMIO class as the CIM-XML `<CLASS>` element that [`Repository::add_class`] takes.
fn class_to_cim_xml(class: &ClassType) -> String {
    let part = &class.current.class;
    let name = ironwmi_wsman::xml::escape(part.name.as_deref().unwrap_or_default());
    let superclass = part
        .derivation
        .first()
        .map(|s| format!(r#" SUPERCLASS="{}""#, ironwmi_wsman::xml::escape(s)))
        .unwrap_or_default();
    let mut xml = format!(r#"<CLASS NAME="{name}"{superclass}>"#);
    let mut properties: Vec<&Property> = part.properties.iter().collect();
    properties.sort_by_key(|p| p.declaration_order);
    for property in properties {
        xml.push_str(&property_xml("PROPERTY", property, &[]));
    }
    for method in &class.current.methods {
        let output = signature(method.output.as_ref());
        let return_type = output
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case("ReturnValue"))
            .map(|p| format!(r#" TYPE="{}""#, type_name(p.cim_type.base)))
            .unwrap_or_default();
        xml.push_str(&format!(
            r#"<METHOD NAME="{}"{return_type}>"#,
            ironwmi_wsman::xml::escape(&method.name)
        ));
        if is_set(&method.qualifiers, "static") {
            xml.push_str(&true_qualifier("Static"));
        }
        let input = signature(method.input.as_ref());
        for parameter in &input {
            let out = output.iter().any(|o| o.name.eq_ignore_ascii_case(&parameter.name));
            let qualifiers: &[&str] = if out { &["In", "Out"] } else { &["In"] };
            xml.push_str(&property_xml("PARAMETER", parameter, qualifiers));
        }
        for parameter in &output {
            if parameter.name.eq_ignore_ascii_case("ReturnValue")
                || input.iter().any(|i| i.name.eq_ignore_ascii_case(&parameter.name))
            {
                continue;
            }
            xml.push_str(&property_xml("PARAMETER", parameter, &["Out"]));
        }
        xml.push_str("</METHOD>");
    }
    xml.push_str("</CLASS>");
    xml
}

/// What an asynchronous operation delivers to its sink.
enum Delivery {
    /// These objects, then the final status.
    Objects(Vec<EncodingUnit>),
    /// The events of a notification query, as they are raised, until the operation is cancelled.
    Events(Source),
    /// A page of `IEnumWbemClassObject::NextAsync`: these objects, then this status (`WBEM_S_FALSE` when the
    /// enumeration ended first).
    Page(Vec<EncodingUnit>, WbemStatus),
    /// A page of `NextAsync` on an event enumerator: `count` events of the source, as they are raised.
    EventPage(Arc<Mutex<Source>>, usize),
    /// The instance `PutInstanceAsync` wrote: its path goes with the final status (`strParam`, MS-WMI
    /// 3.1.4.2.2), as `GetResultString` gives it.
    Written(String),
}

impl Services {
    /// The asynchronous calls ([MS-WMI] 3.1.1.1.3): `None` for another opnum. The operation runs at once, as
    /// its synchronous form; a task then delivers its results to the client's sink (`Indicate`) and its status
    /// (`SetStatus`), calling the sink back through the object resolver its OBJREF names, without
    /// authentication.
    fn asynchronous(
        &self,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Option<Result<(), u32>> {
        use ironwmi_pdu::{
            OPNUM_CANCEL_ASYNC_CALL, OPNUM_CREATE_CLASS_ENUM_ASYNC, OPNUM_CREATE_INSTANCE_ENUM_ASYNC,
            OPNUM_DELETE_CLASS_ASYNC, OPNUM_DELETE_INSTANCE_ASYNC, OPNUM_EXEC_METHOD_ASYNC,
            OPNUM_EXEC_NOTIFICATION_QUERY_ASYNC, OPNUM_EXEC_QUERY_ASYNC, OPNUM_GET_OBJECT_ASYNC, OPNUM_PUT_CLASS_ASYNC,
            OPNUM_PUT_INSTANCE_ASYNC,
        };
        let asynchronous = [
            OPNUM_GET_OBJECT_ASYNC,
            OPNUM_PUT_CLASS_ASYNC,
            OPNUM_DELETE_CLASS_ASYNC,
            OPNUM_CREATE_CLASS_ENUM_ASYNC,
            OPNUM_PUT_INSTANCE_ASYNC,
            OPNUM_DELETE_INSTANCE_ASYNC,
            OPNUM_CREATE_INSTANCE_ENUM_ASYNC,
            OPNUM_EXEC_QUERY_ASYNC,
            OPNUM_EXEC_NOTIFICATION_QUERY_ASYNC,
            OPNUM_EXEC_METHOD_ASYNC,
        ];
        if opnum == OPNUM_CANCEL_ASYNC_CALL {
            return Some(self.cancel(params, results));
        }
        if !asynchronous.contains(&opnum) {
            return None;
        }
        Some((|| {
            let text = |params: &mut NdrDecoder<'_>| Bstr::read(params).map(|b| b.0).map_err(bad);
            let header = |params: &mut NdrDecoder<'_>| -> Result<i32, u32> {
                let flags = params.read_i32().map_err(bad)?;
                let _context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                Ok(flags)
            };
            let objects =
                |result: WbemResult<Option<EncodingUnit>>| result.map(|o| Delivery::Objects(o.into_iter().collect()));
            let done = |result: WbemResult<()>| result.map(|()| Delivery::Objects(Vec::new()));
            let listed = |source: Source| match source {
                Source::Objects { objects, .. } => Delivery::Objects(objects),
                events @ Source::Events { .. } => Delivery::Events(events),
            };
            let delivery = match opnum {
                OPNUM_GET_OBJECT_ASYNC => {
                    let path = text(params)?;
                    header(params)?;
                    objects(self.get_object(&path))
                }
                OPNUM_PUT_CLASS_ASYNC | OPNUM_PUT_INSTANCE_ASYNC => {
                    let object: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                    let flags = header(params)?;
                    if opnum == OPNUM_PUT_CLASS_ASYNC {
                        done(self.put_class(object.as_ref(), flags))
                    } else {
                        self.put_instance(object.as_ref(), flags).map(Delivery::Written)
                    }
                }
                OPNUM_DELETE_CLASS_ASYNC | OPNUM_DELETE_INSTANCE_ASYNC => {
                    let path = text(params)?;
                    header(params)?;
                    done(if opnum == OPNUM_DELETE_CLASS_ASYNC {
                        self.delete_class(&path)
                    } else {
                        self.delete_instance(&path)
                    })
                }
                OPNUM_CREATE_CLASS_ENUM_ASYNC => {
                    let superclass = text(params)?;
                    let flags = header(params)?;
                    self.classes(&superclass, flags).map(listed)
                }
                OPNUM_CREATE_INSTANCE_ENUM_ASYNC => {
                    let class = text(params)?;
                    let flags = header(params)?;
                    Ok(listed(self.instances(&class, flags)))
                }
                OPNUM_EXEC_METHOD_ASYNC => {
                    let path = text(params)?;
                    let method = text(params)?;
                    let _flags = params.read_i32().map_err(bad)?;
                    let context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                    let input: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                    objects(
                        context_values(context.as_ref())
                            .and_then(|context| self.exec_method(&path, &method, input.as_ref(), &context)),
                    )
                }
                _ => {
                    let language = text(params)?;
                    let query = text(params)?;
                    let flags = header(params)?;
                    if !language.eq_ignore_ascii_case("WQL") {
                        Err(wbem(WbemStatus::WBEM_E_INVALID_QUERY_TYPE))
                    } else if opnum == OPNUM_EXEC_QUERY_ASYNC {
                        self.query(&query, flags)
                            .map(|objects| Delivery::Objects(objects.into()))
                    } else {
                        self.notification_query(&query).map(listed)
                    }
                }
            };
            let sink = ironwmi_pdu::read_sink(params).map_err(bad)?;
            // The operation starts: the call succeeds and the outcome, a failure too, goes to the sink.
            results.write_u32(start_delivery(&self.context, sink, delivery));
            Ok(())
        })())
    }

    /// `CancelAsyncCall`: no more deliveries for the operation of the sink; it ends with
    /// `WBEM_E_CALL_CANCELLED`.
    fn cancel(&self, params: &mut NdrDecoder<'_>, results: &mut NdrEncoder) -> Result<(), u32> {
        let sink = ironwmi_pdu::read_sink(params).map_err(bad)?;
        let ipid = sink.std().map(|std| std.ipid);
        let mut operations = self.context.operations.lock().unwrap_or_else(PoisonError::into_inner);
        match ipid.and_then(|ipid| operations.get_mut(&ipid)) {
            Some(cancelled) => {
                *cancelled = true;
                results.write_u32(0);
            }
            None => results.write_u32(wbem(WbemStatus::WBEM_E_INVALID_PARAMETER)),
        }
        Ok(())
    }
}

/// The asynchronous operations a server runs at once.
const MAX_ASYNC_OPERATIONS: usize = 256;

/// Starts delivering `delivery` to `sink` in a task: the HRESULT of the call that starts it.
fn start_delivery(context: &Context, sink: ObjRef, delivery: WbemResult<Delivery>) -> u32 {
    let (Some(std), Some(resolver)) = (sink.std().copied(), callback_resolver(&sink)) else {
        return wbem(WbemStatus::WBEM_E_INVALID_PARAMETER);
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return wbem(WbemStatus::WBEM_E_FAILED);
    };
    {
        let mut operations = context.operations.lock().unwrap_or_else(PoisonError::into_inner);
        // Each runs in its own task until it ends or is cancelled (event subscriptions do not end): bounded, as
        // WinRM bounds its enumerations and subscriptions.
        if operations.len() >= MAX_ASYNC_OPERATIONS {
            return wbem(WbemStatus::WBEM_E_QUOTA_VIOLATION);
        }
        // Operations are known by their sink, which CancelAsyncCall names: one sink, one operation.
        if operations.contains_key(&std.ipid) {
            return wbem(WbemStatus::WBEM_E_INVALID_PARAMETER);
        }
        operations.insert(std.ipid, false);
    }
    runtime.spawn(deliver(context.clone(), sink, std.ipid, resolver, delivery));
    0
}

/// The object resolver a sink's OBJREF names (`saResAddr`, `host[port]` over TCP).
fn callback_resolver(sink: &ObjRef) -> Option<(String, u16)> {
    let ObjRefKind::Standard { resolver_address, .. } = &sink.kind else {
        return None;
    };
    let binding = resolver_address.tcp_binding()?;
    Some((
        binding.network_address.split('[').next()?.to_owned(),
        binding.tcp_port().unwrap_or(135),
    ))
}

/// Delivers the outcome of an asynchronous operation to its sink, then releases it.
async fn deliver(
    context: Context,
    sink: ObjRef,
    ipid: Uuid,
    (host, port): (String, u16),
    delivery: WbemResult<Delivery>,
) {
    if let Err(error) = deliver_to(&context, &sink, ipid, (&host, port), delivery).await {
        tracing::debug!(%error, "delivering to a sink");
    }
    context
        .operations
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&ipid);
}

async fn deliver_to(
    context: &Context,
    sink: &ObjRef,
    ipid: Uuid,
    (host, port): (&str, u16),
    delivery: WbemResult<Delivery>,
) -> Result<(), String> {
    use ironmsrpc_tokio::dcom::{DcomClient, orpc_this};
    use ironwmi_pdu::{Indicate, OPNUM_INDICATE, OPNUM_SET_STATUS, SetStatus, decode_status};

    fn text(error: impl core::fmt::Display) -> String {
        error.to_string()
    }
    let cancelled = || {
        context
            .operations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ipid)
            .copied()
            .unwrap_or(true)
    };
    // Windows calls back as its machine account, then without authentication; this server only does the latter.
    let sink = DcomClient::unauthenticated(host)
        .with_resolver_port(port)
        .unmarshal(sink)
        .await
        .map_err(text)?;
    let call = |opnum: u16, stub: Vec<u8>| {
        let sink = &sink;
        async move {
            let response = sink.call(opnum, &stub).await.map_err(text)?;
            let status = decode_status(&response).map_err(text)?;
            if status.is_error() {
                return Err(format!("the sink answered {status}"));
            }
            Ok::<_, String>(())
        }
    };
    let indicate = |objects: Vec<EncodingUnit>| async {
        call(
            OPNUM_INDICATE,
            Indicate { objects }.request(&orpc_this()).map_err(text)?,
        )
        .await
    };
    let mut param = None;
    let status = match delivery {
        Ok(Delivery::Written(path)) => {
            param = Some(path).filter(|p| !p.is_empty());
            WbemStatus::WBEM_S_NO_ERROR
        }
        Ok(Delivery::Objects(objects)) => {
            for batch in objects.chunks(16) {
                if cancelled() {
                    break;
                }
                indicate(batch.to_vec()).await?;
            }
            if cancelled() {
                WbemStatus::WBEM_E_CALL_CANCELLED
            } else {
                WbemStatus::WBEM_S_NO_ERROR
            }
        }
        Ok(Delivery::Page(objects, status)) => {
            if !objects.is_empty() {
                indicate(objects).await?;
            }
            status
        }
        Ok(Delivery::EventPage(source, count)) => {
            let mut delivered = 0;
            while delivered < count && !cancelled() {
                let taken = context.take(&mut lock(&source), count - delivered);
                if taken.objects.is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                } else {
                    delivered += taken.objects.len();
                    indicate(taken.objects).await?;
                }
            }
            if cancelled() {
                WbemStatus::WBEM_E_CALL_CANCELLED
            } else {
                WbemStatus::WBEM_S_NO_ERROR
            }
        }
        Ok(Delivery::Events(mut source)) => {
            while !cancelled() {
                let taken = context.take(&mut source, 16);
                if taken.objects.is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                } else {
                    indicate(taken.objects).await?;
                }
            }
            WbemStatus::WBEM_E_CALL_CANCELLED
        }
        Err(status) => WbemStatus(status),
    };
    // The operation is over: it can no longer be cancelled.
    context
        .operations
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&ipid);
    call(
        OPNUM_SET_STATUS,
        SetStatus {
            param,
            ..SetStatus::complete(status)
        }
        .request(&orpc_this())
        .map_err(text)?,
    )
    .await?;
    // RemRelease of the references the OBJREF gave.
    sink.release().await.map_err(text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_namespaces() {
        assert_eq!(login_namespace("//./root/cimv2"), "root/cimv2");
        assert_eq!(login_namespace("\\\\SERVER\\ROOT\\CIMV2"), "root/cimv2");
        assert_eq!(login_namespace("root\\cimv2"), "root/cimv2");
    }
}
