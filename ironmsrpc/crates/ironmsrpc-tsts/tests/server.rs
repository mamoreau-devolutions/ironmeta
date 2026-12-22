//! The terminal services client against an in-memory LSM on the test server of ironmsrpc-server: `TermSrvEnumeration`
//! and `TermSrvSession` on one connection, with NTLM packet privacy in NDR20 and NDR64. The server holds the services
//! session, a locked console, a disconnected remote session and the RDP listener, and checks every handle it gets.
//! The remote connection manager and the legacy WinStation interface know the same sessions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, Transport, sspi_binder};
use ironmsrpc_tsts::{
    LsmSessionInformation, MAX_PROCESSES, MessageBox, OPNUM_CLOSE_ENUM, OPNUM_CLOSE_SERVER, OPNUM_CLOSE_SESSION,
    OPNUM_DISCONNECT, OPNUM_GET_ALL_PROCESSES, OPNUM_GET_CLIENT_DATA, OPNUM_GET_ENUM_RESULT, OPNUM_GET_LAST_INPUT_TIME,
    OPNUM_GET_REMOTE_ADDRESS, OPNUM_GET_SESSION_INFORMATION, OPNUM_GET_SESSION_TYPE, OPNUM_GET_STATE,
    OPNUM_IS_SESSION_DESKTOP_LOCKED, OPNUM_LOGOFF, OPNUM_OPEN_ENUM, OPNUM_OPEN_SERVER, OPNUM_OPEN_SESSION,
    OPNUM_SHOW_MESSAGE_BOX, OPNUM_SHUTDOWN_SYSTEM, OPNUM_TERMINATE_PROCESS, ProcessInformation, RCM_PUBLIC,
    RemoteConnectionClient, ServerProcess, SessionEnumLevel1, TERMSRV_ENUMERATION, TERMSRV_SESSION,
    TerminalServicesClient, WINSTATION, WinStationClient, encode_enum_result, encode_remote_address, session_type,
    shutdown, state,
};

/// `HRESULT_FROM_WIN32(ERROR_CTX_WINSTATION_NOT_FOUND)`.
const WINSTATION_NOT_FOUND: u32 = 0x8007_1B6E;
/// `E_HANDLE`.
const E_HANDLE: u32 = 0x8007_0006;
/// `E_INVALIDARG`.
const E_INVALIDARG: u32 = 0x8007_0057;
/// `S_FALSE`: the desktop is not locked.
const S_FALSE: u32 = 1;
/// `nca_s_fault_invalid_tag`: what Windows answers for the address of a session without a client.
const INVALID_TAG: u32 = 0x1C00_0006;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const IDOK: u32 = 1;
/// The box is shown, and the server did not wait.
const IDASYNC: u32 = 32001;
const LOGON_TIME: i64 = 133_000_000_000_000_000;

struct Session {
    id: i32,
    state: i32,
    name: &'static str,
    session_type: u32,
    user: Option<(&'static str, &'static str)>,
    terminal: Option<&'static str>,
    locked: bool,
}

const SESSIONS: &[Session] = &[
    Session {
        id: 0,
        state: state::DISCONNECTED,
        name: "Services",
        session_type: session_type::SERVICES,
        user: None,
        terminal: None,
        locked: false,
    },
    Session {
        id: 1,
        state: state::ACTIVE,
        name: "Console",
        session_type: session_type::REGULAR_DESKTOP,
        user: Some(("CONTOSO", "alice")),
        terminal: None,
        locked: true,
    },
    Session {
        id: 3,
        state: state::DISCONNECTED,
        name: "RDP-Tcp#3",
        session_type: session_type::REMOTE_APP,
        user: Some(("CONTOSO", "bob")),
        terminal: Some("LAPTOP-7"),
        locked: false,
    },
    Session {
        id: 65536,
        state: state::LISTEN,
        name: "RDP-Tcp",
        session_type: session_type::LISTENER,
        user: None,
        terminal: None,
        locked: false,
    },
];

fn session(id: i32) -> Option<&'static Session> {
    SESSIONS.iter().find(|s| s.id == id)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Handle {
    Enumeration,
    Session(i32),
    Server,
}

/// The LSM state both interfaces share: the open handles.
#[derive(Default)]
struct Lsm {
    handles: Mutex<HashMap<Uuid, Handle>>,
    next: AtomicU32,
    /// The next enumeration lists a session that ends right after.
    ending: AtomicBool,
    /// What was done to the sessions and to the server, in order.
    actions: Mutex<Vec<String>>,
}

impl Lsm {
    fn open(&self, handle: Handle) -> ContextHandle {
        let n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let uuid = Uuid::new(n, 0x4C53, 0x4D00, [0x80, 0, 0, 0, 0, 0, 0, 3]);
        self.handles.lock().unwrap().insert(uuid, handle);
        ContextHandle { attributes: 0, uuid }
    }

    fn get(&self, handle: &ContextHandle) -> Option<Handle> {
        self.handles.lock().unwrap().get(&handle.uuid).copied()
    }

    fn close(&self, handle: &ContextHandle, kind: fn(Handle) -> bool) -> bool {
        let mut handles = self.handles.lock().unwrap();
        match handles.get(&handle.uuid) {
            Some(&h) if kind(h) => handles.remove(&handle.uuid).is_some(),
            _ => false,
        }
    }

    fn act(&self, action: String) {
        self.actions.lock().unwrap().push(action);
    }

    fn open_handles(&self) -> usize {
        self.handles.lock().unwrap().len()
    }
}

fn decode_error(_: DecodeError) -> u32 {
    status::RPC_X_BAD_STUB_DATA
}

struct Enumeration(Arc<Lsm>);

impl Enumeration {
    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        match opnum {
            OPNUM_OPEN_ENUM => {
                e.write_value(&self.0.open(Handle::Enumeration)).unwrap();
                e.write_value(&0u32).unwrap();
            }
            OPNUM_CLOSE_ENUM => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                let closed = self.0.close(&handle, |h| h == Handle::Enumeration);
                e.write_value(&if closed { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&if closed { 0 } else { E_HANDLE }).unwrap();
            }
            OPNUM_GET_ENUM_RESULT => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                let level: u32 = d.read_value().map_err(decode_error)?;
                if self.0.get(&handle) != Some(Handle::Enumeration) {
                    return Ok(encode_enum_result(syntax, &[], E_HANDLE).unwrap());
                }
                if level != 1 {
                    return Ok(encode_enum_result(syntax, &[], E_INVALIDARG).unwrap());
                }
                let mut sessions: Vec<SessionEnumLevel1> = SESSIONS
                    .iter()
                    .map(|s| {
                        let mut name = [0u16; 33];
                        for (slot, unit) in name.iter_mut().zip(s.name.encode_utf16()) {
                            *slot = unit;
                        }
                        SessionEnumLevel1 {
                            session_id: s.id,
                            state: s.state,
                            name,
                        }
                    })
                    .collect();
                if self.0.ending.swap(false, Ordering::Relaxed) {
                    sessions.insert(
                        0,
                        SessionEnumLevel1 {
                            session_id: 9,
                            state: state::ACTIVE,
                            name: [0; 33],
                        },
                    );
                }
                return Ok(encode_enum_result(syntax, &sessions, 0).unwrap());
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

impl Service for Enumeration {
    fn interface(&self) -> SyntaxId {
        TERMSRV_ENUMERATION
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.dispatch(call.syntax, opnum, stub)
    }
}

struct SessionService(Arc<Lsm>);

impl SessionService {
    fn session_of(&self, handle: &ContextHandle) -> Option<&'static Session> {
        match self.0.get(handle)? {
            Handle::Session(id) => session(id),
            Handle::Enumeration | Handle::Server => None,
        }
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        match opnum {
            OPNUM_OPEN_SESSION => {
                let id: i32 = d.read_value().map_err(decode_error)?;
                if session(id).is_some() {
                    e.write_value(&self.0.open(Handle::Session(id))).unwrap();
                    e.write_value(&0u32).unwrap();
                } else {
                    e.write_value(&ContextHandle::default()).unwrap();
                    e.write_value(&WINSTATION_NOT_FOUND).unwrap();
                }
            }
            OPNUM_CLOSE_SESSION => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                let closed = self.0.close(&handle, |h| matches!(h, Handle::Session(_)));
                e.write_value(&if closed { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&if closed { 0 } else { E_HANDLE }).unwrap();
            }
            OPNUM_GET_STATE => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                match self.session_of(&handle) {
                    Some(s) => {
                        e.write_value(&s.state).unwrap();
                        e.write_value(&0u32).unwrap();
                    }
                    None => {
                        e.write_value(&0i32).unwrap();
                        e.write_value(&E_HANDLE).unwrap();
                    }
                }
            }
            OPNUM_IS_SESSION_DESKTOP_LOCKED => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                let result = match self.session_of(&handle) {
                    Some(s) if s.locked => 0,
                    Some(_) => S_FALSE,
                    None => E_HANDLE,
                };
                e.write_value(&result).unwrap();
            }
            OPNUM_LOGOFF | OPNUM_DISCONNECT => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                let status = match self.session_of(&handle) {
                    Some(s) => {
                        let action = if opnum == OPNUM_LOGOFF { "log off" } else { "disconnect" };
                        self.0.act(format!("{action} {}", s.id));
                        0
                    }
                    None => E_HANDLE,
                };
                e.write_value(&status).unwrap();
            }
            OPNUM_SHOW_MESSAGE_BOX => {
                let handle: ContextHandle = d.read_value().map_err(decode_error)?;
                let title: WideString = d.read_value().map_err(decode_error)?;
                let message: WideString = d.read_value().map_err(decode_error)?;
                let [style, timeout, do_not_wait]: [u32; 3] = d.read_value().map_err(decode_error)?;
                let (response, status) = match self.session_of(&handle) {
                    Some(s) => {
                        self.0
                            .act(format!("show {} {}: {} {style} {timeout}", s.id, title.0, message.0));
                        (if do_not_wait == 0 { IDOK } else { IDASYNC }, 0)
                    }
                    None => (0, E_HANDLE),
                };
                e.write_value(&response).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_GET_SESSION_TYPE => {
                let id: i32 = d.read_value().map_err(decode_error)?;
                match session(id) {
                    Some(s) => {
                        e.write_value(&s.session_type).unwrap();
                        e.write_value(&0u32).unwrap();
                    }
                    None => {
                        e.write_value(&session_type::UNKNOWN).unwrap();
                        e.write_value(&WINSTATION_NOT_FOUND).unwrap();
                    }
                }
            }
            OPNUM_GET_SESSION_INFORMATION => {
                let id: i32 = d.read_value().map_err(decode_error)?;
                let (information, status) = match session(id) {
                    Some(s) => (information(s), 0),
                    None => (LsmSessionInformation::default(), WINSTATION_NOT_FOUND),
                };
                e.write_value(&information).unwrap();
                e.write_value(&status).unwrap();
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

fn information(s: &Session) -> LsmSessionInformation {
    let logged_on = s.user.is_some();
    LsmSessionInformation {
        user_name: Some(WideString::from(s.user.map_or("", |(_, u)| u))),
        domain: Some(WideString::from(s.user.map_or("", |(d, _)| d))),
        terminal_name: s.terminal.map(WideString::from),
        session_state: s.state,
        desktop_locked: u32::from(s.locked),
        connect_time: if logged_on { LOGON_TIME + 10_000_000 } else { 0 },
        disconnect_time: if s.state == state::DISCONNECTED && logged_on {
            LOGON_TIME + 36_000_000_000
        } else {
            0
        },
        logon_time: if logged_on { LOGON_TIME } else { 0 },
    }
}

impl Service for SessionService {
    fn interface(&self) -> SyntaxId {
        TERMSRV_SESSION
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.dispatch(call.syntax, opnum, stub)
    }
}

/// `RCMPublic`: only bob's session has a client.
struct ConnectionManager;

impl Service for ConnectionManager {
    fn interface(&self) -> SyntaxId {
        RCM_PUBLIC
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let id: i32 = NdrDecoder::new(call.syntax, stub).read_value().map_err(decode_error)?;
        let terminal = session(id).and_then(|s| s.terminal);
        let status = if terminal.is_some() { 0 } else { WINSTATION_NOT_FOUND };
        let mut e = NdrEncoder::new(call.syntax);
        match opnum {
            OPNUM_GET_CLIENT_DATA => {
                let buffer = terminal.map(|name| {
                    let mut buffer = vec![0u8; 4];
                    buffer.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
                    buffer.resize(1268, 0);
                    buffer
                });
                let length = buffer.as_ref().map_or(0, |b| u32::try_from(b.len()).unwrap());
                e.write_value(&buffer).unwrap();
                e.write_value(&length).unwrap();
            }
            OPNUM_GET_LAST_INPUT_TIME => e.write_value(&LOGON_TIME).unwrap(),
            OPNUM_GET_REMOTE_ADDRESS if terminal.is_none() => return Err(INVALID_TAG),
            OPNUM_GET_REMOTE_ADDRESS => {
                return Ok(encode_remote_address(call.syntax, "192.0.2.7:50000".parse().unwrap(), 0).unwrap());
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        e.write_value(&status).unwrap();
        Ok(e.into_inner())
    }
}

/// `IcaApi`, with a process that may be ended and one that may not.
struct WinStation(Arc<Lsm>);

impl Service for WinStation {
    fn interface(&self) -> SyntaxId {
        WINSTATION
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        if opnum == OPNUM_OPEN_SERVER {
            e.write_value(&0u32).unwrap();
            e.write_value(&self.0.open(Handle::Server)).unwrap();
            e.write_value(&true).unwrap();
            return Ok(e.into_inner());
        }
        let handle: ContextHandle = d.read_value().map_err(decode_error)?;
        if self.0.get(&handle) != Some(Handle::Server) {
            return Err(status::RPC_X_BAD_STUB_DATA);
        }
        if opnum == OPNUM_CLOSE_SERVER {
            self.0.close(&handle, |h| h == Handle::Server);
            e.write_value(&0u32).unwrap();
            e.write_value(&true).unwrap();
            return Ok(e.into_inner());
        }
        let first: u32 = d.read_value().map_err(decode_error)?;
        let second: u32 = d.read_value().map_err(decode_error)?;
        let mut status = 0;
        match opnum {
            OPNUM_GET_ALL_PROCESSES => {
                assert_eq!((first, second), (0, MAX_PROCESSES));
                let process = ServerProcess {
                    information: Some(ProcessInformation {
                        image_name: "notepad.exe\0".into(),
                        process_id: 1234,
                        session_id: 3,
                        ..ProcessInformation::default()
                    }),
                    ..ServerProcess::default()
                };
                e.write_value(&0u32).unwrap();
                e.write_value(&1u32).unwrap();
                e.write_value(&Some(vec![process])).unwrap();
                e.write_value(&true).unwrap();
                return Ok(e.into_inner());
            }
            OPNUM_TERMINATE_PROCESS if first != 1234 => status = STATUS_ACCESS_DENIED,
            OPNUM_TERMINATE_PROCESS => self.0.act(format!("terminate {first} {second}")),
            OPNUM_SHUTDOWN_SYSTEM => {
                assert_eq!(first, u32::MAX);
                self.0.act(format!("shut down {second}"));
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        e.write_value(&status).unwrap();
        e.write_value(&(status == 0)).unwrap();
        Ok(e.into_inner())
    }
}

/// A session ID with its domain, user and client names.
type UserRow = (i32, Option<String>, Option<String>, Option<String>);

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

async fn exercise<T: Transport>(client: &TerminalServicesClient<T>, lsm: &Lsm) {
    let sessions = client.sessions().await.unwrap();
    let listed: Vec<(i32, i32, &str)> = sessions
        .iter()
        .map(|s| (s.session_id, s.state, s.name.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            (0, state::DISCONNECTED, "Services"),
            (1, state::ACTIVE, "Console"),
            (3, state::DISCONNECTED, "RDP-Tcp#3"),
            (65536, state::LISTEN, "RDP-Tcp"),
        ]
    );
    // The enumeration handle is closed again.
    assert_eq!(lsm.open_handles(), 0);

    // One of the sessions listed is gone when its information is asked: it hid the others.
    lsm.ending.store(true, Ordering::Relaxed);
    let users = client.user_sessions().await.unwrap();
    let users: Vec<UserRow> = users
        .iter()
        .map(|u| {
            (
                u.session.session_id,
                u.information.domain.as_ref().map(|s| s.0.clone()),
                u.information.user_name.as_ref().map(|s| s.0.clone()),
                u.information.terminal_name.as_ref().map(|s| s.0.clone()),
            )
        })
        .collect();
    assert_eq!(
        users,
        [
            (1, Some("CONTOSO".into()), Some("alice".into()), None),
            (3, Some("CONTOSO".into()), Some("bob".into()), Some("LAPTOP-7".into())),
        ]
    );

    let bob = client.session_information(3).await.unwrap();
    assert_eq!(bob.session_state, state::DISCONNECTED);
    assert_eq!(bob.logon_time, LOGON_TIME);
    assert!(bob.disconnect_time > bob.connect_time);
    assert_eq!(bob.desktop_locked, 0);
    let missing = client.session_information(42).await.unwrap_err();
    assert_eq!(status_of(missing), WINSTATION_NOT_FOUND);

    assert_eq!(client.session_type(1).await.unwrap(), session_type::REGULAR_DESKTOP);
    assert_eq!(client.session_type(3).await.unwrap(), session_type::REMOTE_APP);
    assert_eq!(client.session_type(65536).await.unwrap(), session_type::LISTENER);
    assert_eq!(
        status_of(client.session_type(42).await.unwrap_err()),
        WINSTATION_NOT_FOUND
    );

    let console = client.open_session(1).await.unwrap();
    let remote = client.open_session(3).await.unwrap();
    assert_ne!(console, remote);
    assert_eq!(lsm.open_handles(), 2);
    assert_eq!(client.state(&console).await.unwrap(), state::ACTIVE);
    assert_eq!(client.state(&remote).await.unwrap(), state::DISCONNECTED);
    assert!(client.is_desktop_locked(&console).await.unwrap());
    assert!(!client.is_desktop_locked(&remote).await.unwrap());
    assert_eq!(
        status_of(client.open_session(42).await.unwrap_err()),
        WINSTATION_NOT_FOUND
    );

    let message_box = MessageBox {
        title: "Maintenance",
        message: "Save your work",
        style: 0x40,
        timeout: 30,
        wait: true,
    };
    assert_eq!(client.show_message_box(&console, &message_box).await.unwrap(), IDOK);
    let no_wait = MessageBox {
        wait: false,
        ..message_box
    };
    assert_eq!(client.show_message_box(&console, &no_wait).await.unwrap(), IDASYNC);
    client.disconnect(&console).await.unwrap();
    client.logoff(&remote).await.unwrap();
    assert_eq!(
        std::mem::take(&mut *lsm.actions.lock().unwrap()),
        [
            "show 1 Maintenance: Save your work 64 30",
            "show 1 Maintenance: Save your work 64 30",
            "disconnect 1",
            "log off 3",
        ]
    );

    client.close_session(&console).await.unwrap();
    // A closed handle is refused, and closing it twice fails.
    assert_eq!(status_of(client.state(&console).await.unwrap_err()), E_HANDLE);
    assert_eq!(status_of(client.logoff(&console).await.unwrap_err()), E_HANDLE);
    assert_eq!(status_of(client.disconnect(&console).await.unwrap_err()), E_HANDLE);
    assert!(!client.is_desktop_locked(&console).await.unwrap());
    assert_eq!(status_of(client.close_session(&console).await.unwrap_err()), E_HANDLE);
    client.close_session(&remote).await.unwrap();
    assert_eq!(lsm.open_handles(), 0);

    // An opnum outside both interfaces is a fault.
    match client.rpc().call(&TERMSRV_SESSION, 99, None, &[]).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, status::NCA_S_OP_RNG_ERROR),
        other => panic!("expected a fault, got {other:?}"),
    }
}

async fn exercise_clients<T: Transport>(client: &RemoteConnectionClient<T>) {
    assert_eq!(client.session_client(3).await.unwrap().computer_name, "LAPTOP-7");
    assert_eq!(client.last_input_time(3).await.unwrap(), LOGON_TIME);
    assert_eq!(
        client.remote_address(3).await.unwrap(),
        "192.0.2.7:50000".parse().unwrap()
    );
    let error = client.session_client(1).await.unwrap_err();
    assert_eq!(status_of(error), WINSTATION_NOT_FOUND);
    assert!(matches!(
        client.remote_address(1).await,
        Err(Error::Fault {
            status: INVALID_TAG,
            ..
        })
    ));
}

async fn exercise_server<T: Transport>(client: &WinStationClient<T>, lsm: &Lsm) {
    let processes = client.processes().await.unwrap();
    let names: Vec<_> = processes
        .iter()
        .filter_map(|p| p.information.as_ref()?.name())
        .collect();
    assert_eq!(names, ["notepad.exe"]);
    client.terminate_process(1234, 7).await.unwrap();
    let error = client.terminate_process(4, 7).await.unwrap_err();
    assert_eq!(status_of(error), STATUS_ACCESS_DENIED);
    client.shutdown(shutdown::SHUTDOWN | shutdown::REBOOT).await.unwrap();
    assert_eq!(
        std::mem::take(&mut *lsm.actions.lock().unwrap()),
        ["terminate 1234 7", "shut down 6"]
    );
    // Each handle to the server is closed again, after a failure too.
    assert_eq!(lsm.open_handles(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_states_and_handles() {
    let lsm = Arc::new(Lsm::default());
    let services = Services::new(vec![
        Arc::new(Enumeration(Arc::clone(&lsm))) as Arc<dyn Service>,
        Arc::new(SessionService(Arc::clone(&lsm))),
        Arc::new(ConnectionManager),
        Arc::new(WinStation(Arc::clone(&lsm))),
    ]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let (address, _task) = Server::new(services, config).spawn_local().await.unwrap();
    for ndr64 in [false, true] {
        let connect = async |interfaces: Vec<SyntaxId>| {
            let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
            credentials.package = AuthPackage::Ntlm;
            let config = BindConfig::new(interfaces)
                .with_ndr64(ndr64)
                .with_auth_level(AuthLevel::PKT_PRIVACY);
            let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
            RpcClient::connect_tcp("127.0.0.1", address.port(), binder)
                .await
                .unwrap()
        };
        let client = TerminalServicesClient::new(connect(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]).await);
        exercise(&client, &lsm).await;
        client.into_rpc().close().await.unwrap();
        let client = RemoteConnectionClient::new(connect(vec![RCM_PUBLIC]).await);
        exercise_clients(&client).await;
        client.into_rpc().close().await.unwrap();
        let client = WinStationClient::new(connect(vec![WINSTATION]).await);
        exercise_server(&client, &lsm).await;
        client.into_rpc().close().await.unwrap();
    }
}
