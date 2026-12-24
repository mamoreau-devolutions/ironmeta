//! The terminal services client against an in-memory LSM on the test server of ironmsrpc-server: `TermSrvEnumeration`
//! and `TermSrvSession` on one connection, with NTLM packet privacy in NDR20 and NDR64. The server holds the services
//! session, a locked console, a disconnected remote session and the RDP listener, and checks every handle it gets.
//! The remote connection manager and the legacy WinStation interface know the same sessions. `methods` has the methods
//! that came with the messages of the crate; the older ones are here, over NDR itself.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::wildcard_imports
)]

mod methods;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_proxy::{Policy, reoriginate_to};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, sspi_binder};
use ironmsrpc_tsts::*;
use methods::Filter;

/// `HRESULT_FROM_WIN32(ERROR_CTX_WINSTATION_NOT_FOUND)`.
const WINSTATION_NOT_FOUND: u32 = 0x8007_1B6E;
/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`: what opening a session that is gone gives.
const SESSION_GONE: u32 = 0x8007_0002;
/// `S_OK` of a log-off, which is not 0 in Windows.
const LOGGED_OFF: u32 = 0x1000_0000;
/// `E_HANDLE`.
const E_HANDLE: u32 = 0x8007_0006;
/// `E_INVALIDARG`.
const E_INVALIDARG: u32 = 0x8007_0057;
/// `S_FALSE`: the desktop is not locked.
const S_FALSE: u32 = 1;
/// `nca_s_fault_invalid_tag`: what Windows answers for the address of a session without a client.
const INVALID_TAG: u32 = 0x1C00_0006;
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
    Listener,
    /// The session and the events it registered for.
    Notification(i32, u32),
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
    /// Those of the open enumerations.
    filters: Mutex<HashMap<Uuid, Vec<Filter>>>,
    /// This is a Windows that still has all the methods. Otherwise the answers are those of Windows Server 2025.
    old: AtomicBool,
    /// The listener is stopped.
    stopped: AtomicBool,
    /// What happened to the sessions and nobody was told yet.
    events: Mutex<Vec<SessionChange>>,
    /// The handles whose wait for system events was ended.
    ended_waits: Mutex<Vec<Uuid>>,
    /// Something of the above changed, or a handle was closed.
    changed: Condvar,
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
            Some(&h) if kind(h) => {
                handles.remove(&handle.uuid);
                drop(handles);
                self.filters.lock().unwrap().remove(&handle.uuid);
                self.wake();
                true
            }
            _ => false,
        }
    }

    fn act(&self, action: String) {
        self.actions.lock().unwrap().push(action);
    }

    /// Wakes the waits. The lock makes sure that none is between its check and its sleep.
    fn wake(&self) {
        let _events = self.events.lock().unwrap();
        self.changed.notify_all();
    }

    fn happen(&self, session_id: i32, notification: u32) {
        self.events.lock().unwrap().push(SessionChange {
            session_id,
            notification,
        });
        self.changed.notify_all();
    }

    /// Asks `check` with the open handles and the events until it has an answer.
    fn wait_events<R>(&self, check: impl Fn(&HashMap<Uuid, Handle>, &mut Vec<SessionChange>) -> Option<R>) -> R {
        let mut events = self.events.lock().unwrap();
        loop {
            let open = self.handles.lock().unwrap().clone();
            if let Some(answer) = check(&open, &mut events) {
                return answer;
            }
            events = self.changed.wait(events).unwrap();
        }
    }

    fn close_wait(&self, server: &ContextHandle) {
        self.ended_waits.lock().unwrap().push(server.uuid);
        self.wake();
    }

    fn take_closed_wait(&self, server: &ContextHandle) -> bool {
        self.ended_waits
            .lock()
            .unwrap()
            .extract_if(.., |uuid| *uuid == server.uuid)
            .count()
            > 0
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
                if level != 1 || self.0.filters.lock().unwrap().contains_key(&handle.uuid) {
                    return methods::enumeration_service(&self.0, syntax, opnum, stub);
                }
                let mut sessions: Vec<SessionEnumLevel1> = SESSIONS
                    .iter()
                    .filter(|s| s.state != state::LISTEN)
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
            _ => return methods::enumeration_service(&self.0, syntax, opnum, stub),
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
            _ => None,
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
                    e.write_value(&SESSION_GONE).unwrap();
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
                        if opnum == OPNUM_LOGOFF { LOGGED_OFF } else { 0 }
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
            _ => return methods::session_service(&self.0, syntax, opnum, stub),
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
struct ConnectionManager(Arc<Lsm>);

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
                    buffer.resize(ClientInformation::SIZE, 0);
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
            _ => return methods::connection_service(&self.0, call.syntax, opnum, stub),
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
        methods::winstation_service(&self.0, call.syntax, opnum, stub)
    }
}

/// The interfaces that came with the messages of the crate.
struct Typed(SyntaxId, Arc<Lsm>);

impl Service for Typed {
    fn interface(&self) -> SyntaxId {
        self.0
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match self.0 {
            TERMSRV_NOTIFICATION => methods::notification_service(&self.1, call.syntax, opnum, stub),
            RCM_LISTENER => methods::listener_service(&self.1, call.syntax, opnum, stub),
            TSVIP_PUBLIC => methods::vip_service(call.syntax, opnum, stub),
            _ => methods::environment_service(call.syntax, opnum, stub),
        }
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
    assert_eq!(status_of(client.open_session(42).await.unwrap_err()), SESSION_GONE);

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
    assert_eq!(status_of(error), ntstatus::ACCESS_DENIED);
    client.shutdown(shutdown::SHUTDOWN | shutdown::REBOOT).await.unwrap();
    assert_eq!(
        std::mem::take(&mut *lsm.actions.lock().unwrap()),
        ["terminate 1234 7", "shut down 6"]
    );
    // Each handle to the server is closed again, after a failure too.
    assert_eq!(lsm.open_handles(), 0);
}

impl Lsm {
    fn is_old(&self) -> bool {
        self.old.load(Ordering::Relaxed)
    }

    fn take_actions(&self) -> Vec<String> {
        std::mem::take(&mut *self.actions.lock().unwrap())
    }
}

async fn exercise_session_details<T: Transport>(client: &TerminalServicesClient<T>, lsm: &Lsm) {
    let console = client.open_session(1).await.unwrap();
    let services = client.open_session(0).await.unwrap();
    let user = client.user_name(&console).await.unwrap();
    assert_eq!((user.domain.as_str(), user.user_name.as_str()), ("CONTOSO", "alice"));
    let error = client.user_name(&services).await.unwrap_err();
    assert_eq!(status_of(error), methods::NO_USER);
    assert_eq!(client.terminal_name(&console).await.unwrap(), "Console");
    let times = client.times(&console).await.unwrap();
    assert_eq!((times.connect_time.0, times.logon_time.0), (0, LOGON_TIME));
    assert_eq!(times.connect_time.to_system_time(), None);
    assert!(times.logon_time.to_system_time().is_some());
    assert_eq!(client.activity_id(&console).await.unwrap(), methods::ACTIVITY);
    client.connect_session(&services, 1, Some("Passw0rd!")).await.unwrap();
    client.connect_session(&services, 1, None).await.unwrap();
    let error = client.connect_session(&console, 3, None).await.unwrap_err();
    assert_eq!(status_of(error), methods::NO_CLIENT);
    assert_eq!(
        lsm.take_actions(),
        [
            "the client of 1 to 0 with 9 characters",
            "the client of 1 to 0 with 0 characters"
        ]
    );
    client.close_session(&console).await.unwrap();
    client.close_session(&services).await.unwrap();
    assert_eq!(status_of(client.user_name(&console).await.unwrap_err()), E_HANDLE);
    assert_eq!(status_of(client.terminal_name(&console).await.unwrap_err()), E_HANDLE);
    assert_eq!(status_of(client.times(&console).await.unwrap_err()), E_HANDLE);
    assert_eq!(status_of(client.activity_id(&console).await.unwrap_err()), E_HANDLE);

    let asked = [counter::TOTAL_SESSIONS, 99];
    let counters = client.session_counters(&asked).await.unwrap();
    assert_eq!((counters[0].header.succeeded, counters[0].value), (true, 4));
    assert_eq!((counters[1].header.succeeded, counters[1].value), (false, 0));
    assert_eq!(client.logged_on_count().await.unwrap().user_sessions, 2);

    let information = client.session_information_ex(1).await.unwrap();
    assert_eq!(information.is_locked(), Some(true));
    assert_eq!(
        (&*information.session_name, &*information.user_name),
        ("Console", "alice")
    );
    let status = ProtocolStatusEx::from_bytes(&information.protocol_data.unwrap()).unwrap();
    assert_eq!((status.status.input.bytes, status.counters), (77, [5, 6]));
    let error = client.session_information_ex(42).await.unwrap_err();
    assert_eq!(status_of(error), WINSTATION_NOT_FOUND);
}

async fn exercise_filters<T: Transport>(client: &TerminalServicesClient<T>, lsm: &Lsm) {
    let ids = async |filters: &[SessionFilter], level| {
        let sessions = client.filtered_sessions(filters, level).await.unwrap();
        sessions.iter().map(|s| s.session().session_id).collect::<Vec<_>>()
    };
    let disconnected = SessionFilter::State(state::DISCONNECTED);
    assert_eq!(ids(&[], 1).await, [0, 1, 3]);
    // The listeners are not there, and a filter for them changes nothing.
    assert_eq!(ids(&[SessionFilter::State(state::LISTEN)], 1).await, [0, 1, 3]);
    assert_eq!(ids(&[SessionFilter::NotState(state::LISTEN)], 1).await, [0, 1, 3]);
    assert_eq!(ids(&[disconnected], 1).await, [0, 3]);
    assert_eq!(ids(&[SessionFilter::NotState(state::DISCONNECTED)], 2).await, [1]);
    assert_eq!(ids(&[SessionFilter::CallersName], 3).await, [1]);
    let remote_app = SessionFilter::SessionType(terminal_type::REMOTE_APP);
    assert_eq!(ids(&[disconnected, remote_app], 3).await, [3]);
    let sessions = client.filtered_sessions(&[remote_app], 3).await.unwrap();
    let [SessionInfoEx::Level3(bob)] = sessions.as_slice() else {
        panic!("{sessions:?}");
    };
    assert_eq!(bob.session_type, Uuid::default());
    ProtocolStatusEx::from_bytes(bob.protocol_data.as_ref().unwrap()).unwrap();
    // A failure closes the enumeration too.
    let error = client.filtered_sessions(&[disconnected], 4).await.unwrap_err();
    assert_eq!(status_of(error), E_INVALIDARG);
    assert_eq!(lsm.open_handles(), 0);

    let enumeration = client.open_enumeration().await.unwrap();
    let filter = client.open_enumeration().await.unwrap();
    client.filter_by_callers_name(&filter).await.unwrap();
    client.add_filter(&enumeration, &filter).await.unwrap();
    for level in [1, 2, 3] {
        let sessions = client.enumeration_result(&enumeration, level).await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session().name, "Console");
    }
    client.close_enumeration(&filter).await.unwrap();
    client.close_enumeration(&enumeration).await.unwrap();
    let error = client.filter_by_state(&enumeration, 0, false).await.unwrap_err();
    assert_eq!(status_of(error), E_HANDLE);

    let error = client.session_ids(SERVICES_SESSION_POPUP, 3).await.unwrap_err();
    assert_eq!(status_of(error), methods::E_NOTIMPL);
    lsm.old.store(true, Ordering::Relaxed);
    let ids = client.session_ids(SERVICES_SESSION_POPUP, 3).await.unwrap();
    assert_eq!(ids, [0, 1, 3]);
    assert_eq!(status_of(client.session_ids(7, 3).await.unwrap_err()), E_INVALIDARG);
    lsm.old.store(false, Ordering::Relaxed);
    for level in [1, 2] {
        assert_eq!(client.all_sessions(level).await.unwrap().len(), SESSIONS.len());
    }
    assert_eq!(status_of(client.all_sessions(3).await.unwrap_err()), E_INVALIDARG);
    let sessions = client.all_sessions_ex().await.unwrap();
    assert_eq!(sessions[1].user_name.as_ref().unwrap().text, "alice");
    assert_eq!(sessions[0].user_name, None);
}

/// Each wait has a connection of its own, for this server answers the calls of a connection one after the other.
async fn exercise_notifications<T: Transport>(
    client: &TerminalServicesClient<T>,
    waiting: &TerminalServicesClient<T>,
    lsm: &Lsm,
) {
    let short = Duration::from_millis(50);
    client.wait_for_session_state(1, state::ACTIVE, short).await.unwrap();
    let error = client.wait_for_session_state(1, state::DISCONNECTED, short).await;
    assert_eq!(status_of(error.unwrap_err()), methods::TIMEOUT);

    let all = client.register_notification(ALL_SESSIONS, notify::ALL).await.unwrap();
    lsm.happen(3, notify::LOGON);
    lsm.happen(1, notify::LOCK);
    let changes = waiting.wait_notification(&all).await.unwrap();
    assert_eq!(
        changes
            .iter()
            .map(|c| (c.session_id, c.notification))
            .collect::<Vec<_>>(),
        [(3, notify::LOGON), (1, notify::LOCK)]
    );

    // A wait that the client gives up is dropped, and the connection goes on once the server ended it.
    let wait = tokio::time::timeout(short, waiting.wait_notification(&all));
    assert!(wait.await.is_err());
    client.unregister_notification(&all).await.unwrap();
    waiting.logged_on_count().await.unwrap();

    // The end of the registration ends a wait.
    let one = client.register_notification(1, notify::LOCK).await.unwrap();
    let (ended, closed) = tokio::join!(waiting.wait_notification(&one), async {
        tokio::time::sleep(short).await;
        client.unregister_notification(&one).await
    });
    closed.unwrap();
    assert_eq!(status_of(ended.unwrap_err()), E_HANDLE);
    let error = client.unregister_notification(&one).await.unwrap_err();
    assert_eq!(status_of(error), E_HANDLE);
    let error = client.register_notification(42, notify::ALL).await.unwrap_err();
    assert_eq!(status_of(error), WINSTATION_NOT_FOUND);
    assert_eq!(lsm.open_handles(), 0);
}

async fn exercise_connection_data<T: Transport>(client: &RemoteConnectionClient<T>, lsm: &Lsm) {
    let information = client.client_information(3).await.unwrap();
    assert_eq!(&*information.computer_name, "LAPTOP-7");
    let config = client.config_data(3).await.unwrap();
    assert_eq!((&*config.comment, config.user.shadow), ("Desk", 1));
    assert_eq!(client.protocol_status(3).await.unwrap().input.bytes, 77);
    assert_eq!(client.protocol_status_ex(3).await.unwrap().counters, [5, 6]);
    let (status, time) = client.session_protocol_last_input_time(3).await.unwrap();
    assert_eq!((status.input.bytes, time.0), (77, LOGON_TIME));
    let error = client.user_certificates(3).await.unwrap_err();
    assert_eq!(status_of(error), methods::NO_CERTIFICATE);
    let channel = client.query_session_data(3, session_data::VIRTUALDATA, Some(b"rdpdr\0"));
    assert_eq!(status_of(channel.await.unwrap_err()), methods::E_NOTIMPL);
    let device = client
        .query_session_data(3, session_data::DEVICEID, None)
        .await
        .unwrap();
    assert_eq!(device, [0; 2]);
    lsm.old.store(true, Ordering::Relaxed);
    assert_eq!(&*client.config_data(3).await.unwrap().comment, "Desk");
    let certificates = client.user_certificates(3).await.unwrap();
    assert_eq!((certificates.count, certificates.data.as_slice()), (1, &[0x30, 0][..]));
    assert_eq!(&*client.wd_config(3).await.unwrap().prefix, "RDP");
    let channel = client.query_session_data(3, session_data::VIRTUALDATA, Some(b"rdpdr\0"));
    assert_eq!(channel.await.unwrap(), b"rdpdr\0");
    let error = client
        .query_session_data(3, session_data::LICENSE, None)
        .await
        .unwrap_err();
    assert_eq!(status_of(error), E_INVALIDARG);
    for error in [
        client.config_data(1).await.unwrap_err(),
        client.protocol_status(1).await.unwrap_err(),
        client.user_certificates(1).await.unwrap_err(),
        client.wd_config(1).await.unwrap_err(),
    ] {
        assert_eq!(status_of(error), WINSTATION_NOT_FOUND);
    }

    lsm.old.store(false, Ordering::Relaxed);

    let listeners = client.listeners().await.unwrap();
    assert_eq!((listeners[0].id, &*listeners[0].name), (65536, "RDP-Tcp"));
    let listener = client.open_listener("RDP-Tcp").await.unwrap();
    assert!(client.is_listening(&listener).await.unwrap());
    client.stop_listener(&listener).await.unwrap();
    assert!(!client.is_listening(&listener).await.unwrap());
    client.start_listener(&listener).await.unwrap();
    assert!(client.is_listening(&listener).await.unwrap());
    client.close_listener(&listener).await.unwrap();
    assert_eq!(status_of(client.is_listening(&listener).await.unwrap_err()), E_HANDLE);
    let error = client.open_listener("Other").await.unwrap_err();
    assert_eq!(status_of(error), methods::LISTENER_NOT_FOUND);
    assert_eq!(lsm.open_handles(), 0);
}

async fn exercise_information<T: Transport>(client: &WinStationClient<T>, lsm: &Lsm) {
    let sessions = client.sessions().await.unwrap();
    assert_eq!(
        sessions.iter().map(|s| (s.session_id, &*s.name)).collect::<Vec<_>>(),
        [(0, "Services"), (1, "Console"), (3, "RDP-Tcp#3"), (65536, "RDP-Tcp")]
    );
    assert_eq!(client.session_id("console").await.unwrap(), 1);
    assert_eq!(client.session_name(3).await.unwrap(), "RDP-Tcp#3");
    assert_eq!(client.session_name(CURRENT_SESSION).await.unwrap(), "Console");
    let not_found = ntstatus::WINSTATION_NOT_FOUND;
    assert_eq!(status_of(client.session_id("none").await.unwrap_err()), not_found);
    assert_eq!(status_of(client.session_name(42).await.unwrap_err()), not_found);

    let information: WinStationInformation = client.query(1).await.unwrap().unwrap();
    assert_eq!(
        (information.connect_state, &*information.user_name),
        (state::ACTIVE, "alice")
    );
    let bob: ClientInformation = client.query(3).await.unwrap().unwrap();
    assert_eq!(&*bob.computer_name, "LAPTOP-7");
    let config: WinStationConfig = client.query(3).await.unwrap().unwrap();
    assert_eq!(&*config.comment, "Desk");
    let driver: WdConfig = client.query(3).await.unwrap().unwrap();
    assert_eq!(&*driver.prefix, "RDP");
    let load: LoadIndicatorData = client.query(3).await.unwrap().unwrap();
    assert_eq!(load.total_sessions, 4);
    assert_eq!(client.query(1).await.unwrap(), Some(LockedState(true)));
    assert_eq!(client.query(1).await.unwrap(), Some(ActivityId(methods::ACTIVITY)));
    let address: WinStationRemoteAddress = client.query(3).await.unwrap().unwrap();
    assert_eq!(address.0, Some("192.0.2.7:50000".parse().unwrap()));
    let address: WinStationRemoteAddress = client.query(1).await.unwrap().unwrap();
    assert_eq!(address.0, None);
    // A success with nothing, and the classes that are gone.
    assert_eq!(client.query::<PdParams>(3).await.unwrap(), None);
    assert_eq!(client.query::<PdInformation>(3).await.unwrap(), None);
    let error = client.query::<WinStationCreate>(3).await.unwrap_err();
    assert_eq!(status_of(error), methods::INVALID_FUNCTION);
    let error = client.set(1, &BeepInput { sound: 64 }).await.unwrap_err();
    assert_eq!(status_of(error), methods::INVALID_FUNCTION);

    let raw = client.query_information(1, information_class::LOCKED_STATE, vec![0; 4]);
    assert_eq!(raw.await.unwrap(), [1, 0, 0, 0]);
    let raw = client.query_information(1, information_class::LOCKED_STATE, vec![0; 5]);
    assert_eq!(status_of(raw.await.unwrap_err()), methods::WRONG_SIZE);
    let raw = client.query_information(1, information_class::INFORMATION_EX, vec![0; 8]);
    assert_eq!(status_of(raw.await.unwrap_err()), ntstatus::INVALID_INFO_CLASS);

    lsm.old.store(true, Ordering::Relaxed);
    let create: WinStationCreate = client.query(3).await.unwrap().unwrap();
    assert_eq!(create.flags, 1);
    assert_eq!(client.query(3).await.unwrap(), Some(PdInformation::default()));
    assert_eq!(client.query(1).await.unwrap(), Some(DisallowAutoReconnect(true)));
    let params = client.query_with(3, &PdParams::default()).await.unwrap();
    let Some(PdParams::Network(network)) = params else {
        panic!("another driver: {params:?}");
    };
    assert_eq!(&*network.network_name, "tcp");
    let error = client.query_with(3, &PdParams::Console).await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::INVALID_PARAMETER);
    client.set(1, &BeepInput { sound: 64 }).await.unwrap();
    client.send_secure_attention(1).await.unwrap();
    let error = client.set(1, &TraceSettings::default()).await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::INVALID_INFO_CLASS);
    lsm.old.store(false, Ordering::Relaxed);
    assert_eq!(lsm.take_actions(), ["beep 1 64", "secure attention 1"]);
    assert_eq!(lsm.open_handles(), 0);
}

/// The methods that Windows Server 2025 no longer has fail without a status: the error says what it is.
async fn exercise_gone<T: Transport>(client: &WinStationClient<T>, lsm: &Lsm) {
    for result in [
        client.ping().await,
        client.read_registry().await,
        client.reinitialize_security().await,
        client.update_settings(settings_class::LEGACY).await,
        client.shadow(1, None, 3, 0x6A, hot_key::CTRL).await,
        client.shadow_stop(3, true).await,
        client.lan_adapter_name("tcp", 1).await.map(drop),
    ] {
        let error = result.unwrap_err().to_string();
        assert!(error.ends_with(" is not supported by the server"), "{error}");
    }
    let error = client.machine_policy().await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::UNSUCCESSFUL);
    for old in [false, true] {
        let error = client.enumerate_processes(3, old).await.unwrap_err();
        assert_eq!(status_of(error), methods::NOT_IMPLEMENTED);
    }
    assert_eq!(lsm.take_actions(), [""; 0]);
    assert_eq!(lsm.open_handles(), 0);
}

async fn exercise_actions<T: Transport>(client: &WinStationClient<T>, lsm: &Lsm) {
    let message_box = MessageBox {
        title: "Maintenance",
        message: "Save your work",
        style: 0,
        timeout: 5,
        wait: true,
    };
    assert_eq!(client.send_message(1, &message_box).await.unwrap(), IDOK);
    client.rename("RDP-Tcp#3", "Desk").await.unwrap();
    client.connect(3, 1, "Passw0rd!", true).await.unwrap();
    let error = client.connect(1, 3, "", true).await.unwrap_err();
    assert_eq!(status_of(error), methods::NO_CLIENT);
    client.disconnect(3, false).await.unwrap();
    client.reset(3, true).await.unwrap();
    client.shadow(1, None, 3, 0x6A, hot_key::CTRL).await.unwrap();
    client.shadow(1, Some("OTHER"), 3, 0x6A, hot_key::CTRL).await.unwrap();
    client.ping().await.unwrap();
    client.read_registry().await.unwrap();
    client.reinitialize_security().await.unwrap();
    client.update_settings(settings_class::SESSION_DIRECTORY).await.unwrap();
    client.connect_callback(Duration::from_secs(1), &[1, 2]).await.unwrap();
    client.open_session_directory("BROKER").await.unwrap();
    assert_eq!(
        lsm.take_actions(),
        [
            "message 1 Maintenance: Save your work",
            "rename RDP-Tcp#3 to Desk",
            "the client of 1 to 3 with 9 characters",
            "disconnect 3 false",
            "reset 3 true",
            "shadow 3 by 1 at '' 106 2",
            "shadow 3 by 1 at 'OTHER' 106 2",
            "ping",
            "read the registry",
            "read the security",
            "update 1 0",
            "call back 2 [1, 2] 1000",
            "open the directory BROKER",
        ]
    );
    let error = client.reset(42, true).await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::WINSTATION_NOT_FOUND);
    let error = client.shadow_stop(3, true).await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::SHADOW_NOT_RUNNING);
    let error = client.break_point(-2, false).await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::ACCESS_DENIED);

    let legacy = client.legacy_processes().await.unwrap();
    assert_eq!(legacy.len(), 1);
    assert_eq!(legacy[0].information.as_ref().unwrap().name(), Some("notepad.exe"));
    assert_eq!(client.enumerate_processes(3, true).await.unwrap(), [34; 3]);
    assert_eq!(client.enumerate_processes(3, false).await.unwrap(), [36; 3]);
    let sid = client.process_sid(1234, FileTime(LOGON_TIME)).await.unwrap();
    assert_eq!(sid, [1, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0]);
    let sid = client.process_sid(5678, FileTime(0)).await.unwrap();
    assert_eq!(sid.len(), 8 + 4 * usize::from(methods::LONG_SID_PARTS));
    let error = client.process_sid(1234, FileTime(0)).await.unwrap_err();
    assert_eq!(status_of(error), ntstatus::INVALID_PARAMETER);

    let counters = client.counters(&[counter::TOTAL_SESSIONS]).await.unwrap();
    assert_eq!(counters[0].value, 4);
    assert_eq!(client.lan_adapter_name("tcp", 1).await.unwrap(), "Ethernet");
    client.lan_adapter_name("ipx", 1).await.unwrap_err();
    assert!(client.is_help_assistant_session(3).await.unwrap());
    assert!(!client.is_help_assistant_session(1).await.unwrap());
    client.is_help_assistant_session(42).await.unwrap_err();
    assert!(client.check_loop_back(1, 3, "TESTSERVER").await.unwrap());
    assert!(!client.check_loop_back(1, 3, "OTHER").await.unwrap());
    client.check_loop_back(1, 3, "").await.unwrap_err();
    assert_eq!(
        client.machine_policy().await.unwrap().flags1,
        machine_policy::POLICY_SHADOW
    );
    assert_eq!(lsm.open_handles(), 0);
}

async fn exercise_events<T: Transport>(client: &WinStationClient<T>, waiting: &WinStationClient<T>, lsm: &Lsm) {
    let short = Duration::from_millis(50);
    let server = client.open_server().await.unwrap();
    lsm.happen(3, notify::LOGON);
    let events = waiting.wait_system_event(&server, system_event::LOGON).await.unwrap();
    assert_eq!(events, system_event::LOGON);
    // NONE ends the wait of the handle.
    let (events, ended) = tokio::join!(waiting.wait_system_event(&server, system_event::ALL), async {
        tokio::time::sleep(short).await;
        client.wait_system_event(&server, system_event::NONE).await
    });
    assert_eq!((events.unwrap(), ended.unwrap()), (system_event::NONE, 0));
    client.close_server(&server).await.unwrap();
    assert_eq!(lsm.open_handles(), 0);
}

fn ntlm_binder(interfaces: Vec<SyntaxId>, ndr64: bool) -> Binder {
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(interfaces)
        .with_ndr64(ndr64)
        .with_auth_level(AuthLevel::PKT_PRIVACY);
    sspi_binder(config, &credentials, "host/testserver").unwrap()
}

fn authenticator() -> Arc<SspiAuthenticator> {
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    Arc::new(SspiAuthenticator::new("TESTSERVER", users))
}

/// A proxy that ends the authentication of the client and opens its own to the server lets the operations that read
/// pass and refuses those that act; the connection goes on. (A relay that does not end it closes a sealed connection
/// after a refusal.)
async fn exercise_through_proxy(server: &Arc<Server>, lsm: &Lsm) {
    fn refused<R: std::fmt::Debug>(result: ironmsrpc_tokio::Result<R>) {
        match result {
            Err(Error::Fault { status, .. }) => assert_eq!(status, status::ERROR_ACCESS_DENIED),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
    let connect = async |interfaces: Vec<SyntaxId>| {
        let mut policy = Policy::new()
            .allow_operations(TERMSRV_SESSION, TERMSRV_SESSION_READS.iter().copied())
            .allow_operations(TERMSRV_ENUMERATION, TERMSRV_ENUMERATION_READS.iter().copied())
            .allow_operations(RCM_LISTENER, RCM_LISTENER_READS.iter().copied())
            .allow_operations(WINSTATION, WINSTATION_READS.iter().copied());
        let (near, far) = tokio::io::duplex(1 << 16);
        let server = Arc::clone(server);
        tokio::spawn(async move {
            let connect = move |_, interfaces| async move {
                RpcClient::bind(server.connect_in_memory(), ntlm_binder(interfaces, false)).await
            };
            let inbound = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
            reoriginate_to(StreamTransport::new(far), connect, inbound, &mut policy).await
        });
        let binder = ntlm_binder(interfaces, false);
        RpcClient::bind(StreamTransport::new(near), binder).await.unwrap()
    };

    let client = TerminalServicesClient::new(connect(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]).await);
    assert_eq!(client.user_sessions().await.unwrap().len(), 2);
    let session = client.open_session(1).await.unwrap();
    assert_eq!(client.user_name(&session).await.unwrap().user_name, "alice");
    let message_box = MessageBox {
        title: "Title",
        message: "Text",
        style: 0,
        timeout: 1,
        wait: false,
    };
    refused(client.show_message_box(&session, &message_box).await);
    refused(client.disconnect(&session).await);
    refused(client.logoff(&session).await);
    refused(client.connect_session(&session, 3, None).await);
    client.close_session(&session).await.unwrap();

    let client = RemoteConnectionClient::new(connect(vec![RCM_LISTENER]).await);
    let listener = client.open_listener("RDP-Tcp").await.unwrap();
    refused(client.stop_listener(&listener).await);
    refused(client.start_listener(&listener).await);
    assert!(client.is_listening(&listener).await.unwrap());
    client.close_listener(&listener).await.unwrap();

    let client = WinStationClient::new(connect(vec![WINSTATION]).await);
    assert_eq!(client.sessions().await.unwrap().len(), SESSIONS.len());
    assert_eq!(client.query(1).await.unwrap(), Some(LockedState(true)));
    assert_eq!(client.processes().await.unwrap().len(), 1);
    refused(client.set(1, &LockedState(true)).await);
    refused(client.send_message(1, &message_box).await);
    refused(client.rename("Console", "Other").await);
    refused(client.connect(3, 1, "", true).await);
    refused(client.disconnect(1, true).await);
    refused(client.reset(1, true).await);
    refused(client.shutdown(shutdown::REBOOT).await);
    refused(client.shadow(1, None, 3, 0, 0).await);
    refused(client.terminate_process(1234, 0).await);
    refused(client.open_session_directory("BROKER").await);
    assert_eq!(lsm.take_actions(), [""; 0]);
    assert_eq!(lsm.open_handles(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_states_and_handles() {
    let lsm = Arc::new(Lsm::default());
    let services = Services::new(vec![
        Arc::new(Enumeration(Arc::clone(&lsm))) as Arc<dyn Service>,
        Arc::new(SessionService(Arc::clone(&lsm))),
        Arc::new(ConnectionManager(Arc::clone(&lsm))),
        Arc::new(WinStation(Arc::clone(&lsm))),
        Arc::new(Typed(TERMSRV_NOTIFICATION, Arc::clone(&lsm))),
        Arc::new(Typed(RCM_LISTENER, Arc::clone(&lsm))),
        Arc::new(Typed(TSVIP_PUBLIC, Arc::clone(&lsm))),
        Arc::new(Typed(SESSENV_PUBLIC, Arc::clone(&lsm))),
    ]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
    let server = Arc::new(Server::new(services, config));
    exercise_through_proxy(&server, &lsm).await;
    for ndr64 in [false, true] {
        let connect = async |interfaces: Vec<SyntaxId>| {
            let binder = ntlm_binder(interfaces, ndr64);
            RpcClient::bind(server.connect_in_memory(), binder).await.unwrap()
        };
        let lsm_interfaces = [TERMSRV_ENUMERATION, TERMSRV_SESSION, TERMSRV_NOTIFICATION];
        let client = TerminalServicesClient::new(connect(lsm_interfaces.to_vec()).await);
        exercise(&client, &lsm).await;
        exercise_session_details(&client, &lsm).await;
        exercise_filters(&client, &lsm).await;
        let waiting = TerminalServicesClient::new(connect(lsm_interfaces.to_vec()).await);
        exercise_notifications(&client, &waiting, &lsm).await;
        waiting.into_rpc().close().await.unwrap();
        client.into_rpc().close().await.unwrap();

        let client = RemoteConnectionClient::new(connect(vec![RCM_PUBLIC, RCM_LISTENER]).await);
        exercise_clients(&client).await;
        exercise_connection_data(&client, &lsm).await;
        client.into_rpc().close().await.unwrap();

        let client = WinStationClient::new(connect(vec![WINSTATION]).await);
        exercise_server(&client, &lsm).await;
        exercise_information(&client, &lsm).await;
        exercise_gone(&client, &lsm).await;
        lsm.old.store(true, Ordering::Relaxed);
        exercise_actions(&client, &lsm).await;
        lsm.old.store(false, Ordering::Relaxed);
        let waiting = WinStationClient::new(connect(vec![WINSTATION]).await);
        exercise_events(&client, &waiting, &lsm).await;
        waiting.into_rpc().close().await.unwrap();
        client.into_rpc().close().await.unwrap();

        let client = VirtualIpClient::new(connect(vec![TSVIP_PUBLIC]).await);
        let ip = client.session_ip(3).await.unwrap().session_ip;
        assert_eq!(ip.address.0, "192.0.2.9:0".parse().unwrap());
        assert_eq!(ip.physical_address.items, [2; 6]);
        assert_eq!(status_of(client.session_ip(1).await.unwrap_err()), E_INVALIDARG);
        client.into_rpc().close().await.unwrap();

        let client = SessionEnvironmentClient::new(connect(vec![SESSENV_PUBLIC]).await);
        let (view, ask) = (ShadowControl::View, ShadowPermission::RequestPermission);
        let (answer, invitation) = client.shadow(1, view, ask).await.unwrap();
        assert_eq!((answer, invitation.as_str()), (ShadowAnswer::Allow, "<E/>"));
        let (answer, invitation) = client.shadow(3, view, ask).await.unwrap();
        assert_eq!((answer, invitation.as_str()), (ShadowAnswer::Decline, ""));
        let (answer, _) = client.shadow(1, view, ShadowPermission::Silent).await.unwrap();
        assert_eq!(answer, ShadowAnswer::PolicyPermissionRequired);
        let error = client.shadow(42, view, ask).await.unwrap_err();
        assert_eq!(status_of(error), WINSTATION_NOT_FOUND);

        let take = ShadowControl::TakeControl;
        let invitation = client.request_shadow(100, take, ask).await.unwrap();
        assert_eq!(invitation.authentication(), "secret");
        assert_eq!(invitation.listeners()[0].endpoint, ShadowEndpoint::Port(49751));
        for (session, expected) in [
            (101, ShadowRefusal::Declined),
            (102, ShadowRefusal::PermissionRequired),
            (103, ShadowRefusal::Disabled),
            (104, ShadowRefusal::ViewOnly),
            (105, ShadowRefusal::ViewOnlyPermissionRequired),
            (106, ShadowRefusal::AlreadyControlled),
            (107, ShadowRefusal::Unknown(7)),
        ] {
            match client.request_shadow(session, take, ask).await {
                Err(ShadowError::Refused(refusal)) => assert_eq!(refusal, expected),
                other => panic!("{other:?}"),
            }
        }
        let unusable = client.request_shadow(1, view, ask).await;
        assert!(
            matches!(unusable, Err(ShadowError::Invitation(InvitationError::Missing("A")))),
            "{unusable:?}"
        );
        match client.request_shadow(42, view, ask).await {
            Err(ShadowError::Rpc(error)) => assert_eq!(status_of(error), WINSTATION_NOT_FOUND),
            other => panic!("{other:?}"),
        }
        client.into_rpc().close().await.unwrap();
    }
}
