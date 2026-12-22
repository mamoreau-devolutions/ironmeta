//! The terminal services client against an in-memory LSM on the test server of ironmsrpc-server: `TermSrvEnumeration`
//! and `TermSrvSession` on one connection, with NTLM packet privacy in NDR20 and NDR64. The server holds the services
//! session, a locked console, a disconnected remote session and the RDP listener, and checks every handle it gets.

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
    LsmSessionInformation, OPNUM_CLOSE_ENUM, OPNUM_CLOSE_SESSION, OPNUM_GET_ENUM_RESULT, OPNUM_GET_SESSION_INFORMATION,
    OPNUM_GET_SESSION_TYPE, OPNUM_GET_STATE, OPNUM_IS_SESSION_DESKTOP_LOCKED, OPNUM_OPEN_ENUM, OPNUM_OPEN_SESSION,
    SessionEnumLevel1, TERMSRV_ENUMERATION, TERMSRV_SESSION, TerminalServicesClient, encode_enum_result, session_type,
    state,
};

/// `HRESULT_FROM_WIN32(ERROR_CTX_WINSTATION_NOT_FOUND)`.
const WINSTATION_NOT_FOUND: u32 = 0x8007_1B6E;
/// `E_HANDLE`.
const E_HANDLE: u32 = 0x8007_0006;
/// `E_INVALIDARG`.
const E_INVALIDARG: u32 = 0x8007_0057;
/// `S_FALSE`: the desktop is not locked.
const S_FALSE: u32 = 1;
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
}

/// The LSM state both interfaces share: the open handles.
#[derive(Default)]
struct Lsm {
    handles: Mutex<HashMap<Uuid, Handle>>,
    next: AtomicU32,
    /// The next enumeration lists a session that ends right after.
    ending: AtomicBool,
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
            Handle::Enumeration => None,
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

    client.close_session(&console).await.unwrap();
    // A closed handle is refused, and closing it twice fails.
    assert_eq!(status_of(client.state(&console).await.unwrap_err()), E_HANDLE);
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

#[tokio::test(flavor = "multi_thread")]
async fn sessions_states_and_handles() {
    let lsm = Arc::new(Lsm::default());
    let services = Services::new(vec![
        Arc::new(Enumeration(Arc::clone(&lsm))) as Arc<dyn Service>,
        Arc::new(SessionService(Arc::clone(&lsm))),
    ]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let (address, _task) = Server::new(services, config).spawn_local().await.unwrap();
    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::connect_tcp("127.0.0.1", address.port(), binder)
            .await
            .unwrap();
        let client = TerminalServicesClient::new(rpc);
        exercise(&client, &lsm).await;
        client.into_rpc().close().await.unwrap();
    }
}
