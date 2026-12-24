//! `server_sessions` against a server with a console session, a remote one and one that ends while it is read, over a
//! connection for each pipe. The server may refuse a pipe or a call, as Windows does to a user without rights.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncode, NdrEncoder, NdrEnum, RpcSid, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, Transport, sspi_binder};
use ironmsrpc_tsts::*;

const LSA_PIPE: &str = ironmsrpc_lsa::PIPE;
/// `HRESULT_FROM_WIN32(ERROR_CTX_WINSTATION_NOT_FOUND)`.
const WINSTATION_NOT_FOUND: u32 = 0x8007_1B6E;
/// `E_ACCESSDENIED`.
const E_ACCESSDENIED: u32 = 0x8007_0005;
const LOGON_TIME: i64 = 133_000_000_000_000_000;
const INPUT_TIME: i64 = LOGON_TIME + 600_000_000;
const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(7, 7, 7, [7; 8]),
};

fn address() -> SocketAddr {
    "192.0.2.7:50000".parse().unwrap()
}

fn administrators() -> RpcSid {
    RpcSid::new(5, vec![32, 544])
}

/// What the server does not let the caller do, or has different.
#[derive(Debug, Clone, Copy, Default)]
struct Case {
    closed_pipe: Option<&'static str>,
    refuses_information_of: Option<i32>,
    disconnected: bool,
    /// The remote session shows the logon screen.
    at_logon: bool,
    /// The enumeration and the policy cannot be closed.
    refuses_to_close: bool,
}

struct Fake(SyntaxId, Case);

impl Fake {
    /// The state, the name and the user; session 9 is listed and then gone.
    fn sessions(&self) -> [(i32, i32, &'static str, &'static str); 5] {
        let (remote, user) = match self.1 {
            Case { disconnected: true, .. } => (state::DISCONNECTED, "bob"),
            Case { at_logon: true, .. } => (state::CONNECTED, ""),
            _ => (state::ACTIVE, "bob"),
        };
        [
            (0, state::DISCONNECTED, "Services", ""),
            (1, state::ACTIVE, "Console", "alice"),
            (2, remote, "RDP-Tcp#2", user),
            (9, state::ACTIVE, "RDP-Tcp#9", "carol"),
            (65536, state::LISTEN, "RDP-Tcp", ""),
        ]
    }

    fn information(&self, id: i32) -> (LsmSessionInformation, u32) {
        if self.1.refuses_information_of == Some(id) {
            return (LsmSessionInformation::default(), E_ACCESSDENIED);
        }
        let sessions = self.sessions();
        let Some((_, state, _, user)) = sessions.into_iter().find(|s| s.0 == id && id != 9) else {
            return (LsmSessionInformation::default(), WINSTATION_NOT_FOUND);
        };
        let logged_on = !user.is_empty();
        let information = LsmSessionInformation {
            user_name: Some(WideString::from(user)),
            domain: Some(WideString::from(if logged_on { "EXAMPLE" } else { "" })),
            session_state: state,
            desktop_locked: u32::from(id == 1),
            logon_time: if logged_on { LOGON_TIME } else { 0 },
            ..LsmSessionInformation::default()
        };
        (information, 0)
    }
}

/// The client data of the console (protocol type 0) or of the remote session.
fn client_data(id: i32) -> Vec<u8> {
    let mut buffer = vec![0u8; 4];
    if id == 2 {
        buffer.extend("LAPTOP".encode_utf16().flat_map(u16::to_le_bytes));
    }
    buffer.resize(ClientInformation::SIZE, 0);
    buffer
}

fn process(id: u32, session_id: i32, sid: Option<Vec<u8>>) -> ServerProcess {
    ServerProcess {
        information: Some(ProcessInformation {
            process_id: id,
            session_id,
            ..ProcessInformation::default()
        }),
        sid_size: sid.as_ref().map_or(0, |sid| u32::try_from(sid.len()).unwrap()),
        sid,
    }
}

impl Service for Fake {
    fn interface(&self) -> SyntaxId {
        self.0
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        fn both(e: &mut NdrEncoder, value: &impl NdrEncode, status: u32) {
            e.write_value(value).unwrap();
            e.write_value(&status).unwrap();
        }
        let syntax = call.syntax;
        let id = || NdrDecoder::new(syntax, stub).read_value::<i32>().unwrap();
        let mut e = NdrEncoder::new(syntax);
        match (self.0, opnum) {
            (TERMSRV_ENUMERATION, OPNUM_OPEN_ENUM) | (ironmsrpc_lsa::LSARPC, ironmsrpc_lsa::OPNUM_OPEN_POLICY2) => {
                both(&mut e, &HANDLE, 0);
            }
            (TERMSRV_ENUMERATION, OPNUM_CLOSE_ENUM) | (ironmsrpc_lsa::LSARPC, ironmsrpc_lsa::OPNUM_CLOSE) => {
                let status = if self.1.refuses_to_close { E_ACCESSDENIED } else { 0 };
                both(&mut e, &ContextHandle::default(), status);
            }
            (TERMSRV_ENUMERATION, OPNUM_GET_ENUM_RESULT) => {
                let sessions = self.sessions().map(|(session_id, state, text, _)| {
                    let mut name = [0; 33];
                    for (slot, unit) in name.iter_mut().zip(text.encode_utf16()) {
                        *slot = unit;
                    }
                    SessionEnumLevel1 {
                        session_id,
                        state,
                        name,
                    }
                });
                return Ok(encode_enum_result(syntax, &sessions, 0).unwrap());
            }
            (TERMSRV_ENUMERATION, GetEnumResultExRequest::OPNUM) => {
                let sessions = self.sessions().map(|(session_id, state, text, _)| {
                    SessionInfoEx::Level1(SessionLevel1 {
                        session_id,
                        state,
                        name: text.into(),
                    })
                    .into()
                });
                let response = GetEnumResultExResponse {
                    sessions: Some(sessions.into_iter().collect()),
                    status: 0,
                };
                return Ok(response.encode(syntax).unwrap());
            }
            (TERMSRV_SESSION, OPNUM_GET_SESSION_INFORMATION) => {
                let (information, status) = self.information(id());
                both(&mut e, &information, status);
            }
            (RCM_PUBLIC, OPNUM_GET_CLIENT_DATA) => {
                let data = client_data(id());
                let length = u32::try_from(data.len()).unwrap();
                e.write_value(&Some(data)).unwrap();
                both(&mut e, &length, 0);
            }
            // ERROR_NOT_CONNECTED, as Windows has it for a disconnected session.
            (RCM_PUBLIC, OPNUM_GET_LAST_INPUT_TIME) if self.1.disconnected && id() == 2 => {
                both(&mut e, &0i64, 0x8007_08CA);
            }
            // E_NOINTERFACE, as Windows has it while nobody is logged on.
            (RCM_PUBLIC, OPNUM_GET_LAST_INPUT_TIME) if self.1.at_logon && id() == 2 => {
                both(&mut e, &0i64, 0x8000_4002);
            }
            (RCM_PUBLIC, OPNUM_GET_LAST_INPUT_TIME) => both(&mut e, &INPUT_TIME, 0),
            // nca_s_fault_invalid_tag, for the console.
            (RCM_PUBLIC, OPNUM_GET_REMOTE_ADDRESS) if id() == 1 => return Err(0x1C00_0006),
            (RCM_PUBLIC, OPNUM_GET_REMOTE_ADDRESS) => return Ok(encode_remote_address(syntax, address(), 0).unwrap()),
            (WINSTATION, OPNUM_OPEN_SERVER) => {
                e.write_value(&0u32).unwrap();
                e.write_value(&HANDLE).unwrap();
                e.write_value(&true).unwrap();
            }
            (WINSTATION, OPNUM_CLOSE_SERVER) => {
                e.write_value(&0u32).unwrap();
                e.write_value(&true).unwrap();
            }
            (WINSTATION, WinStationGetAllProcessesNt6Request::OPNUM) => {
                let sid = vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
                let response = WinStationGetAllProcessesNt6Response {
                    status: 0,
                    processes: Some(vec![
                        process(0, 0, None),
                        process(1234, 1, Some(sid.clone())),
                        process(1235, 1, Some(sid)),
                    ]),
                    succeeded: true,
                };
                return Ok(response.encode(syntax).unwrap());
            }
            (ironmsrpc_lsa::LSARPC, ironmsrpc_lsa::OPNUM_LOOKUP_SIDS2) => {
                use ironmsrpc_lsa::{ReferencedDomainList, TranslatedNameEx, TranslatedNamesEx, TrustInformation};
                let domain = TrustInformation {
                    name: "BUILTIN".into(),
                    sid: Some(RpcSid::new(5, vec![32])),
                };
                e.write_value(&Some(ReferencedDomainList {
                    entries: 1,
                    domains: Some(vec![domain]),
                    max_entries: 1,
                }))
                .unwrap();
                let name = TranslatedNameEx {
                    sid_type: NdrEnum(ironmsrpc_lsa::sid_type::ALIAS),
                    name: "Administrators".into(),
                    domain_index: 0,
                    flags: 0,
                };
                // Two processes of one owner make one question.
                e.write_value(&TranslatedNamesEx {
                    entries: 1,
                    names: Some(vec![name]),
                })
                .unwrap();
                both(&mut e, &1u32, 0);
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

async fn connect(case: Case, pipe: &str, interfaces: Vec<SyntaxId>) -> Result<RpcClient<impl Transport>, Error> {
    if case.closed_pipe == Some(pipe) {
        return Err(Error::Io(io::ErrorKind::PermissionDenied.into()));
    }
    let served = match pipe {
        PIPE => vec![TERMSRV_ENUMERATION, TERMSRV_SESSION],
        RCM_PIPE => vec![RCM_PUBLIC],
        WINSTATION_PIPE => vec![WINSTATION],
        LSA_PIPE => vec![ironmsrpc_lsa::LSARPC],
        pipe => panic!("no pipe {pipe}"),
    };
    assert_eq!(interfaces, served);
    let services = served.into_iter().map(|i| Arc::new(Fake(i, case)) as Arc<dyn Service>);
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    let authenticator = Arc::new(SspiAuthenticator::new("TESTSERVER", users));
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator);
    let server = Server::new(Services::new(services.collect()), config);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(interfaces).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder(config, &credentials, "host/testserver")?;
    RpcClient::bind(server.connect_in_memory(), binder).await
}

async fn read(case: Case) -> ServerSessions {
    server_sessions(
        async |pipe, interfaces| connect(case, pipe, interfaces).await,
        Processes::Read,
    )
    .await
    .unwrap()
}

fn failures(sessions: &ServerSessions) -> Vec<(Option<i32>, &'static str)> {
    sessions.failures.iter().map(|f| (f.session_id, f.operation)).collect()
}

#[tokio::test]
async fn reads_everything() {
    let read = read(Case::default()).await;
    assert_eq!(failures(&read), []);
    let [services, console, remote] = &read.sessions[..] else {
        panic!("{:?}", read.sessions);
    };
    // Neither the listener nor the session that ended.
    assert_eq!((services.session_id, console.session_id, remote.session_id), (0, 1, 2));

    assert_eq!((&services.user_name, &services.last_input_time), (&None, &None));
    assert_eq!((&services.logon_time, &services.client), (&None, &None));
    assert_eq!(services.processes.as_ref().unwrap()[0].owner_sid, None);

    assert_eq!(console.name, "Console");
    assert_eq!(console.user_name.as_deref(), Some("alice"));
    assert_eq!(console.domain.as_deref(), Some("EXAMPLE"));
    assert_eq!(console.is_desktop_locked, Some(true));
    assert_eq!(console.logon_time, Some(FileTime(LOGON_TIME)));
    assert_eq!(console.last_input_time, Some(FileTime(INPUT_TIME)));
    assert_eq!(console.client.as_ref().unwrap().protocol_type, 0);
    assert_eq!(console.remote_address, None);
    let processes = console.processes.as_ref().unwrap();
    assert_eq!(processes.len(), 2);
    for process in processes {
        assert_eq!(process.owner_sid, Some(administrators()));
        assert_eq!(process.owner.as_deref(), Some(r"BUILTIN\Administrators"));
    }

    assert_eq!(remote.client.as_ref().unwrap().computer_name, "LAPTOP");
    assert_eq!(remote.remote_address, Some(address()));
    assert_eq!(remote.processes, Some(Vec::new()));
}

/// What was read is there, whatever closing the handles gives.
#[tokio::test]
async fn reads_everything_when_closing_fails() {
    let case = Case {
        refuses_to_close: true,
        ..Case::default()
    };
    let interfaces = vec![TERMSRV_ENUMERATION, TERMSRV_SESSION];
    let client = TerminalServicesClient::new(connect(case, PIPE, interfaces).await.unwrap());
    assert_eq!(client.sessions().await.unwrap().len(), 5);
    assert_eq!(client.filtered_sessions(&[], 1).await.unwrap().len(), 5);

    let read = read(case).await;
    assert_eq!(failures(&read), []);
    let process = &read.sessions[1].processes.as_ref().unwrap()[0];
    assert_eq!(process.owner.as_deref(), Some(r"BUILTIN\Administrators"));
}

#[tokio::test]
async fn reads_no_processes_unless_asked() {
    let pipes = Mutex::new(Vec::new());
    let connect = async |pipe, interfaces| {
        pipes.lock().unwrap().push(pipe);
        connect(Case::default(), pipe, interfaces).await
    };
    let read = server_sessions(connect, Processes::Skip).await.unwrap();
    assert_eq!(failures(&read), []);
    assert!(read.sessions.iter().all(|s| s.processes.is_none()));
    assert_eq!(*pipes.lock().unwrap(), [PIPE, RCM_PIPE]);
}

/// A disconnected session has no client; what is known of it stays.
#[tokio::test]
async fn reads_disconnected_sessions() {
    let read = read(Case {
        disconnected: true,
        ..Case::default()
    })
    .await;
    assert_eq!(failures(&read), []);
    let session = &read.sessions[2];
    assert_eq!(
        (session.user_name.as_deref(), session.state),
        (Some("bob"), state::DISCONNECTED)
    );
    assert_eq!(session.last_input_time, None);
    assert_eq!(session.logon_time, Some(FileTime(LOGON_TIME)));
    assert_eq!((&session.client, session.remote_address), (&None, None));
}

/// A client that shows the logon screen is known, though nobody is logged on.
#[tokio::test]
async fn reads_the_client_before_the_logon() {
    let read = read(Case {
        at_logon: true,
        ..Case::default()
    })
    .await;
    assert_eq!(failures(&read), []);
    let session = &read.sessions[2];
    assert_eq!((&session.user_name, session.state), (&None, state::CONNECTED));
    assert_eq!(session.last_input_time, None);
    assert_eq!(session.client.as_ref().unwrap().computer_name, "LAPTOP");
    assert_eq!(session.remote_address, Some(address()));
}

/// An account that may only list sees the list, and why there is not more.
#[tokio::test]
async fn tolerates_refusals() {
    for (pipe, operation) in [
        (RCM_PIPE, "connections"),
        (WINSTATION_PIPE, "processes"),
        (LSA_PIPE, "owners"),
    ] {
        let read = read(Case {
            closed_pipe: Some(pipe),
            ..Case::default()
        })
        .await;
        assert_eq!(failures(&read), [(None, operation)]);
        assert!(matches!(&read.failures[0].error, Error::Io(e) if e.kind() == io::ErrorKind::PermissionDenied));
        let users: Vec<_> = read.sessions.iter().map(|s| s.user_name.as_deref()).collect();
        assert_eq!(users, [None, Some("alice"), Some("bob")]);
        assert_eq!(read.sessions[2].client.is_none(), pipe == RCM_PIPE);
        assert_eq!(read.sessions[1].processes.is_none(), pipe == WINSTATION_PIPE);
        if pipe == LSA_PIPE {
            let process = &read.sessions[1].processes.as_ref().unwrap()[0];
            assert_eq!((&process.owner_sid, &process.owner), (&Some(administrators()), &None));
        }
    }

    let read = read(Case {
        refuses_information_of: Some(1),
        ..Case::default()
    })
    .await;
    assert_eq!(failures(&read), [(Some(1), "information")]);
    let error = &read.failures[0].error;
    assert!(
        matches!(
            error,
            Error::Status {
                status: E_ACCESSDENIED,
                ..
            }
        ),
        "{error}"
    );
    let session = &read.sessions[1];
    assert_eq!((session.name.as_str(), &session.user_name), ("Console", &None));
}

#[tokio::test]
async fn fails_without_the_list() {
    let case = Case {
        closed_pipe: Some(PIPE),
        ..Case::default()
    };
    let result = server_sessions(
        async |pipe, interfaces| connect(case, pipe, interfaces).await,
        Processes::Read,
    );
    assert!(matches!(result.await, Err(Error::Io(_))));
}
