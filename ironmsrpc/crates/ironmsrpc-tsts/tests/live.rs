//! Live tests against a Windows server over the named pipes of terminal services. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. The `lab`
//! module has the variables of a gateway.
//!
//! `sessions` and `sessions_in_one_call` only read. `a_session_of_its_own` disconnects a session and logs it off: it
//! needs `IRONMSRPC_TEST_SESSION_CLIENT` as well, the name of the client computer of an RDP session that was opened for
//! it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironmsrpc-tokio/tests/lab/mod.rs"]
mod lab;

use std::time::Duration;

use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig};
use ironmsrpc_tokio::{Error, Transport, epm};
use ironmsrpc_tsts::{
    ALL_SESSIONS, ActivityId, CStruct as _, CURRENT_SESSION, ClientInformation, FileTime, LoadIndicatorData,
    LockedState, MessageBox, PIPE, PdParams, Processes, ProtocolStatusEx, RCM_LISTENER, RCM_PIPE, RCM_PUBLIC,
    RemoteConnectionClient, SERVICES_SESSION_POPUP, ServerProcess, Session, SessionFilter, TERMSRV_ENUMERATION,
    TERMSRV_NOTIFICATION, TERMSRV_SESSION, TSVIP_PIPE, TSVIP_PUBLIC, TerminalServicesClient, VirtualIpClient,
    WINSTATION, WINSTATION_PIPE, WdConfig, WinStationClient, WinStationConfig, WinStationCreate, WinStationInformation,
    WinStationRemoteAddress, WinStationType, counter, information_class, notify, server_sessions, session_type, state,
};
use lab::{Lab, Pipes, env};

/// `HRESULT_FROM_WIN32(WAIT_TIMEOUT)`.
const WAIT_TIMEOUT: u32 = 0x8007_0102;

/// Prints the refusal of a method that a version of Windows may not have, or not for this session. Anything but an
/// answer of the server fails the test.
#[expect(clippy::print_stderr, reason = "the statuses are what a run in the lab is for")]
fn optional<T>(name: &str, result: Result<T, Error>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error @ (Error::Status { .. } | Error::Fault { .. })) => {
            eprintln!("{name}: {error}");
            None
        }
        Err(error) => panic!("{name}: {error}"),
    }
}

/// A connection to the local session manager.
async fn lsm(pipes: &Pipes) -> TerminalServicesClient<impl Transport + use<>> {
    // Windows refuses LSM calls on an unauthenticated binding (fault 5), even over an authenticated pipe.
    let interfaces = vec![TERMSRV_ENUMERATION, TERMSRV_SESSION, TERMSRV_NOTIFICATION];
    TerminalServicesClient::new(
        pipes
            .connect(PIPE, BindConfig::new(interfaces))
            .await
            .expect("bind LSM"),
    )
}

fn status_of<T>(result: Result<T, Error>) -> Option<u32> {
    match result {
        Ok(_) => None,
        Err(Error::Status { status, .. }) => Some(status),
        Err(error) => panic!("{error}"),
    }
}

/// A method that Windows Server 2025 no longer has, but an older version does.
fn gone<T>(name: &str, result: Result<T, Error>) {
    match result {
        Err(Error::Protocol(reason)) => assert!(reason.ends_with("is not supported by the server"), "{reason}"),
        result => drop(optional(name, result)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    for package in Lab::packages() {
        read_everything(&lab.pipes(package).await.expect("IPC$")).await;
    }
}

async fn read_everything(pipes: &Pipes) {
    let ts = lsm(pipes).await;
    let sessions = ts.sessions().await.expect("RpcGetEnumResult");
    // Session 0 (services) is always there.
    assert!(sessions.iter().any(|s| s.session_id == 0), "{sessions:?}");
    assert!(
        sessions
            .iter()
            .all(|s| (state::ACTIVE..=state::INIT).contains(&s.state))
    );
    assert!(
        sessions.iter().any(|s| s.name.eq_ignore_ascii_case("services")),
        "{sessions:?}"
    );
    let services = ts.session_information(0).await.expect("RpcGetSessionInformation");
    assert!(
        services.user_name.as_ref().is_none_or(|u| u.0.is_empty()),
        "{services:?}"
    );
    // Each session's state through its handle matches the enumeration, and session 0 is the services session.
    for session in &sessions {
        let handle = ts.open_session(session.session_id).await.expect("RpcOpenSession");
        let state = ts.state(&handle).await;
        let _locked = ts.is_desktop_locked(&handle).await.expect("RpcIsSessionDesktopLocked");
        ts.close_session(&handle).await.expect("RpcCloseSession");
        assert_eq!(state.expect("RpcGetState"), session.state, "{session:?}");
    }
    assert_eq!(
        ts.session_type(0).await.expect("RpcGetSessionType"),
        session_type::SERVICES
    );
    let users = ts.user_sessions().await.expect("user sessions");
    for details in &users {
        assert!(details.information.logon_time > 0, "{details:?}");
    }
    read_sessions(&ts, &sessions).await;
    notifications(&ts).await;
    ts.into_rpc().close().await.unwrap();

    let rpc = pipes
        .connect(RCM_PIPE, BindConfig::new(vec![RCM_PUBLIC, RCM_LISTENER]))
        .await;
    let rcm = RemoteConnectionClient::new(rpc.expect("bind RCM"));
    for details in &users {
        let id = details.session.session_id;
        let client = rcm.session_client(id).await.expect("RpcGetClientData");
        // ERROR_NOT_CONNECTED for a disconnected one.
        if details.session.state == state::ACTIVE {
            rcm.last_input_time(id).await.expect("RpcGetLastInputTime");
        }
        if details.session.state == state::ACTIVE && client.protocol_type == 2 {
            assert!(!client.computer_name.is_empty());
            let address = rcm.remote_address(id).await.expect("RpcGetRemoteAddress");
            assert!(!address.ip().is_unspecified(), "{address}");
        }
    }
    let ids: Vec<i32> = users.iter().map(|details| details.session.session_id).collect();
    read_connections(&rcm, &ids).await;
    // The services session has no client. An address of no family is a fault, not a status.
    assert!(matches!(rcm.session_client(0).await, Err(Error::Status { .. })));
    assert!(matches!(
        rcm.remote_address(0).await,
        Err(Error::Fault {
            status: 0x1C00_0006,
            ..
        })
    ));
    rcm.into_rpc().close().await.unwrap();

    let rpc = pipes.connect(WINSTATION_PIPE, BindConfig::new(vec![WINSTATION])).await;
    let server = WinStationClient::new(rpc.expect("bind IcaApi"));
    let processes = server.processes().await.expect("RpcWinStationGetAllProcesses_NT6");
    assert!(processes.iter().any(|p| {
        p.information
            .as_ref()
            .and_then(|i| i.name())
            .is_some_and(|name| name.eq_ignore_ascii_case("lsass.exe"))
    }));
    assert!(
        processes
            .iter()
            .any(|p| p.sid.as_ref().is_some_and(|sid| sid.len() >= 12))
    );
    read_winstations(&server, &sessions, &processes).await;
    server.into_rpc().close().await.unwrap();

    // The service of the virtual IP addresses only runs on a server with the role.
    if let Ok(rpc) = pipes.connect(TSVIP_PIPE, BindConfig::new(vec![TSVIP_PUBLIC])).await {
        let vip = VirtualIpClient::new(rpc);
        optional("RpcGetSessionIP", vip.session_ip(0).await);
        vip.into_rpc().close().await.unwrap();
    }
}

async fn read_sessions<T: Transport>(ts: &TerminalServicesClient<T>, sessions: &[Session]) {
    for session in sessions {
        let id = session.session_id;
        let handle = ts.open_session(id).await.expect("RpcOpenSession");
        // A session without a user has no name either.
        let user = ts.user_name(&handle).await;
        if !matches!(
            user,
            Err(Error::Status {
                status: 0x8007_03F0,
                ..
            })
        ) {
            user.expect("RpcGetUserName");
        }
        ts.terminal_name(&handle).await.expect("RpcGetTerminalName");
        ts.times(&handle).await.expect("RpcGetTimes");
        optional("RpcGetActivityId", ts.activity_id(&handle).await);
        ts.close_session(&handle).await.expect("RpcCloseSession");
        if let Some(information) = optional("RpcGetSessionInformationEx", ts.session_information_ex(id).await) {
            assert_eq!(&*information.session_name, session.name);
            if let Some(data) = information.protocol_data.filter(|data| !data.is_empty()) {
                ProtocolStatusEx::from_bytes(&data).expect("PROTOCOLSTATUSEX");
            }
        }
    }
    let asked = [counter::TOTAL_SESSIONS, counter::CURRENT_ACTIVE_SESSIONS];
    let counters = ts.session_counters(&asked).await.expect("RpcGetSessionCounters");
    assert_eq!(counters.len(), 2);
    ts.logged_on_count().await.expect("RpcGetLoggedOnCount");

    // Not by the state of the listeners: they are in no enumeration, and a filter for them changes nothing.
    for level in 1..=3 {
        let filters = [SessionFilter::State(state::ACTIVE)];
        let found = ts.filtered_sessions(&filters, level).await.expect("RpcGetEnumResultEx");
        assert!(found.iter().all(|s| s.session().state == state::ACTIVE));
        let filters = [SessionFilter::NotState(state::ACTIVE)];
        let found = ts.filtered_sessions(&filters, level).await.expect("RpcGetEnumResultEx");
        assert!(found.iter().all(|s| s.session().state != state::ACTIVE));
        assert!(found.iter().any(|s| s.session().session_id == 0));
    }
    ts.filtered_sessions(&[SessionFilter::CallersName], 1)
        .await
        .expect("RpcFilterByCallersName");
    let enumeration = ts.open_enumeration().await.expect("RpcOpenEnum");
    optional("RpcGetEnumResult", ts.enumeration_result(&enumeration, 2).await);
    ts.close_enumeration(&enumeration).await.expect("RpcCloseEnum");
    optional("RpcGetSessionIds", ts.session_ids(SERVICES_SESSION_POPUP, 100).await);
    for level in [1, 2] {
        optional("RpcGetAllSessions", ts.all_sessions(level).await);
    }
    optional("RpcGetAllSessionsEx", ts.all_sessions_ex().await);
}

/// A wait does not match the state of session 0, and nothing is expected to happen to the sessions: the waits end at their timeout,
/// and with their registration.
async fn notifications<T: Transport>(ts: &TerminalServicesClient<T>) {
    let second = Duration::from_secs(1);
    let waited = ts.wait_for_session_state(0, state::DISCONNECTED, second).await;
    assert_eq!(status_of(waited), Some(WAIT_TIMEOUT));
    let handle = ts.register_notification(ALL_SESSIONS, notify::ALL).await;
    let handle = handle.expect("RpcRegisterAsyncNotification");
    if let Ok(changes) = tokio::time::timeout(second, ts.wait_notification(&handle)).await {
        changes.expect("RpcWaitAsyncNotification");
    }
    let ended = tokio::time::timeout(second * 10, ts.unregister_notification(&handle)).await;
    ended
        .expect("the wait blocks the connection")
        .expect("RpcUnRegisterAsyncNotification");
}

async fn read_connections<T: Transport>(rcm: &RemoteConnectionClient<T>, ids: &[i32]) {
    for &id in ids {
        rcm.client_information(id).await.expect("WINSTATIONCLIENT");
        optional("RpcGetConfigData", rcm.config_data(id).await);
        optional("RpcGetProtocolStatus", rcm.protocol_status(id).await);
        optional("RpcGetProtocolStatus", rcm.protocol_status_ex(id).await);
        optional(
            "RpcGetSessionProtocolLastInputTime",
            rcm.session_protocol_last_input_time(id).await,
        );
        optional("RpcGetUserCertificates", rcm.user_certificates(id).await);
        optional("RpcQuerySessionData", rcm.wd_config(id).await);
    }
    for listener in optional("RpcGetAllListeners", rcm.listeners().await).unwrap_or_default() {
        if let Some(handle) = optional("RpcOpenListener", rcm.open_listener(&listener.name).await) {
            let listening = rcm.is_listening(&handle).await.expect("RpcIsListening");
            assert_eq!(listening, listener.listening != 0);
            rcm.close_listener(&handle).await.expect("RpcCloseListener");
        }
    }
}

/// The endpoint mapper, over TCP and over its pipe, and what it knows of these interfaces. Windows answers calls of
/// theirs on a TCP port only when the service registers one.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::print_stderr, reason = "the ports are what a run in the lab is for")]
async fn over_tcp() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    for package in Lab::packages() {
        let config = || BindConfig::new(vec![epm::EPM]);
        let mapper = lab.connect_tcp(epm::EPM_PORT, config(), package).await;
        let mapper = mapper.expect("bind the endpoint mapper over TCP");
        let pipes = lab.pipes(package).await.expect("IPC$");
        let piped = pipes.connect("epmapper", config()).await;
        let piped = piped.expect("bind the endpoint mapper over its pipe");
        // The service control manager has a port on every server.
        let services = SyntaxId::new("367abb81-9844-35f1-ad32-98f038001003".parse().unwrap(), 2, 0);
        let port = epm::map_tcp_with(&mapper, services).await.expect("ept_map over TCP");
        let other = epm::map_tcp_with(&piped, services).await;
        assert_eq!(other.expect("ept_map over the pipe"), port);
        for (name, interface) in [
            ("TermSrvEnumeration", TERMSRV_ENUMERATION),
            ("TermSrvSession", TERMSRV_SESSION),
            ("TermSrvNotification", TERMSRV_NOTIFICATION),
            ("RCMPublic", RCM_PUBLIC),
            ("RCMListener", RCM_LISTENER),
            ("IcaApi", WINSTATION),
        ] {
            let port = match epm::map_tcp_with(&mapper, interface).await {
                Ok(port) => Some(port),
                Err(Error::EndpointNotFound) => None,
                Err(error) => panic!("{name}: {error}"),
            };
            match epm::map_tcp_with(&piped, interface).await {
                Ok(other) => assert_eq!(port, Some(other), "{name}"),
                Err(Error::EndpointNotFound) => assert_eq!(port, None, "{name}"),
                Err(error) => panic!("{name}: {error}"),
            }
            eprintln!("{package:?} {name}: {port:?}");
            if let (Some(port), true) = (port, interface == TERMSRV_ENUMERATION) {
                let rpc = lab.connect_tcp(port, BindConfig::new(vec![interface]), package).await;
                let ts = TerminalServicesClient::new(rpc.expect("bind LSM over TCP"));
                optional("RpcGetEnumResult over TCP", ts.sessions().await);
            }
        }
        piped.close().await.unwrap();
        mapper.close().await.unwrap();
    }
}

/// All of it in one call, as an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_in_one_call() {
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let connect =
        async |pipe: &'static str, interfaces: Vec<SyntaxId>| pipes.connect(pipe, BindConfig::new(interfaces)).await;
    let read = server_sessions(connect, Processes::Read).await.expect("the sessions");
    assert!(read.failures.is_empty(), "{:?}", read.failures);
    let services = read.sessions.iter().find(|s| s.session_id == 0).expect("session 0");
    let processes = services.processes.as_ref().expect("processes");
    assert!(processes.iter().any(|p| p.owner.is_some()));
    for session in read.sessions.iter().filter(|s| s.user_name.is_some()) {
        assert!(session.logon_time.is_some(), "{session:?}");
        let user = session
            .user_name
            .as_ref()
            .map(|user| format!(r"\{user}").to_lowercase());
        let owned = session.processes.iter().flatten().filter_map(|p| p.owner.as_ref());
        assert!(
            owned
                .map(|o| o.to_lowercase())
                .any(|o| user.as_ref().is_some_and(|u| o.ends_with(u)))
        );
    }
    if let Some(name) = env("IRONMSRPC_TEST_SESSION_CLIENT") {
        let mut clients = read
            .sessions
            .iter()
            .filter(|s| s.client.as_ref().is_some_and(|c| c.computer_name == name));
        assert!(clients.any(|s| s.remote_address.is_some()));
    }
}

async fn read_winstations<T: Transport>(
    server: &WinStationClient<T>,
    sessions: &[Session],
    processes: &[ServerProcess],
) {
    let found = server.sessions().await.expect("RpcWinStationEnumerate");
    assert!(found.iter().any(|s| s.session_id == 0));
    for session in sessions {
        let id = session.session_id;
        let name = server.session_name(id).await.expect("RpcWinStationNameFromLogonId");
        assert_eq!(name, session.name);
        // The names are unique, but a disconnected session may have none.
        if !name.is_empty() {
            let named = server.session_id(&name).await;
            assert_eq!(named.expect("RpcLogonIdFromWinStationName"), id);
        }
        let information: WinStationInformation = server
            .query(id)
            .await
            .expect("WINSTATIONINFORMATION")
            .expect("an answer");
        assert_eq!((information.session_id, information.connect_state), (id, session.state));
        assert!(information.current_time > FileTime(0));
        optional("WINSTATIONCREATE", server.query::<WinStationCreate>(id).await);
        optional("WINSTATIONCONFIG", server.query::<WinStationConfig>(id).await);
        optional("WINSTATIONCLIENT", server.query::<ClientInformation>(id).await);
        optional("WinStationLockedState", server.query::<LockedState>(id).await);
        optional(
            "WINSTATIONREMOTEADDRESS",
            server.query::<WinStationRemoteAddress>(id).await,
        );
        optional("activity ID", server.query::<ActivityId>(id).await);
        optional("WinStationType", server.query::<WinStationType>(id).await);
        optional("WDCONFIG", server.query::<WdConfig>(id).await);
        optional("PDPARAMS", server.query::<PdParams>(id).await);
        // The specification does not lay it out. Another version may want another size.
        let room = vec![0; 1224];
        let raw = server
            .query_information(id, information_class::INFORMATION_EX, room)
            .await;
        if let Some(raw) = optional("WINSTATIONINFORMATIONEX", raw) {
            assert!(!raw.is_empty());
        }
        optional(
            "RpcWinStationIsHelpAssistantSession",
            server.is_help_assistant_session(id).await,
        );
    }
    let load = server.query::<LoadIndicatorData>(CURRENT_SESSION).await;
    optional("WINSTATIONLOADINDICATORDATA", load);
    optional("RpcWinStationGetAllProcesses", server.legacy_processes().await);
    optional(
        "RpcWinStationGetTermSrvCountersValue",
        server.counters(&[counter::TOTAL_SESSIONS]).await,
    );
    gone("IcaServerPing", server.ping().await);
    gone(
        "RpcWinStationGetLanAdapterName",
        server.lan_adapter_name("tcp", 0).await,
    );
    let lsass = processes
        .iter()
        .filter_map(|p| Some((p.information.as_ref()?, p.sid.as_ref()?)));
    for (process, sid) in lsass.filter(|(p, _)| p.name().is_some_and(|name| name.eq_ignore_ascii_case("lsass.exe"))) {
        let start_time = FileTime(process.create_time);
        if let Some(found) = optional(
            "RpcWinStationGetProcessSid",
            server.process_sid(process.process_id, start_time).await,
        ) {
            assert!(sid.starts_with(&found));
        }
    }
    let handle = server.open_server().await.expect("RpcWinStationOpenServer");
    server.close_server(&handle).await.expect("RpcWinStationCloseServerEx");
}

/// The one connected session whose client computer has the name, exactly.
async fn find_session<L: Transport, R: Transport>(
    ts: &TerminalServicesClient<L>,
    rcm: &RemoteConnectionClient<R>,
    computer: &str,
) -> i32 {
    let mut found = Vec::new();
    for details in ts.user_sessions().await.expect("user sessions") {
        let id = details.session.session_id;
        // A disconnected session has no client.
        if let Some(client) = optional("RpcGetClientData", rcm.session_client(id).await)
            && client.computer_name == computer
        {
            found.push(id);
        }
    }
    let &[id] = found.as_slice() else {
        panic!("not one session of the client: {found:?}");
    };
    id
}

/// The steps are one test, for each needs the one before. It touches the one session whose client has the name of the
/// variable, and nothing when there is none or more than one.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_of_its_own() {
    let Some(computer) = env("IRONMSRPC_TEST_SESSION_CLIENT") else {
        return;
    };
    let Some(lab) = Lab::from_env() else {
        return;
    };
    let pipes = lab.pipes(AuthPackage::Ntlm).await.expect("IPC$");
    let ts = lsm(&pipes).await;
    let rpc = pipes.connect(RCM_PIPE, BindConfig::new(vec![RCM_PUBLIC])).await;
    let rcm = RemoteConnectionClient::new(rpc.expect("bind RCM"));
    let id = find_session(&ts, &rcm, &computer).await;
    let session = ts.open_session(id).await.expect("RpcOpenSession");
    assert_eq!(ts.state(&session).await.expect("RpcGetState"), state::ACTIVE);
    let logon_time = ts.times(&session).await.expect("RpcGetTimes").logon_time;
    assert!(logon_time > FileTime(0));
    let mut message_box = MessageBox {
        title: "IronMSRPC",
        message: "A test of this session.",
        style: 0,
        timeout: 2,
        wait: false,
    };
    let answer = ts.show_message_box(&session, &message_box).await;
    assert_eq!(answer.expect("RpcShowMessageBox"), 32001);
    message_box.wait = true;
    let answer = ts.show_message_box(&session, &message_box).await;
    assert_eq!(answer.expect("RpcShowMessageBox"), 32000);

    // The waits have connections of their own: a server may answer the calls of one after the other.
    let (events, states) = (lsm(&pipes).await, lsm(&pipes).await);
    let registration = events.register_notification(id, notify::ALL).await;
    let registration = registration.expect("RpcRegisterAsyncNotification");
    let limit = Duration::from_secs(30);
    let disconnect = async {
        // The wait should be there first.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(find_session(&ts, &rcm, &computer).await, id);
        ts.disconnect(&session).await
    };
    let (waited, disconnected) = tokio::join!(
        states.wait_for_session_state(id, state::DISCONNECTED, limit / 3),
        disconnect
    );
    disconnected.expect("RpcDisconnect");
    // Windows locks the session at once, and the wait misses it if that comes first.
    assert!(matches!(status_of(waited), None | Some(WAIT_TIMEOUT)));
    assert_eq!(ts.state(&session).await.expect("RpcGetState"), state::DISCONNECTED);
    let seen = tokio::time::timeout(limit, async {
        // What happened before it may come first.
        loop {
            let changes = events.wait_notification(&registration).await;
            let changes = changes.expect("RpcWaitAsyncNotification");
            assert!(changes.iter().all(|change| change.session_id == id), "{changes:?}");
            if changes.iter().any(|change| change.notification == notify::DISCONNECT) {
                break;
            }
        }
    });
    seen.await.expect("the disconnection is notified");
    let ended = events.unregister_notification(&registration).await;
    ended.expect("RpcUnRegisterAsyncNotification");

    // The ID could be that of another session by now. A disconnected one has no client name any more.
    let times = ts.times(&session).await.expect("RpcGetTimes");
    assert_eq!(times.logon_time, logon_time, "another session");
    ts.logoff(&session).await.expect("RpcLogoff");
    ts.close_session(&session).await.expect("RpcCloseSession");
    let gone = tokio::time::timeout(limit * 2, async {
        loop {
            match ts.open_session(id).await {
                Ok(session) => ts.close_session(&session).await.expect("RpcCloseSession"),
                Err(Error::Status { status, .. }) => break status,
                Err(error) => panic!("{error}"),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    assert_eq!(gone.await.expect("the session ends"), 0x8007_0002);
    for ts in [ts, events, states] {
        ts.into_rpc().close().await.unwrap();
    }
    rcm.into_rpc().close().await.unwrap();
}
