//! Live, read-only tests against a Windows server over the named pipes of terminal services. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, RpcClient, smb, sspi_binder};
use ironmsrpc_tsts::{
    PIPE, RCM_PIPE, RCM_PUBLIC, RemoteConnectionClient, TERMSRV_ENUMERATION, TERMSRV_SESSION, TerminalServicesClient,
    WINSTATION, WINSTATION_PIPE, WinStationClient, session_type, state,
};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user.clone(), password.clone()))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let (credentials, spn) = (Credentials::new(user, password), format!("host/{server}"));
    // Windows refuses LSM calls on an unauthenticated binding (fault 5), even over an authenticated pipe.
    let binder = sspi_binder(
        BindConfig::new(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]),
        &credentials,
        &spn,
    )
    .unwrap();
    let ts = TerminalServicesClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind LSM"));
    let sessions = ts.sessions().await.expect("RpcGetEnumResult");
    // Session 0 (services) is always there, and so is a listener or the console.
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
    ts.into_rpc().close().await.unwrap();

    let binder = sspi_binder(BindConfig::new(vec![RCM_PUBLIC]), &credentials, &spn).unwrap();
    let rcm = RemoteConnectionClient::new(RpcClient::connect_pipe(&ipc, RCM_PIPE, binder).await.expect("bind RCM"));
    for details in &users {
        let id = details.session.session_id;
        let client = rcm.session_client(id).await.expect("RpcGetClientData");
        rcm.last_input_time(id).await.expect("RpcGetLastInputTime");
        if details.session.state == state::ACTIVE && client.protocol_type == 2 {
            assert!(!client.computer_name.is_empty());
            let address = rcm.remote_address(id).await.expect("RpcGetRemoteAddress");
            assert_ne!(address.port(), 0);
        }
    }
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

    let binder = sspi_binder(BindConfig::new(vec![WINSTATION]), &credentials, &spn).unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, WINSTATION_PIPE, binder).await;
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
    server.into_rpc().close().await.unwrap();
}
