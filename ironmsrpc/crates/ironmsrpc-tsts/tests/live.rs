//! Live, read-only tests against a Windows server over the `LSM_API_service` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{RpcClient, smb, sspi_binder};
use ironmsrpc_tsts::{PIPE, TERMSRV_ENUMERATION, TERMSRV_SESSION, TerminalServicesClient, session_type, state};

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
    // Windows refuses LSM calls on an unauthenticated binding (fault 5), even over an authenticated pipe.
    let binder = sspi_binder(
        BindConfig::new(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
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
    for details in ts.user_sessions().await.expect("user sessions") {
        assert!(details.information.logon_time > 0, "{details:?}");
    }
    ts.into_rpc().close().await.unwrap();
}
