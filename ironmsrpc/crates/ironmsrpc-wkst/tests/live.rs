//! Live, read-only tests against a Windows server over the `wkssvc` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{Error, RpcClient, smb};
use ironmsrpc_wkst::{PIPE, WKSSVC, WkstClient, computer_name_type, join_status};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn info_and_users() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let domain = user.split('\\').next().unwrap().to_owned();
    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = Binder::new(BindConfig::new(vec![WKSSVC])).unwrap();
    let wkst = WkstClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind wkssvc"));

    let info = wkst.info().await.expect("NetrWkstaGetInfo");
    assert_eq!(info.platform_id, 500);
    let computer = info.computer_name.expect("computer name").0;
    assert!(
        server.to_ascii_uppercase().starts_with(&computer.to_ascii_uppercase()),
        "{computer} for {server}"
    );
    let lan_group = info.lan_group.expect("domain").0;
    assert!(lan_group.eq_ignore_ascii_case(&domain), "{lan_group}");

    // Administrators only; the machine account itself is always logged on.
    match wkst.logged_on_users().await {
        Ok(users) => assert!(users.iter().any(|u| u.user_name.ends_with('$')), "{users:?}"),
        Err(Error::Status { status: 5, .. }) => {}
        Err(e) => panic!("NetrWkstaUserEnum: {e}"),
    }
    let (joined, status) = wkst.join_information().await.expect("NetrGetJoinInformation");
    assert_eq!(status, join_status::DOMAIN_NAME);
    assert!(joined.is_some_and(|j| j.eq_ignore_ascii_case(&domain)));
    let _transports = wkst.transports().await.expect("NetrWkstaTransportEnum");
    // Administrators only: the primary name is the DNS name of the computer.
    let names = wkst
        .computer_names(computer_name_type::PRIMARY)
        .await
        .expect("NetrEnumerateComputerNames");
    assert!(
        names.iter().any(|n| n
            .to_ascii_uppercase()
            .starts_with(&format!("{}.", computer.to_ascii_uppercase()))),
        "{names:?}"
    );
    wkst.into_rpc().close().await.unwrap();
}
