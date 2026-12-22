//! Live test against a Windows server: it binds to `InitShutdown` on its named pipe and to `WindowsShutdown` over TCP,
//! if the firewall lets it, and calls nothing. It does nothing unless `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER`
//! (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use ironmsrpc_rsp::{INIT_SHUTDOWN, INIT_SHUTDOWN_PIPE, ShutdownClient, WINDOWS_SHUTDOWN, WINDOWS_SHUTDOWN_OBJECT};
use ironmsrpc_tokio::connector::{BindConfig, Binder, Credentials};
use ironmsrpc_tokio::{Error, RpcClient, epm, smb, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoints() {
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
    let binder = Binder::new(BindConfig::new(vec![INIT_SHUTDOWN])).unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, INIT_SHUTDOWN_PIPE, binder)
        .await
        .expect("bind InitShutdown");
    rpc.close().await.unwrap();

    // The endpoint mapper only knows it by its object.
    let unknown = epm::map_tcp(&server, WINDOWS_SHUTDOWN).await;
    assert!(matches!(unknown, Err(Error::EndpointNotFound)), "{unknown:?}");
    let port = epm::map_tcp_object(&server, WINDOWS_SHUTDOWN, Some(WINDOWS_SHUTDOWN_OBJECT))
        .await
        .expect("the port of WindowsShutdown");
    assert_ne!(port, 0);
    let binder = sspi_binder(
        BindConfig::new(vec![WINDOWS_SHUTDOWN]),
        &Credentials::new(&user, &password),
        &format!("host/{server}"),
    )
    .unwrap();
    // The firewall drops the connection by default.
    if let Ok(client) = tokio::time::timeout(Duration::from_secs(3), ShutdownClient::connect_tcp(&server, binder)).await
    {
        client.expect("bind WindowsShutdown").into_rpc().close().await.unwrap();
    }
}
