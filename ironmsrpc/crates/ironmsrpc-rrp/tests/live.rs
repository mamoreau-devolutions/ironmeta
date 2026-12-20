//! Live, read-only tests against a Windows server over the `winreg` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_rrp::{PIPE, RegValue, RegistryClient, WINREG, access};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{Error, RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn read_the_registry() {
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
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    // RemoteRegistry starts when its pipe is first opened: until it runs, opening fails with
    // STATUS_PIPE_NOT_AVAILABLE.
    let mut attempts = 0;
    let rpc = loop {
        let binder = Binder::new(BindConfig::new(vec![WINREG])).unwrap();
        match RpcClient::connect_pipe(&ipc, PIPE, binder).await {
            Ok(rpc) => break rpc,
            Err(_) if attempts < 10 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Err(e) => panic!("bind winreg: {e}"),
        }
    };
    let reg = RegistryClient::new(rpc);

    let hklm = reg
        .open_local_machine(access::MAXIMUM_ALLOWED)
        .await
        .expect("OpenLocalMachine");
    let key = reg
        .open_key(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", access::KEY_READ)
        .await
        .expect("BaseRegOpenKey");
    let RegValue::String(product) = reg.query_value(&key, "ProductName").await.expect("ProductName") else {
        panic!("ProductName is not a string");
    };
    assert!(product.starts_with("Windows"), "{product}");
    let build = reg
        .query_value(&key, "CurrentBuildNumber")
        .await
        .expect("CurrentBuildNumber");
    assert!(
        matches!(&build, RegValue::String(b) if b.parse::<u32>().is_ok()),
        "{build:?}"
    );
    let missing = reg.query_value(&key, "NoSuchValue-ironmsrpc").await;
    assert!(matches!(missing, Err(Error::Status { status: 2, .. })), "{missing:?}");

    let info = reg.query_info(&key).await.expect("BaseRegQueryInfoKey");
    let values = reg.values(&key).await.expect("BaseRegEnumValue");
    assert_eq!(values.len(), info.values as usize);
    assert!(
        values
            .iter()
            .any(|(name, v)| name == "ProductName" && *v == RegValue::String(product.clone()))
    );
    // Some values (DigitalProductId) are larger than the first buffer.
    assert!(
        values
            .iter()
            .any(|(_, v)| matches!(v, RegValue::Binary(b) if b.len() > 128))
    );
    reg.close_key(&key).await.expect("close");

    let software = reg
        .open_key(&hklm, "SOFTWARE", access::KEY_READ)
        .await
        .expect("SOFTWARE");
    let info = reg.query_info(&software).await.expect("BaseRegQueryInfoKey");
    let keys = reg.sub_keys(&software).await.expect("BaseRegEnumKey");
    assert_eq!(keys.len(), info.sub_keys as usize);
    assert!(keys.iter().any(|k| k.name == "Microsoft"), "{keys:?}");
    reg.close_key(&software).await.expect("close");
    reg.close_key(&hklm).await.expect("close");
    reg.into_rpc().close().await.unwrap();
}
