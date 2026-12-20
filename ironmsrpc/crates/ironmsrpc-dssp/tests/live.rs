//! Live, read-only tests against a Windows server over the `lsarpc` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_dssp::{DSSETUP, DsRoleClient, MachineRole, PIPE, flags};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn domain_role() {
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
    let binder = Binder::new(BindConfig::new(vec![DSSETUP])).unwrap();
    let ds = DsRoleClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind dssetup"));
    let role = ds.domain_role().await.expect("DsRolerGetPrimaryDomainInformation");
    // The lab's servers are all in a domain: a member server or a domain controller with AD running.
    match role.machine_role {
        MachineRole::MemberServer | MachineRole::MemberWorkstation => assert_eq!(role.flags & flags::DS_RUNNING, 0),
        MachineRole::PrimaryDomainController | MachineRole::BackupDomainController => {
            assert_ne!(role.flags & flags::DS_RUNNING, 0);
        }
        other => panic!("not in a domain: {other:?}"),
    }
    let dns = role.domain_name_dns.expect("a DNS domain name");
    assert!(dns.contains('.'), "{dns}");
    assert!(role.domain_name_flat.is_some_and(|n| !n.is_empty()));
    assert!(role.domain_forest_name.is_some());
    assert!(role.domain_guid.is_some_and(|g| !g.is_nil()));
    ds.into_rpc().close().await.unwrap();
}
