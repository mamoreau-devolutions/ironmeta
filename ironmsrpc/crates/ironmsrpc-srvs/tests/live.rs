//! Live, read-only tests against a Windows server over the `srvsvc` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_srvs::{PIPE, SRVSVC, SrvsClient, share_type};
use ironmsrpc_tokio::connector::{BindConfig, Binder};
use ironmsrpc_tokio::{Error, RpcClient, smb};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn shares_server_info_and_time() {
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
    let binder = Binder::new(BindConfig::new(vec![SRVSVC])).unwrap();
    let srvs = SrvsClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("bind srvsvc"));

    let shares = srvs.enum_shares(1).await.expect("NetrShareEnum level 1");
    let ipc_share = shares.iter().find(|s| s.name == "IPC$").expect("IPC$ among the shares");
    assert_eq!(ipc_share.share_type & share_type::MASK, share_type::IPC);
    assert!(ipc_share.is_special());

    // Level 2 needs administrative rights: check it only when the server grants it.
    match srvs.enum_shares(2).await {
        Ok(shares) => {
            let admin = shares.iter().find(|s| s.name == "ADMIN$").expect("ADMIN$");
            assert!(
                admin
                    .path
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .ends_with("windows")
            );
        }
        Err(Error::Status { status: 5, .. }) => {}
        Err(e) => panic!("NetrShareEnum level 2: {e}"),
    }

    let share = srvs.share_info("IPC$", 1).await.expect("NetrShareGetInfo");
    assert_eq!(share.name, "IPC$");
    let missing = srvs.share_info("no-such-share", 1).await;
    assert!(
        matches!(missing, Err(Error::Status { status: 2310, .. })),
        "{missing:?}"
    );

    let info = srvs.server_info().await.expect("NetrServerGetInfo");
    assert_eq!(info.platform_id, 500, "PLATFORM_ID_NT");
    assert!(info.version_major >= 6, "{info:?}");
    assert!(info.name.is_some());

    let tod = srvs.time_of_day().await.expect("NetrRemoteTOD");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        now.abs_diff(u64::from(tod.elapsed)) < 600,
        "clock skew: {} vs {now}",
        tod.elapsed
    );

    srvs.into_rpc().close().await.unwrap();
}
