//! Live tests against a Windows server over the `srvsvc` named pipe; they share `C:\Windows\Temp` as
//! `ironmsrpc-test-<pid>` and delete the share. They do nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_srvs::{PIPE, SRVSVC, SrvsClient, error, share_type};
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
        .authenticate(&smb::Credentials::new(user.clone(), password))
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

    // A share of the Windows temporary directory, added and deleted.
    let name = format!("ironmsrpc-test-{}", std::process::id());
    let added = srvs.add_share(&name, r"C:\Windows\Temp", "ironmsrpc live test").await;
    let again = srvs.add_share(&name, r"C:\Windows\Temp", "again").await;
    let remarked = srvs.set_share_remark(&name, "changed remark").await;
    let read = srvs.share_info(&name, 2).await;
    if added.is_ok() {
        srvs.delete_share(&name).await.expect("NetrShareDel");
    }
    added.expect("NetrShareAdd");
    assert!(
        matches!(
            again,
            Err(Error::Status {
                status: error::DUPLICATE_SHARE,
                ..
            })
        ),
        "{again:?}"
    );
    remarked.expect("NetrShareSetInfo");
    let read = read.expect("NetrShareGetInfo of the new share");
    assert_eq!(
        (read.remark.as_str(), read.path.as_deref()),
        ("changed remark", Some(r"C:\Windows\Temp"))
    );
    let gone = srvs.share_info(&name, 1).await;
    assert!(
        matches!(
            gone,
            Err(Error::Status {
                status: error::NET_NAME_NOT_FOUND,
                ..
            })
        ),
        "{gone:?}"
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

    // Our own SMB session and its IPC$ tree connection (administrators only: skipped when denied).
    let account = user.rsplit('\\').next().unwrap().to_lowercase();
    match srvs.enum_sessions(None, None, 502).await {
        Ok(sessions) => {
            let ours = sessions
                .iter()
                .find(|s| s.user.to_lowercase() == account)
                .unwrap_or_else(|| panic!("our session among {sessions:?}"));
            // A bare address for SMB2 clients; level 502 fields are present, if empty.
            assert!(!ours.client.is_empty() && ours.num_opens.is_some(), "{ours:?}");
            let filtered = srvs
                .enum_sessions(None, Some(&account), 10)
                .await
                .expect("NetrSessionEnum by user");
            assert!(!filtered.is_empty() && filtered.iter().all(|s| s.user.to_lowercase() == account));
            let connections = srvs.enum_connections("IPC$").await.expect("NetrConnectionEnum");
            assert!(
                connections
                    .iter()
                    .any(|c| c.username.as_ref().is_some_and(|u| u.0.to_lowercase() == account)),
                "{connections:?}"
            );
            // This very srvsvc pipe is one of our open files, named without `\PIPE` over SMB2.
            let files = srvs.enum_files(None, Some(&account)).await.expect("NetrFileEnum");
            assert!(
                files.iter().any(|f| f
                    .pathname
                    .as_ref()
                    .is_some_and(|p| p.0.eq_ignore_ascii_case(r"\srvsvc"))),
                "{files:?}"
            );
        }
        Err(Error::Status {
            status: error::ACCESS_DENIED,
            ..
        }) => {}
        Err(other) => panic!("NetrSessionEnum: {other}"),
    }

    srvs.into_rpc().close().await.unwrap();
}
