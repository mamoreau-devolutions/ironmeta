//! Live, read-only tests against a Windows server over the `eventlog` named pipe. They do nothing unless
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironmsrpc_even::{EVENTLOG, EventLogClient, PIPE, read_flags};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{RpcClient, smb, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::test(flavor = "multi_thread")]
async fn read_the_system_log() {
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
    // Windows refuses eventlog calls on an unauthenticated binding, even over an authenticated pipe.
    let binder = sspi_binder(
        BindConfig::new(vec![EVENTLOG]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let log = EventLogClient::new(
        RpcClient::connect_pipe(&ipc, PIPE, binder)
            .await
            .expect("bind eventlog"),
    );

    let system = log.open("System").await.expect("ElfrOpenELW");
    let count = log.record_count(&system).await.expect("ElfrNumberOfRecords");
    let oldest = log.oldest_record(&system).await.expect("ElfrOldestRecord");
    assert!(count > 0);

    // The newest records first, then the oldest one by seeking to it.
    let newest = log
        .read(&system, read_flags::SEQUENTIAL | read_flags::BACKWARDS, 0)
        .await
        .expect("ElfrReadELW backwards");
    assert!(!newest.is_empty());
    assert_eq!(newest[0].record_number, oldest + count - 1, "the newest record");
    assert!(newest.windows(2).all(|w| w[0].record_number == w[1].record_number + 1));
    assert!(
        newest
            .iter()
            .all(|r| !r.source_name.is_empty() && !r.computer_name.is_empty())
    );
    let first = log
        .read(&system, read_flags::SEEK | read_flags::FORWARDS, oldest)
        .await
        .expect("ElfrReadELW seek");
    assert_eq!(first[0].record_number, oldest);
    assert!(first[0].time_written <= newest[0].time_written);
    log.close(&system).await.expect("ElfrCloseEL");
    log.into_rpc().close().await.unwrap();
}
