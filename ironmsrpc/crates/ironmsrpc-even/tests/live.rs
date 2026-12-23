//! Live tests against a Windows server over the `eventlog` named pipe; they write one information event of
//! the source `ironmsrpc-test` to the Application log. They do nothing unless `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set.
//!
//! `IRONMSRPC_TEST_EVENT_LOG` names a classic log that a test may clear, such as one made for it: its events are lost.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout)]

use ironmsrpc_even::{EVENTLOG, EventLogClient, NewEvent, PIPE, event_type, read_flags};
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
    // The System log of a lab machine overwrites old events: never full.
    assert!(!log.is_full(&system).await.expect("ElfrGetLogInformation"));
    log.close(&system).await.expect("ElfrCloseEL");

    // An event written to the Application log, then found among its newest records.
    let source = log
        .register_event_source("ironmsrpc-test")
        .await
        .expect("ElfrRegisterEventSourceW");
    let marker = format!("ironmsrpc live test {}", std::process::id());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let reported = log
        .report_event(
            &source,
            &NewEvent {
                time: u32::try_from(now).unwrap(),
                event_type: event_type::INFORMATION,
                event_category: 0,
                event_id: 1000,
                computer_name: "ironmsrpc",
                strings: &[&marker, "second"],
                data: &[1, 2, 3],
            },
        )
        .await;
    log.deregister_event_source(&source)
        .await
        .expect("ElfrDeregisterEventSource");
    reported.expect("ElfrReportEventW");
    let application = log.open("Application").await.expect("ElfrOpenELW Application");
    let newest = log
        .read(&application, read_flags::SEQUENTIAL | read_flags::BACKWARDS, 0)
        .await
        .expect("read Application");
    log.close(&application).await.expect("close Application");
    let ours = newest
        .iter()
        .find(|r| r.strings.first() == Some(&marker))
        .unwrap_or_else(|| panic!("our event among {} records", newest.len()));
    assert_eq!((ours.event_code(), ours.event_type), (1000, event_type::INFORMATION));
    assert_eq!(ours.source_name, "ironmsrpc-test");
    assert_eq!(ours.strings[1], "second");
    assert_eq!(ours.data, [1, 2, 3]);
    log.into_rpc().close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn clear_the_log_of_the_environment() {
    let (Some(server), Some(user), Some(password), Some(name)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
        env("IRONMSRPC_TEST_EVENT_LOG"),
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
    let windows = session.tree_connect("ADMIN$").await.expect("ADMIN$");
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
    let handle = log.open(&name).await.expect("ElfrOpenELW");
    let file = format!("ironmsrpc-even-{}.evtx", std::process::id());
    let path = format!(r"C:\Windows\Temp\{file}");
    let saved = log.clear(&handle, Some(&path)).await;
    let count = log.record_count(&handle).await;
    let again = log.clear(&handle, Some(&path)).await;
    let removed = windows.remove_file(&format!(r"Temp\{file}")).await;
    let cleared = log.clear(&handle, None).await;
    log.close(&handle).await.expect("ElfrCloseEL");
    saved.expect("ElfrClearELFW with a file");
    removed.expect("the file that the server made");
    // The Security log has an event about it.
    assert!(count.expect("ElfrNumberOfRecords") <= 1);
    println!("a file that exists: {}", again.expect_err("the file exists"));
    cleared.expect("ElfrClearELFW");
    log.into_rpc().close().await.unwrap();
}
