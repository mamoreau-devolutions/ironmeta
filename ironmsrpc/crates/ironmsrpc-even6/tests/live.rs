//! Live tests against a Windows server. They do nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, or when the server's firewall blocks the
//! service. The first one only reads. The second one needs `IRONMSRPC_TEST_EVENT_LOG`, the name of a log that it may
//! clear, such as one made for it: its events are lost. It makes files in `C:\Windows\Temp` and deletes them over SMB.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::time::Duration;

use ironmsrpc_even6::{
    EVENT_SERVICE, EventServiceClient, EventSystem, MessageRequest, error, message_flags, parse_binxml,
    publisher_property, query_flags, seek_flags, subscribe_flags,
};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::{Error, TcpTransport, smb, sspi_binder};

/// Windows has no messages for the language 0.
const ENGLISH: u32 = 1033;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

async fn connect(server: &str, user: String, password: String) -> Option<EventServiceClient<TcpTransport>> {
    let binder = sspi_binder(
        BindConfig::new(vec![EVENT_SERVICE]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let connect = EventServiceClient::connect_tcp(server, binder);
    let Ok(client) = tokio::time::timeout(Duration::from_secs(5), connect).await else {
        println!("the firewall blocks the event log service");
        return None;
    };
    Some(client.expect("bind IEventService"))
}

#[tokio::test(flavor = "multi_thread")]
async fn read_the_logs() {
    let (Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let Some(client) = connect(&server, user, password).await else {
        return;
    };

    let channels = client.channels().await.expect("the channels");
    assert!(channels.iter().any(|c| c == "System"));
    let publishers = client.publishers().await.expect("the publishers");
    let config = client
        .channel_config("System")
        .await
        .expect("the configuration of System");
    assert_eq!(
        (config.enabled, config.classic, config.channel_type),
        (Some(true), Some(true), Some(0))
    );
    assert!(config.max_size > Some(0) && config.log_file_path.is_some());
    let information = client
        .log_information("System", query_flags::CHANNEL_PATH)
        .await
        .expect("what System holds");
    assert!(information.record_count > 0 && information.file_size > 0);
    client
        .classic_log_display_name("System", 0)
        .await
        .expect("the name of System");

    // The newest events of every channel that has some: all are read, and most have a message.
    let (mut events, mut messages, mut refused) = (0, 0, 0);
    for channel in &channels {
        let Ok(query) = client.query(Some(channel), "*", query_flags::NEWEST_FIRST).await else {
            // An analytic or debug channel, which is off.
            let config = client.channel_config(channel).await.expect(channel);
            assert!(
                config.channel_type >= Some(2) && config.enabled == Some(false),
                "{channel}"
            );
            refused += 1;
            continue;
        };
        for record in client.next(&query, 5, 10_000).await.expect(channel) {
            let event = parse_binxml(&record.binxml).unwrap_or_else(|e| panic!("{channel}: {e}"));
            let system = EventSystem::new(&event).expect("System");
            assert!(!system.provider.is_empty() && system.time_created.is_some());
            assert_eq!(system.record_id, Some(record.record_numbers[0]), "{channel}");
            events += 1;
            if let Ok(publisher) = client.open_publisher(&system.provider, ENGLISH).await {
                let message = client.event_message(&publisher, &event).await;
                messages += usize::from(message.is_ok_and(|m| !m.is_empty()));
                client.close_publisher(publisher).await.unwrap();
            }
        }
        client.close_query(query).await.unwrap();
    }
    println!(
        "{} channels, {refused} refused, {} publishers, {events} events, {messages} messages",
        channels.len(),
        publishers.len()
    );
    assert!(events > 50 && messages * 2 > events);

    // The oldest event by a seek, and the same first event for a subscription.
    let query = client
        .query(Some("System"), "*", query_flags::OLDEST_FIRST)
        .await
        .unwrap();
    client.seek(&query, 0, None, seek_flags::FIRST).await.expect("seek");
    let oldest = client.next(&query, 1, 10_000).await.unwrap().remove(0);
    client.close_query(query).await.unwrap();
    let subscription = client
        .subscribe(Some("System"), "*", None, subscribe_flags::OLDEST_RECORD)
        .await
        .expect("subscribe");
    let first = client.next(&subscription, 1, 10_000).await.unwrap().remove(0);
    assert_eq!(first.record_numbers, oldest.record_numbers);
    client.close_query(subscription).await.unwrap();
    assert!(
        client
            .query(Some("System"), "*[", query_flags::OLDEST_FIRST)
            .await
            .is_err()
    );

    let publisher = client
        .open_publisher("Microsoft-Windows-Kernel-General", 0)
        .await
        .expect("a publisher");
    assert!(publisher.guid.is_some());
    for property in [
        publisher_property::LEVELS,
        publisher_property::TASKS,
        publisher_property::OPCODES,
        publisher_property::KEYWORDS,
    ] {
        client
            .publisher_properties(&publisher, property)
            .await
            .expect("properties");
    }
    client.close_publisher(publisher).await.unwrap();
    // The names of the standard levels need no publisher.
    let mut request = MessageRequest {
        event: ironmsrpc_even6::EventDescriptor::default(),
        message_id: None,
        values: &[],
        flags: message_flags::LEVEL,
    };
    request.event.level = 2;
    let level = client.message(None, &request).await.expect("the name of a level");
    assert!(!level.is_empty());
    client.into_rpc().close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn export_and_clear_the_log_of_the_environment() {
    let (Some(server), Some(user), Some(password), Some(log)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
        env("IRONMSRPC_TEST_EVENT_LOG"),
    ) else {
        return;
    };
    // Connected first: without it, the files could not be deleted.
    let files = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = files
        .authenticate(&smb::Credentials::new(user.clone(), password.clone()))
        .await
        .expect("SMB session");
    let windows = session.tree_connect("ADMIN$").await.expect("ADMIN$");
    let Some(client) = connect(&server, user, password).await else {
        return;
    };

    let names = ["export", "clear"].map(|n| format!("ironmsrpc-{n}-{}.evtx", std::process::id()));
    let [exported_file, cleared_file] = names.each_ref().map(|n| format!(r"C:\Windows\Temp\{n}"));
    let export = async |query| {
        client
            .export_log(Some(&log), query, &exported_file, query_flags::CHANNEL_PATH)
            .await
    };
    let wrong = export("*[").await;
    let exported = export("*").await;
    let exported_again = export("*").await;
    let read = client.query(Some(&exported_file), "*", query_flags::FILE_PATH).await;
    let was_read = read.is_ok();
    if let Ok(query) = read {
        client.close_query(query).await.expect("close the query");
    }
    let cleared = client.clear_log(&log, Some(&cleared_file)).await;
    let information = client.log_information(&log, query_flags::CHANNEL_PATH).await;
    let mut removed = Vec::new();
    for name in &names {
        removed.push(windows.remove_file(&format!(r"Temp\{name}")).await);
    }

    wrong.expect_err("a query that is wrong");
    exported.expect("EvtRpcExportLog");
    assert!(
        matches!(exported_again, Err(Error::Status { status, .. }) if status == error::FILE_EXISTS),
        "{exported_again:?}"
    );
    assert!(was_read, "the exported file is a log");
    cleared.expect("EvtRpcClearLog");
    // The Security log has an event about it.
    assert!(information.expect("what the log holds").record_count <= 1);
    for result in removed {
        result.expect("delete a file that the server made");
    }
    client.into_rpc().close().await.unwrap();
}
