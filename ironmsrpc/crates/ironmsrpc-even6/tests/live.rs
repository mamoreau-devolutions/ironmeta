//! Live test against a Windows server that only reads. It does nothing unless `IRONMSRPC_TEST_SERVER`,
//! `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set, or when the server's firewall blocks the
//! service.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::time::Duration;

use ironmsrpc_even6::{
    EVENT_SERVICE, EventServiceClient, EventSystem, MessageRequest, message_flags, parse_binxml, publisher_property,
    query_flags, seek_flags, subscribe_flags,
};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::sspi_binder;

/// Windows has no messages for the language 0.
const ENGLISH: u32 = 1033;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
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
    let binder = sspi_binder(
        BindConfig::new(vec![EVENT_SERVICE]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let connect = EventServiceClient::connect_tcp(&server, binder);
    let Ok(client) = tokio::time::timeout(Duration::from_secs(5), connect).await else {
        println!("the firewall blocks the event log service");
        return;
    };
    let client = client.expect("bind IEventService");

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
