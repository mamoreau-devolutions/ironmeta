//! Multichannel: more connections bound to one session ([MS-SMB2] 3.2.4.1.7, 3.2.5.3.3, 3.3.5.5).

use std::time::{Duration, Instant};

use ironsmb_server::{Dialect, ServerConfig};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::oplock::LeaseState;
use ironsmb_tokio::{Caching, Client, ClientConfig, EncryptionMode, Error, OpenOptions, Session};

use crate::common::{Fixture, SHARE, credentials, pattern};

async fn session(fixture: &Fixture, config: ClientConfig) -> Session {
    fixture
        .client(config)
        .await
        .authenticate(&credentials())
        .await
        .expect("authenticate")
}

/// Waits until the client noticed the channels it lost.
pub(crate) async fn wait_for_channels(session: &Session, count: usize) {
    let deadline = Instant::now() + crate::common::PATIENCE;
    while session.channel_count() != count {
        assert!(
            Instant::now() < deadline,
            "{} channels, not {count}",
            session.channel_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn channels_carry_the_requests_of_a_session() {
    let cases = [
        (Dialect::SMB_3_0, EncryptionMode::Disabled),
        (Dialect::SMB_3_0_2, EncryptionMode::Disabled),
        (Dialect::SMB_3_1_1, EncryptionMode::Disabled),
        (Dialect::SMB_3_1_1, EncryptionMode::Required),
    ];
    for (dialect, encryption) in cases {
        let fixture = Fixture::start().await;
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let (primary, relay) = fixture.severable_client(config).await;
        let session = primary.authenticate(&credentials()).await.expect("authenticate");
        assert!(primary.connection_info().supports_multichannel(), "{dialect:?}");

        let interfaces = session.network_interfaces().await.expect("interfaces");
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].address, fixture.addr(), "{dialect:?}");
        session.add_channel(interfaces[0].address).await.expect("add a channel");
        assert_eq!(session.channel_count(), 2);

        // Requests take turns on the channels, each signed with its own key (or encrypted).
        let tree = session.tree_connect(SHARE).await.expect("tree connect");
        for i in 0..8u8 {
            let data = pattern(10_000 + usize::from(i), i);
            tree.write_file(&format!("file{i}.bin"), &data).await.expect("write");
            assert_eq!(tree.read_file(&format!("file{i}.bin")).await.expect("read"), data);
        }

        // The first connection goes: the session goes on over the other one.
        relay.sever();
        wait_for_channels(&session, 1).await;
        assert_eq!(tree.list_directory("").await.expect("list").len(), 8, "{dialect:?}");
        tree.write_file("after.txt", b"still here").await.expect("write");
        assert_eq!(
            std::fs::read(fixture.path("after.txt")).expect("on disk"),
            b"still here"
        );
    }
}

#[tokio::test]
async fn parallel_requests_spread_over_channels() {
    let fixture = Fixture::start().await;
    let session = session(&fixture, ClientConfig::default()).await;
    for _ in 0..3 {
        session
            .add_channel_stream(fixture.connect())
            .await
            .expect("add a channel");
    }
    assert_eq!(session.channel_count(), 4);
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let tasks: Vec<_> = (0..32u8)
        .map(|i| {
            let tree = tree.clone();
            tokio::spawn(async move {
                let data = pattern(200_000, i);
                let name = format!("parallel{i}.bin");
                tree.write_file(&name, &data).await.expect("write");
                assert_eq!(tree.read_file(&name).await.expect("read"), data);
            })
        })
        .collect();
    for task in tasks {
        task.await.expect("task");
    }
}

#[tokio::test]
async fn opens_survive_the_loss_of_their_channel() {
    let fixture = Fixture::start().await;
    let config = ClientConfig::default();
    let (primary, relay) = fixture.severable_client(config.clone()).await;
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");

    // Opens, a lease and a lock taken through both channels.
    let rw = OpenOptions::new().read(true).write(true).create(true);
    let mut files = Vec::new();
    for i in 0..4 {
        let file = tree
            .open(&format!("held{i}.txt"), &rw.clone().lease(LeaseState::RWH))
            .await
            .expect("open");
        file.write_all_at(0, b"0123456789").await.expect("write");
        file.lock(0, 4, true).await.expect("lock");
        files.push(file);
    }
    let mut breaks = primary.breaks();

    relay.sever();
    wait_for_channels(&session, 1).await;

    let other = fixture.tree(ClientConfig::default()).await;
    for (i, file) in files.iter().enumerate() {
        let name = format!("held{i}.txt");
        // The locks are still held, and the handles still work.
        let probe = other.open(&name, &OpenOptions::new().read(true).write(true)).await;
        let started = Instant::now();
        let probe = probe.expect("open by another client");
        assert!(
            started.elapsed() < crate::common::ACKNOWLEDGED,
            "the break was acknowledged"
        );
        // The lease broke over the remaining channel, which acknowledged it.
        assert_eq!(file.caching().lease_state(), LeaseState::RH, "{name}");
        assert!(
            !probe.try_lock(0, 4, true).await.expect("try lock"),
            "{name}: lock kept"
        );
        file.write_all_at(4, b"XY").await.expect("write through the handle");
        assert_eq!(file.read_at(0, 10).await.expect("read"), b"0123XY6789");
        probe.close().await.expect("close");
    }
    let broke = tokio::time::timeout(crate::common::PATIENCE, breaks.recv()).await;
    assert!(broke.is_ok(), "break events reach the session's subscribers");
    for file in files {
        file.close().await.expect("close");
    }
}

#[tokio::test]
async fn binding_rules() {
    // Without multichannel on the server, or before SMB 3.0, there is nothing to bind.
    let fixture = Fixture::with_config(|config| ServerConfig {
        multichannel: false,
        ..config
    })
    .await;
    let session = session(&fixture, ClientConfig::default()).await;
    let error = session
        .add_channel_stream(fixture.connect())
        .await
        .expect_err("disabled");
    assert!(matches!(error, Error::InvalidInput(_)), "{error}");
    assert_eq!(
        session.network_interfaces().await.expect_err("disabled").status(),
        Some(NtStatus::INVALID_DEVICE_REQUEST)
    );

    let fixture = Fixture::start().await;
    let smb21 = ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_2_1);
    let session = self::session(&fixture, smb21).await;
    assert!(matches!(
        session.add_channel_stream(fixture.connect()).await,
        Err(Error::InvalidInput(_))
    ));

    // A channel negotiates with the session's configuration: another ClientGuid does not do.
    let config = ClientConfig::default();
    let session = self::session(&fixture, config.clone()).await;
    let stranger = fixture.client(ClientConfig::default()).await;
    assert!(matches!(session.bind(&stranger).await, Err(Error::InvalidInput(_))));

    // A connection binds once.
    let channel = fixture.client(config).await;
    session.bind(&channel).await.expect("bind");
    let error = session.bind(&channel).await.expect_err("bound already");
    assert_eq!(error.status(), Some(NtStatus::REQUEST_NOT_ACCEPTED));
    assert_eq!(session.channel_count(), 2);

    // Logging off on one channel ends the session on all of them.
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    session.logoff().await.expect("logoff");
    let error = tree.list_directory("").await.expect_err("logged off");
    assert_eq!(error.status(), Some(NtStatus::USER_SESSION_DELETED));
}

#[tokio::test]
async fn breaks_reach_the_session_on_any_channel() {
    let fixture = Fixture::start().await;
    let session = session(&fixture, ClientConfig::default()).await;
    let channel = session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let other = fixture.tree(ClientConfig::default()).await;
    let mut breaks = channel.breaks();
    // CREATEs alternate between the channels: break each open, wherever it was made.
    for i in 0..4 {
        let name = format!("cached{i}.txt");
        let file = tree
            .open(
                &name,
                &OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .lease(LeaseState::RWH),
            )
            .await
            .expect("open");
        assert_eq!(file.caching().lease_state(), LeaseState::RWH);
        let started = Instant::now();
        let second = other.open(&name, &OpenOptions::new().read(true)).await.expect("open");
        assert!(started.elapsed() < crate::common::ACKNOWLEDGED, "acknowledged");
        assert!(matches!(file.caching(), Caching::Lease { state, .. } if state == LeaseState::RH));
        tokio::time::timeout(crate::common::PATIENCE, breaks.recv())
            .await
            .expect("break event")
            .expect("break");
        second.close().await.expect("close");
        file.close().await.expect("close");
    }
}

/// A channel lost while nothing was sent on it counts in ChannelSequence like any other ([MS-SMB2] 3.2.7.1).
#[tokio::test]
async fn an_idle_channel_that_is_lost_is_counted() {
    let fixture = Fixture::start().await;
    let (primary, relay) = fixture.severable_client(ClientConfig::default()).await;
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    relay.sever();
    wait_for_channels(&session, 1).await;
    tree.create_directory_all("later").await.expect("create a directory");
    assert_eq!(session.channel_sequence(), 1);
}

/// The session goes on over the channel left: it reauthenticates there, and a durable handle is not reclaimed with
/// a new session, which would end this one.
#[tokio::test]
async fn the_session_outlives_its_first_channel() {
    let fixture = Fixture::start().await;
    let (primary, relay) = fixture.severable_client(ClientConfig::default()).await;
    let primary = primary.with_reconnect_address(fixture.addr());
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let durable = OpenOptions::new().read(true).write(true).create(true);
    let file = tree
        .open("kept.bin", &durable.lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    relay.sever();
    wait_for_channels(&session, 1).await;

    let recovered = tree.recover().await.expect("nothing to recover");
    assert_eq!(recovered.session().session_id(), session.session_id());
    fixture.expire_sessions();
    file.write_all_at(0, b"goes on").await.expect("write");
    assert_eq!(session.reauthentications(), 1);
    assert_eq!(file.tree().session().session_id(), session.session_id());
    file.close().await.expect("close");
}

/// Requests lost with their channel go again on another one, marked as replays, with the session's
/// ChannelSequence counting the loss ([MS-SMB2] 3.2.7.1, 3.3.5.2.10).
#[tokio::test]
async fn requests_lost_with_their_channel_are_replayed() {
    let fixture = Fixture::start().await;
    let (primary, relay) = fixture.severable_client(ClientConfig::default()).await;
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    assert_eq!(session.channel_sequence(), 0);
    let file = std::sync::Arc::new(
        tree.open("replayed.bin", &OpenOptions::new().read(true).write(true).create(true))
            .await
            .expect("open"),
    );

    // Writes in flight on both channels when one of them goes.
    let block = 4096;
    let count = 256;
    let data = pattern(block * count, 3);
    let mut writes = tokio::task::JoinSet::new();
    let mut relay = Some(relay);
    for i in 0..count {
        let file = std::sync::Arc::clone(&file);
        let chunk = data[i * block..(i + 1) * block].to_vec();
        writes.spawn(async move { file.write_all_at((i * block) as u64, &chunk).await });
        if i == count / 4
            && let Some(relay) = relay.take()
        {
            relay.sever();
        }
    }
    while let Some(result) = writes.join_next().await {
        result
            .expect("task")
            .expect("every write completes, on the remaining channel if need be");
    }
    wait_for_channels(&session, 1).await;
    assert_eq!(session.channel_sequence(), 1, "one channel lost");
    assert!(file.read_to_end().await.expect("read") == data);
    // Requests go on with the new ChannelSequence.
    file.write_all_at(0, b"after").await.expect("write");
}

/// `Session::connect_interfaces` adds channels on the reachable interfaces, several on an RSS-capable one.
#[tokio::test]
async fn connect_interfaces_picks_reachable_interfaces() {
    use ironsmb_tokio::pdu::network::{InterfaceCapability, NetworkInterfaceInfo};

    let fixture = Fixture::with_config(|mut config: ServerConfig| {
        config.network_interfaces = vec![
            NetworkInterfaceInfo {
                if_index: 1,
                capability: InterfaceCapability::RSS_CAPABLE,
                link_speed: 10_000_000_000,
                address: "127.0.0.1:0".parse().expect("address"),
            },
            // Faster, so tried first, but nothing listens there.
            NetworkInterfaceInfo {
                if_index: 2,
                capability: InterfaceCapability::RSS_CAPABLE,
                link_speed: 40_000_000_000,
                address: "127.0.0.2:0".parse().expect("address"),
            },
        ];
        config
    })
    .await;
    let client = fixture.tcp_client(ClientConfig::default()).await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let added = session.connect_interfaces(3).await.expect("connect interfaces");
    assert_eq!(added.len(), 2);
    assert_eq!(session.channel_count(), 3);
    // Asked for no more than there are.
    assert!(session.connect_interfaces(3).await.expect("again").is_empty());
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let data = pattern(1 << 20, 4);
    tree.write_file("spread.bin", &data).await.expect("write");
    assert!(tree.read_file("spread.bin").await.expect("read") == data);
}

/// `Session::refresh_channels` and `Session::watch_interfaces` follow the server's interfaces ([MS-SMB2] 3.2.6.3):
/// channels on an address the server stops reporting go, and come back when it reports it again.
#[tokio::test]
async fn channels_follow_the_server_interfaces() {
    use ironsmb_tokio::pdu::network::{InterfaceCapability, NetworkInterfaceInfo};

    let interface = |address: &str| NetworkInterfaceInfo {
        if_index: 1,
        capability: InterfaceCapability::RSS_CAPABLE,
        link_speed: 10_000_000_000,
        address: address.parse().expect("address"),
    };
    let fixture = Fixture::with_config(|mut config: ServerConfig| {
        config.network_interfaces = vec![interface("127.0.0.1:0")];
        config
    })
    .await;
    let client = fixture.tcp_client(ClientConfig::default()).await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    assert_eq!(session.connect_interfaces(3).await.expect("connect").len(), 2);
    assert_eq!(session.channel_count(), 3);

    // The interface the channels use is gone; the new one cannot be reached.
    fixture.set_network_interfaces(vec![interface("127.0.0.2:0")]);
    let refresh = session.refresh_channels(3).await.expect("refresh");
    assert_eq!((refresh.added.len(), refresh.removed), (0, 2));
    assert_eq!(session.channel_count(), 1);

    // It is back.
    fixture.set_network_interfaces(vec![interface("127.0.0.1:0")]);
    let refresh = session.refresh_channels(3).await.expect("refresh");
    assert_eq!((refresh.added.len(), refresh.removed), (2, 0));
    assert_eq!(session.channel_count(), 3);
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let data = pattern(1 << 20, 6);
    tree.write_file("refreshed.bin", &data).await.expect("write");
    assert!(tree.read_file("refreshed.bin").await.expect("read") == data);

    // The same, on its own.
    let watch = session.watch_interfaces(3, Duration::from_millis(50));
    fixture.set_network_interfaces(vec![interface("127.0.0.2:0")]);
    wait_for_channels(&session, 1).await;
    fixture.set_network_interfaces(vec![interface("127.0.0.1:0")]);
    wait_for_channels(&session, 3).await;
    drop(watch);
    fixture.set_network_interfaces(vec![interface("127.0.0.2:0")]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(session.channel_count(), 3, "no refresh once the watch is dropped");
    assert!(tree.read_file("refreshed.bin").await.expect("read") == data);
}

/// The server counts the requests still outstanding with an older ChannelSequence ([MS-SMB2] 3.3.5.2.10): while
/// one is pending, a replayed WRITE on the same open fails with `STATUS_FILE_NOT_AVAILABLE` (the original may
/// still run); once it completes, the replay goes through.
#[tokio::test]
async fn replays_wait_for_the_requests_of_the_older_sequence() {
    use ironsmb_tokio::pdu::{CompletionFilter, HeaderFlags, RequestBody, WriteRequest};

    let fixture = Fixture::start().await;
    let (primary, relay) = fixture.severable_client(ClientConfig::default()).await;
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let rw = OpenOptions::new().read(true).write(true).create(true);
    tree.open("contended.bin", &rw)
        .await
        .expect("create")
        .close()
        .await
        .expect("close");
    let other = fixture.tree(ClientConfig::default()).await;
    let holder = other.open("contended.bin", &rw).await.expect("open by another client");
    holder.lock(0, 4, true).await.expect("lock");

    // A change notification keeps the first channel busy, so that what follows goes on the second one.
    let watcher = tree.watch("", CompletionFilter::FILE_NAME, false).await.expect("watch");
    let busy = tokio::spawn(async move { watcher.next().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let file = std::sync::Arc::new(tree.open("contended.bin", &rw).await.expect("open"));
    let waiting = tokio::spawn({
        let file = std::sync::Arc::clone(&file);
        async move { file.lock(0, 4, true).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished(), "the lock waits");

    // The first channel is lost: the session's ChannelSequence moves on, the pending LOCK keeps the old one.
    relay.sever();
    wait_for_channels(&session, 1).await;
    let deadline = Instant::now() + crate::common::PATIENCE;
    while session.channel_sequence() == 0 {
        assert!(Instant::now() < deadline, "the loss was not counted");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The notification went again on the second channel, where it waits: drop it.
    busy.abort();
    assert_eq!(session.channel_sequence(), 1);

    let write = |flags| {
        let body = RequestBody::Write(WriteRequest {
            offset: 100,
            file_id: file.file_id(),
            data: b"replayed".to_vec(),
            ..WriteRequest::default()
        });
        session.request_raw(body, tree.tree_id(), false, flags)
    };
    let replayed = write(HeaderFlags::REPLAY_OPERATION).await.expect("replay");
    assert_eq!(replayed.header.status, NtStatus::FILE_NOT_AVAILABLE);
    let written = write(HeaderFlags::empty()).await.expect("write");
    assert_eq!(written.header.status, NtStatus::SUCCESS, "not a replay");

    holder.unlock(0, 4).await.expect("unlock");
    tokio::time::timeout(crate::common::PATIENCE, waiting)
        .await
        .expect("the lock is granted in time")
        .expect("task")
        .expect("lock granted");
    let replayed = write(HeaderFlags::REPLAY_OPERATION).await.expect("replay");
    assert_eq!(replayed.header.status, NtStatus::SUCCESS, "nothing older outstanding");
}

/// A write lost with its channel goes again until the requests sent before the loss are over: meanwhile the server
/// refuses it ([MS-SMB2] 3.3.5.2.10), as Samba does while it still writes what came on another channel.
#[tokio::test]
async fn refused_replays_go_again() {
    use ironsmb_tokio::pdu::CompletionFilter;
    use tokio::io::AsyncReadExt as _;

    let fixture = Fixture::start().await;
    let rw = OpenOptions::new().read(true).write(true).create(true);
    let holder = fixture.tree(ClientConfig::default()).await;
    let holder = holder.open("refused.bin", &rw).await.expect("open by another client");
    holder.lock(0, 4, true).await.expect("lock");

    // The first channel goes through a relay that, once told, keeps the next request to itself and closes.
    let mut server = fixture.connect();
    let (client_end, mut relay_end) = tokio::io::duplex(1 << 20);
    let (hold, mut held) = tokio::sync::oneshot::channel::<()>();
    let relay = tokio::spawn(async move {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut relay_end, &mut server) => {}
            _ = &mut held => {
                let mut taken = vec![0; 8 * 1024];
                relay_end.read_exact(&mut taken).await.expect("the write");
            }
        }
    });
    let client = Client::connect_stream(client_end, "localhost", crate::common::patient(ClientConfig::default()))
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");

    // A change notification keeps the first channel busy, so that the LOCK waits on the second one.
    let watcher = tree.watch("", CompletionFilter::FILE_NAME, false).await.expect("watch");
    let busy = tokio::spawn(async move { watcher.next().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    session
        .add_channel_stream(fixture.connect())
        .await
        .expect("add a channel");
    let file = std::sync::Arc::new(tree.open("refused.bin", &rw).await.expect("open"));
    let waiting = tokio::spawn({
        let file = std::sync::Arc::clone(&file);
        async move { file.lock(0, 4, true).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished(), "the lock waits");

    // Now the first channel is the idle one: the write goes there, and is lost.
    busy.abort();
    assert!(busy.await.expect_err("aborted").is_cancelled());
    tokio::time::sleep(Duration::from_millis(100)).await;
    hold.send(()).expect("the relay runs");
    let writing = tokio::spawn({
        let file = std::sync::Arc::clone(&file);
        async move { file.write_all_at(100, &[7; 16 * 1024]).await }
    });
    relay.await.expect("relay");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(session.channel_sequence(), 1);
    assert!(!writing.is_finished(), "refused, and sent again");

    holder.unlock(0, 4).await.expect("unlock");
    writing.await.expect("task").expect("write");
    waiting.await.expect("task").expect("lock granted");
}

/// A connection that is lost with the next request on it, once `lose` is notified.
pub(crate) fn fragile(
    mut server: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    lose: std::sync::Arc<tokio::sync::Notify>,
) -> tokio::io::DuplexStream {
    use tokio::io::AsyncReadExt as _;
    let (client, mut relay) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut relay, &mut server) => {}
            () = lose.notified() => {
                let _ = relay.read(&mut [0; 64]).await;
            }
        }
    });
    client
}

/// [MS-SMB2] 3.2.7.1: the session goes on over its other channels, also when the lost one was reauthenticating it.
#[tokio::test]
async fn a_channel_lost_while_reauthenticating() {
    let fixture = Fixture::start().await;
    let lose = std::sync::Arc::new(tokio::sync::Notify::new());
    let config = crate::common::patient(ClientConfig::default());
    let primary = Client::connect_stream(
        fragile(fixture.connect(), std::sync::Arc::clone(&lose)),
        "localhost",
        config,
    )
    .await
    .expect("connect");
    let session = primary.authenticate(&credentials()).await.expect("authenticate");
    session.add_channel(fixture.addr()).await.expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    lose.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;
    fixture.expire_sessions();
    // The channels take turns: one of the two meets the loss.
    for _ in 0..2 {
        session.reauthenticate().await.expect("reauthenticate");
    }
    wait_for_channels(&session, 1).await;
    tree.write_file("after.txt", b"still here").await.expect("write");
}

/// What waits on a channel that the session drops, its connection being open, goes again on another one.
#[tokio::test]
async fn requests_on_a_dropped_channel_go_again() {
    use ironsmb_tokio::pdu::CompletionFilter;
    use ironsmb_tokio::pdu::network::{InterfaceCapability, NetworkInterfaceInfo};

    let interface = |address: &str| NetworkInterfaceInfo {
        if_index: 1,
        capability: InterfaceCapability::RSS_CAPABLE,
        link_speed: 10_000_000_000,
        address: address.parse().expect("address"),
    };
    let fixture = Fixture::with_config(|mut config: ServerConfig| {
        config.network_interfaces = vec![interface("127.0.0.1:0")];
        config
    })
    .await;
    let client = fixture.tcp_client(ClientConfig::default()).await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    assert_eq!(session.connect_interfaces(2).await.expect("connect").len(), 1);

    // One watch waits on each channel, each going on the one with fewer requests.
    let mut watches = Vec::new();
    for _ in 0..2 {
        let watcher = tree.watch("", CompletionFilter::FILE_NAME, false).await.expect("watch");
        watches.push(tokio::spawn(async move { watcher.next().await }));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    fixture.set_network_interfaces(vec![interface("127.0.0.2:0")]);
    assert_eq!(session.refresh_channels(2).await.expect("refresh").removed, 1);
    for watch in watches {
        // Until the server has the one that goes again.
        for change in 0.. {
            if watch.is_finished() {
                break;
            }
            let name = format!("seen{change}.txt");
            tree.write_file(&name, b"seen").await.expect("write");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        watch.await.expect("task").expect("the change");
    }
    assert_eq!(session.channel_sequence(), 1);
}

/// The channel is lost when a request goes again after the session expired and was reauthenticated.
#[tokio::test]
async fn a_channel_lost_after_reauthenticating() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const WRITE: u16 = 9;
    let fixture = Fixture::start().await;
    let writes = Arc::new(AtomicUsize::new(0));
    // Loses the connection that carries the second WRITE of the session.
    let losing = || {
        let (mut server_read, mut server_write) = tokio::io::split(fixture.connect());
        let (client, relay) = tokio::io::duplex(1 << 20);
        let (mut relay_read, mut relay_write) = tokio::io::split(relay);
        let writes = Arc::clone(&writes);
        tokio::spawn(async move {
            let requests = async {
                while let Ok(length) = relay_read.read_u32().await {
                    let mut message = vec![0; length as usize];
                    relay_read.read_exact(&mut message).await.expect("a frame");
                    if u16::from_le_bytes([message[12], message[13]]) == WRITE
                        && writes.fetch_add(1, Ordering::SeqCst) == 1
                    {
                        return;
                    }
                    server_write.write_u32(length).await.expect("forward");
                    server_write.write_all(&message).await.expect("forward");
                }
            };
            tokio::select! {
                () = requests => {}
                _ = tokio::io::copy(&mut server_read, &mut relay_write) => {}
            }
        });
        client
    };
    let config = crate::common::patient(ClientConfig::default());
    let client = Client::connect_stream(losing(), "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    session.add_channel_stream(losing()).await.expect("add a channel");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("expired.txt", &options).await.expect("open");
    fixture.expire_sessions();
    file.write_all_at(0, b"written").await.expect("write");
    assert_eq!(writes.load(Ordering::SeqCst), 3);
    assert_eq!(session.channel_count(), 1);
}
