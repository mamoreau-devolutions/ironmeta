//! Durable handles: opens that outlive a lost connection and are reclaimed on a new one ([MS-SMB2] 3.2.4.4,
//! 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12).

use std::time::{Duration, Instant};

use ironsmb_server::{Dialect, User};
use ironsmb_tokio::connector::SspiPackage;
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::fscc::{OplockLevel, ShareAccess};
use ironsmb_tokio::pdu::oplock::LeaseState;
use ironsmb_tokio::{Caching, Client, ClientConfig, DurableHandle, EncryptionMode, File, OpenOptions, Tree};

use crate::common::{Fixture, SHARE, Severable, credentials, credentials_for};

const BOB: &str = "bob";
const BOB_PASSWORD: &str = "Builder-2026";

fn rw() -> OpenOptions {
    OpenOptions::new().read(true).write(true)
}

async fn tree_of(client: &Client, user: Option<(&str, &str)>) -> Tree {
    let credentials = user.map_or_else(credentials, |(user, password)| credentials_for(user, password));
    let session = client.authenticate(&credentials).await.expect("authenticate");
    session.tree_connect(SHARE).await.expect("tree connect")
}

async fn severable_tree(fixture: &Fixture, config: ClientConfig) -> (Tree, Severable) {
    let (client, relay) = fixture.severable_client(config).await;
    (tree_of(&client, None).await, relay)
}

/// Reconnects once the server noticed the lost connection: until then the handle is not found.
async fn reconnect(tree: &Tree, handle: &DurableHandle) -> ironsmb_tokio::Result<File> {
    let deadline = Instant::now() + crate::common::PATIENCE;
    loop {
        match tree.reconnect(handle).await {
            Err(error) if error.status() == Some(NtStatus::OBJECT_NAME_NOT_FOUND) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
}

#[tokio::test]
async fn durable_handle_survives_a_lost_connection() {
    let cases = [
        (Dialect::SMB_2_0_2, false, EncryptionMode::Disabled),
        (Dialect::SMB_2_1, true, EncryptionMode::Disabled),
        (Dialect::SMB_2_1, false, EncryptionMode::Disabled),
        (Dialect::SMB_3_0, true, EncryptionMode::Disabled),
        (Dialect::SMB_3_1_1, true, EncryptionMode::Required),
        (Dialect::SMB_3_1_1, false, EncryptionMode::Disabled),
    ];
    for (dialect, lease, encryption) in cases {
        let fixture = Fixture::start().await;
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let options = if lease {
            rw().create(true).lease(LeaseState::RWH)
        } else {
            rw().create(true).oplock(OplockLevel::BATCH)
        };
        let file = tree.open("durable.txt", &options.durable(true)).await.expect("open");
        let handle = file.durable_handle().expect("durable");
        assert_eq!(handle.is_v2(), dialect.is_smb3(), "{dialect:?}");
        file.write_all_at(0, b"before ").await.expect("write");

        relay.sever();
        assert!(file.write_all_at(7, b"lost").await.is_err(), "the connection is gone");

        // A new connection of the same client (same ClientGuid) reclaims the open, its caching and its data.
        let client = fixture.client(config).await;
        let tree = tree_of(&client, None).await;
        let file = reconnect(&tree, &handle).await.expect("reconnect");
        if lease {
            assert_eq!(file.caching().lease_state(), LeaseState::RWH, "{dialect:?}");
        } else {
            assert_eq!(file.caching(), Caching::Oplock(OplockLevel::BATCH), "{dialect:?}");
        }
        file.write_all_at(7, b"after").await.expect("write after reconnection");
        assert_eq!(file.read_to_end().await.expect("read"), b"before after");
        // Durable again: the reclaimed handle can be reclaimed in turn.
        assert!(file.durable_handle().is_some());
        file.close().await.expect("close");
        assert_eq!(
            std::fs::read(fixture.path("durable.txt")).expect("on disk"),
            b"before after"
        );
    }
}

#[tokio::test]
async fn durable_handles_need_a_batch_oplock_or_handle_caching() {
    let fixture = Fixture::start().await;
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let tree = fixture
            .tree(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        tree.write_file("plain.txt", b"x").await.expect("write");
        for options in [
            rw(),
            rw().oplock(OplockLevel::II),
            rw().oplock(OplockLevel::EXCLUSIVE),
            rw().lease(LeaseState::RW),
        ] {
            let file = tree.open("plain.txt", &options.durable(true)).await.expect("open");
            assert!(file.durable_handle().is_none(), "{dialect:?}: {:?}", file.caching());
            file.close().await.expect("close");
        }
        let file = tree
            .open("plain.txt", &rw().lease(LeaseState::RH).durable(true))
            .await
            .expect("open");
        assert!(
            file.durable_handle().is_some(),
            "{dialect:?}: read and handle caching suffice"
        );
        file.close().await.expect("close");
    }

    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        durable_handles: false,
        ..config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = tree
        .open("off.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    assert!(file.durable_handle().is_none(), "disabled on the server");
}

#[tokio::test]
async fn only_the_same_user_reclaims_a_durable_handle() {
    let fixture = Fixture::with_config(|config| config.with_user(User::new(BOB, BOB_PASSWORD))).await;
    let config = ClientConfig::default();
    let (tree, relay) = severable_tree(&fixture, config.clone()).await;
    let file = tree
        .open("mine.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    let handle = file.durable_handle().expect("durable");
    relay.sever();

    let client = fixture.client(config.clone()).await;
    let bob = tree_of(&client, Some((BOB, BOB_PASSWORD))).await;
    let error = reconnect(&bob, &handle).await.expect_err("another user");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));

    // Another client (another ClientGuid) does not get the lease back either.
    let stranger = fixture.tree(ClientConfig::default()).await;
    let error = stranger.reconnect(&handle).await.expect_err("another client");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));

    // The failures left the open waiting for its owner.
    let client = fixture.client(config).await;
    let tree = tree_of(&client, None).await;
    let file = tree.reconnect(&handle).await.expect("the owner reconnects");
    file.close().await.expect("close");
    let error = tree.reconnect(&handle).await.expect_err("closed for good");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
}

#[tokio::test]
async fn unclaimed_durable_handles_expire() {
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        durable_handle_timeout: Duration::from_millis(300),
        ..config
    })
    .await;
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = tree
            .open("expiring.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
            .await
            .expect("open");
        let handle = file.durable_handle().expect("durable");
        assert_eq!(handle.timeout().is_some(), dialect.is_smb3(), "only version 2 says");
        relay.sever();
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let client = fixture.client(config).await;
        let tree = tree_of(&client, None).await;
        let error = tree.reconnect(&handle).await.expect_err("expired");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND), "{dialect:?}");
        // Expired means closed: a new open gets the whole lease.
        let file = tree
            .open("expiring.txt", &rw().lease(LeaseState::RWH))
            .await
            .expect("open");
        assert_eq!(file.caching().lease_state(), LeaseState::RWH, "{dialect:?}");
        file.close().await.expect("close");
    }
}

#[tokio::test]
async fn opens_by_others_break_disconnected_durable_handles() {
    for dialect in [Dialect::SMB_2_0_2, Dialect::SMB_3_1_1] {
        let fixture = Fixture::start().await;
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let other = fixture.tree(ClientConfig::default()).await;

        // A batch oplock breaks to level II: not enough to stay durable, the open closes.
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = tree
            .open("batch.txt", &rw().create(true).oplock(OplockLevel::BATCH).durable(true))
            .await
            .expect("open");
        let handle = file.durable_handle().expect("durable");
        relay.sever();
        let started = Instant::now();
        let second = other.open("batch.txt", &rw()).await.expect("open by another client");
        assert!(
            started.elapsed() < crate::common::ACKNOWLEDGED,
            "no wait for a lost connection"
        );
        let client = fixture.client(config.clone()).await;
        let tree = tree_of(&client, None).await;
        let error = tree.reconnect(&handle).await.expect_err("broken");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND), "{dialect:?}");
        second.close().await.expect("close");

        if !dialect.is_smb3() {
            continue;
        }
        // A lease keeps read and handle caching: the handle stays durable, without write caching.
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = tree
            .open("leased.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
            .await
            .expect("open");
        let handle = file.durable_handle().expect("durable");
        relay.sever();
        let second = other.open("leased.txt", &rw()).await.expect("open by another client");
        let (tree, relay) = severable_tree(&fixture, config.clone()).await;
        let file = reconnect(&tree, &handle).await.expect("reconnect");
        assert_eq!(file.caching().lease_state(), LeaseState::RH);
        let handle = file.durable_handle().expect("still durable");
        relay.sever();

        // Writing breaks the rest of the lease: the open closes, now or once the server sees the connection gone.
        second.write_all_at(0, b"changed").await.expect("write");
        let client = fixture.client(config).await;
        let tree = tree_of(&client, None).await;
        let error = tree.reconnect(&handle).await.expect_err("broken");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
        second.close().await.expect("close");
    }
}

async fn continuously_available() -> Fixture {
    Fixture::with_config(|mut config| {
        for share in &mut config.shares {
            share.continuously_available = true;
        }
        config
    })
    .await
}

/// Persistent handles ([MS-SMB2] 3.2.4.3.5, 3.3.5.9.10): on a continuously available share, durable without an
/// oplock or a lease, and kept whatever other clients do meanwhile.
#[tokio::test]
async fn persistent_handle_needs_no_caching() {
    let fixture = continuously_available().await;
    let (tree, relay) = severable_tree(&fixture, ClientConfig::default()).await;
    assert!(tree.is_continuously_available());
    assert!(tree.session().client().connection_info().supports_persistent_handles());
    let file = tree
        .open("persistent.txt", &rw().create(true).persistent(true))
        .await
        .expect("open");
    assert_eq!(file.caching(), Caching::None);
    let handle = file.durable_handle().expect("durable");
    assert!(handle.is_persistent() && handle.is_v2());
    file.write_all_at(0, b"kept ").await.expect("write");
    relay.sever();

    // Another client opens and writes the file meanwhile: a durable handle would be lost, not this one.
    let other = fixture.tree(ClientConfig::default()).await;
    let theirs = other.open("persistent.txt", &rw()).await.expect("other open");
    theirs.write_all_at(5, b"while away ").await.expect("other write");
    theirs.close().await.expect("close");

    let client = fixture.client(ClientConfig::default()).await;
    let tree = tree_of(&client, None).await;
    let file = reconnect(&tree, &handle).await.expect("reconnect");
    assert!(file.durable_handle().is_some_and(|h| h.is_persistent()));
    file.write_all_at(16, b"back").await.expect("write");
    file.close().await.expect("close");
    assert_eq!(
        std::fs::read(fixture.path("persistent.txt")).expect("on disk"),
        b"kept while away back"
    );
}

#[tokio::test]
async fn no_persistent_handles_without_continuous_availability() {
    // Not a continuously available share: a plain durable handle, which needs caching.
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(!tree.is_continuously_available());
    let options = rw().create(true).persistent(true);
    let file = tree.open("plain.txt", &options).await.expect("open");
    assert!(file.durable_handle().is_none(), "no caching, no durability");
    let file = tree
        .open("leased.txt", &options.clone().lease(LeaseState::RWH))
        .await
        .expect("open");
    let handle = file.durable_handle().expect("durable");
    assert!(!handle.is_persistent());

    // A server that does not grant them.
    let fixture = Fixture::with_config(|mut config| {
        config.persistent_handles = false;
        for share in &mut config.shares {
            share.continuously_available = true;
        }
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(!tree.session().client().connection_info().supports_persistent_handles());
    let file = tree.open("plain.txt", &options).await.expect("open");
    assert!(file.durable_handle().is_none());

    // SMB 3.0 has them; 2.1 has no continuous availability.
    let fixture = continuously_available().await;
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_0);
    let tree = fixture.tree(config).await;
    let file = tree.open("v30.txt", &options).await.expect("open");
    assert!(file.durable_handle().is_some_and(|h| h.is_persistent()));
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_2_1);
    let tree = fixture.tree(config).await;
    assert!(!tree.is_continuously_available());
}

/// A CREATE sent again with the same `CreateGuid` ([MS-SMB2] 3.3.5.9.10): a replay (`SMB2_FLAGS_REPLAY_OPERATION`)
/// gets the first open back, anything else `STATUS_DUPLICATE_OBJECTID`.
#[tokio::test]
async fn replayed_create_returns_the_same_open() {
    use ironsmb_tokio::pdu::durable::DurableRequestV2;
    use ironsmb_tokio::pdu::fscc::{AccessMask, CreateDisposition, ShareAccess};
    use ironsmb_tokio::pdu::{CreateContext, CreateRequest, HeaderFlags, RequestBody, ResponseBody};

    for persistent in [false, true] {
        let fixture = continuously_available().await;
        let tree = fixture.tree(ClientConfig::default()).await;
        let request = CreateRequest {
            desired_access: AccessMask::FILE_READ_DATA | AccessMask::FILE_WRITE_DATA,
            share_access: ShareAccess::READ | ShareAccess::WRITE,
            create_disposition: CreateDisposition::OPEN_IF,
            name: "replayed.txt".to_owned(),
            contexts: vec![CreateContext::new(
                CreateContext::DURABLE_HANDLE_REQUEST_V2,
                DurableRequestV2 {
                    create_guid: [0x5A; 16],
                    persistent,
                    ..DurableRequestV2::default()
                }
                .encode(),
            )],
            ..CreateRequest::default()
        };
        let send = |flags| {
            tree.session()
                .request_raw(RequestBody::Create(request.clone()), tree.tree_id(), false, flags)
        };
        let first = send(HeaderFlags::empty()).await.expect("create");
        let ResponseBody::Create(first) = first.body else {
            panic!("CREATE response expected: {:?}", first.header.status);
        };
        let again = send(HeaderFlags::empty()).await.expect("create again");
        assert_eq!(
            again.header.status,
            NtStatus::DUPLICATE_OBJECTID,
            "persistent={persistent}"
        );
        let replayed = send(HeaderFlags::REPLAY_OPERATION).await.expect("replay");
        let ResponseBody::Create(replayed) = replayed.body else {
            panic!("CREATE response expected: {:?}", replayed.header.status);
        };
        assert_eq!(replayed.file_id, first.file_id, "persistent={persistent}");
    }
}

/// [MS-SMB2] 3.3.5.11 to 3.3.5.22: a client that uses an open got the answer to its CREATE, which is not replayed
/// from then on.
#[tokio::test]
async fn a_used_open_is_not_replayed() {
    use ironsmb_tokio::pdu::durable::DurableRequestV2;
    use ironsmb_tokio::pdu::fscc::{AccessMask, CreateDisposition};
    use ironsmb_tokio::pdu::{CreateContext, CreateRequest, FlushRequest, HeaderFlags, RequestBody, ResponseBody};

    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let context = DurableRequestV2 {
        create_guid: [0x5B; 16],
        ..DurableRequestV2::default()
    };
    let create = RequestBody::Create(CreateRequest {
        desired_access: AccessMask::FILE_READ_DATA | AccessMask::FILE_WRITE_DATA,
        share_access: ShareAccess::READ | ShareAccess::WRITE,
        create_disposition: CreateDisposition::OPEN_IF,
        name: "used.txt".to_owned(),
        contexts: vec![CreateContext::new(
            CreateContext::DURABLE_HANDLE_REQUEST_V2,
            context.encode(),
        )],
        ..CreateRequest::default()
    });
    let send = |body, flags| tree.session().request_raw(body, tree.tree_id(), false, flags);
    let first = send(create.clone(), HeaderFlags::empty()).await.expect("create");
    let ResponseBody::Create(first) = first.body else {
        panic!("CREATE response expected: {:?}", first.header.status);
    };
    let flush = RequestBody::Flush(FlushRequest { file_id: first.file_id });
    let flushed = send(flush, HeaderFlags::empty()).await.expect("flush");
    assert_eq!(flushed.header.status, NtStatus::SUCCESS);
    let second = send(create, HeaderFlags::REPLAY_OPERATION).await.expect("create");
    let ResponseBody::Create(second) = second.body else {
        panic!("CREATE response expected: {:?}", second.header.status);
    };
    assert_ne!(second.file_id, first.file_id);
}

/// A durable handle whose connection is lost is reclaimed on its own: the tree connects again, sets up a session
/// with the same credentials and reopens it, and the request that failed goes again ([MS-SMB2] 3.2.4.4).
#[tokio::test]
async fn durable_handles_are_reclaimed_on_their_own() {
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let fixture = Fixture::start().await;
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (client, relay) = fixture.severable_client(config).await;
        let client = client.with_reconnect_address(fixture.addr());
        let tree = tree_of(&client, None).await;
        let leased = tree
            .open("leased.bin", &rw().create(true).lease(LeaseState::RWH).durable(true))
            .await
            .expect("open");
        let batch = tree
            .open("batch.bin", &rw().create(true).oplock(OplockLevel::BATCH).durable(true))
            .await
            .expect("open");
        let plain = tree.open("plain.bin", &rw().create(true)).await.expect("open");
        leased.write_all_at(0, b"before").await.expect("write");
        batch.write_all_at(0, b"batch").await.expect("write");
        let old_id = leased.file_id();

        relay.sever();
        // The next requests find the connection gone and go again on a new one.
        leased
            .write_all_at(6, b" and after")
            .await
            .expect("write after the loss");
        assert_eq!(
            leased.read_to_end().await.expect("read"),
            b"before and after",
            "{dialect:?}"
        );
        assert_eq!(batch.read_to_end().await.expect("read"), b"batch", "{dialect:?}");
        assert_ne!(leased.file_id(), old_id, "{dialect:?}");
        assert!(leased.tree().session().client().peer().is_some());
        assert!(
            matches!(leased.caching(), Caching::Lease { .. }),
            "{dialect:?}: {:?}",
            leased.caching()
        );
        // A handle that was not durable is gone with its connection.
        assert!(plain.read_to_end().await.is_err(), "{dialect:?}");
        leased.close().await.expect("close");
        batch.close().await.expect("close");
    }
}

/// The one whose request started the recovery may leave: the handles are reclaimed all the same.
#[tokio::test]
async fn a_recovery_outlives_its_caller() {
    let fixture = Fixture::start().await;
    let (client, relay) = fixture.severable_client(ClientConfig::default()).await;
    let client = client.with_reconnect_address(fixture.addr());
    let tree = tree_of(&client, None).await;
    let mut files = Vec::new();
    for i in 0..8 {
        let options = rw().create(true).lease(LeaseState::RWH).durable(true);
        let file = tree.open(&format!("left{i}.bin"), &options).await.expect("open");
        file.write_all_at(0, b"before").await.expect("write");
        files.push(file);
    }
    relay.sever();
    for wait in 0..8 {
        // Wherever the recovery is by then.
        let _ = tokio::time::timeout(Duration::from_millis(wait), files[0].read_at(0, 6)).await;
    }
    for file in &files {
        assert_eq!(file.read_at(0, 6).await.expect("reclaimed"), b"before");
    }
}

/// A client made over a stream, without an address to connect to again, does not reclaim on its own.
#[tokio::test]
async fn no_reclaim_without_an_address() {
    let fixture = Fixture::start().await;
    let (tree, relay) = severable_tree(&fixture, ClientConfig::default()).await;
    let file = tree
        .open("stranded.bin", &rw().create(true).lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    relay.sever();
    assert!(file.write_all_at(0, b"x").await.is_err());
    assert!(file.durable_handle().is_some(), "the application can still reclaim it");
}

/// The client lost its connection but the server did not notice (half-open): the new session names the old one
/// (`PreviousSessionId`, [MS-SMB2] 3.2.4.2.3), so the server ends it at once and the durable handle is
/// reclaimed without waiting.
#[tokio::test]
async fn a_new_session_ends_the_one_it_replaces() {
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let fixture = Fixture::start().await;
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (client, relay) = fixture.severable_client(config).await;
        let client = client.with_reconnect_address(fixture.addr());
        let tree = tree_of(&client, None).await;
        let file = tree
            .open("held.bin", &rw().create(true).lease(LeaseState::RWH).durable(true))
            .await
            .expect("open");
        file.write_all_at(0, b"before").await.expect("write");

        let _server_side = relay.sever_client_side();
        let started = Instant::now();
        file.write_all_at(6, b" and after").await.expect("write after the loss");
        // Without PreviousSessionId the old session would hold the handle until the request timeout; a loaded
        // machine takes seconds, not that.
        assert!(
            started.elapsed() < crate::common::ACKNOWLEDGED,
            "{dialect:?}: reclaimed after {:?}",
            started.elapsed()
        );
        assert_eq!(
            file.read_to_end().await.expect("read"),
            b"before and after",
            "{dialect:?}"
        );
        file.close().await.expect("close");
    }
}

/// A durable open keeps its byte-range locks while its connection is gone ([MS-SMB2] 3.3.7.1 keeps the open).
#[tokio::test]
async fn a_durable_handle_keeps_its_locks() {
    let fixture = Fixture::start().await;
    let config = ClientConfig::default();
    let (tree, relay) = severable_tree(&fixture, config.clone()).await;
    let file = tree
        .open("locked.txt", &rw().create(true).lease(LeaseState::RWH).durable(true))
        .await
        .expect("open");
    let handle = file.durable_handle().expect("durable");
    assert!(file.try_lock(0, 10, true).await.expect("lock"));
    relay.sever();

    let client = fixture.client(config).await;
    let tree = tree_of(&client, None).await;
    let file = reconnect(&tree, &handle).await.expect("reconnect");
    // Only the lock it still holds can be released.
    file.unlock(0, 10).await.expect("still locked");
    file.close().await.expect("close");
}

/// A handle whose client is gone holds back nobody who may break its caching ([MS-SMB2] 3.3.4.7), whatever the case
/// of the name they use.
#[tokio::test]
async fn an_exclusive_durable_handle_gives_way_once_disconnected() {
    let fixture = Fixture::start().await;
    let (tree, relay) = severable_tree(&fixture, ClientConfig::default()).await;
    let options = rw()
        .create(true)
        .share(ShareAccess::empty())
        .lease(LeaseState::RWH)
        .durable(true);
    let file = tree.open("exclusive.txt", &options).await.expect("open");
    let handle = file.durable_handle().expect("durable");
    relay.sever();
    let other = fixture.tree(ClientConfig::default()).await;
    let name = if cfg!(windows) {
        "EXCLUSIVE.txt"
    } else {
        "exclusive.txt"
    };
    other.open(name, &rw()).await.expect("the holder is gone");
    // The handle went with its caching.
    let error = other.reconnect(&handle).await.expect_err("closed");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND), "{error}");
}

/// Accounts of two domains may have the same name: one does not get the opens of the other.
/// The client is the user whose password it knows, not another one of the same name.
#[tokio::test]
async fn a_password_is_that_of_one_user() {
    let first = || User::new(BOB, "first");
    let second = || User::new(BOB, "second").with_domain("SOUTH");
    for users in [vec![first(), second()], vec![first().with_domain("NORTH"), second()]] {
        let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig { users, ..config }).await;
        let client = fixture.client(ClientConfig::default()).await;
        let session = client
            .authenticate(&credentials_for(BOB, "first"))
            .await
            .expect("first");
        let error = session
            .reauthenticate_with(&credentials_for("SOUTH\\bob", "second"))
            .await
            .expect_err("someone else");
        assert!(error.to_string().contains("ACCESS_DENIED"), "{error}");
        for (user, password) in [(BOB, "second"), ("SOUTH\\bob", "first")] {
            let error = client
                .authenticate(&credentials_for(user, password))
                .await
                .expect_err("the password of another");
            assert!(error.to_string().contains("LOGON_FAILURE"), "{error}");
        }
    }
}

/// A name without a domain is the first user of that name, and nobody else, with NTLM alone and inside SPNEGO.
#[tokio::test]
async fn a_name_without_a_domain_is_the_first_user() {
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        users: vec![
            User::new("alice", "Passw0rd!").with_domain("EXAMPLE"),
            User::new(BOB, "first").with_domain("EXAMPLE"),
            User::new(BOB, "second").with_domain("OTHER"),
        ],
        ..config
    })
    .await;
    let (first, second) = (("EXAMPLE\\bob", "first"), ("OTHER\\bob", "second"));
    for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
        let of = |(user, password): (&str, &str)| credentials_for(user, password).with_package(package);
        let client = fixture.client(ClientConfig::default()).await;
        // Who logs in, and is then also this user but not that one.
        for (login, same, another) in [
            ((BOB, "first"), first, second),
            (("BOB", "first"), first, second),
            (first, (BOB, "first"), second),
            (second, ("other\\BOB", "second"), first),
        ] {
            let name = format!("{package:?} {login:?}");
            let session = client.authenticate(&of(login)).await;
            let session = session.unwrap_or_else(|error| panic!("{name}: {error}"));
            let result = session.reauthenticate_with(&of(same)).await;
            result.unwrap_or_else(|error| panic!("{name} is not {same:?}: {error}"));
            let error = session.reauthenticate_with(&of(another)).await.expect_err(&name);
            assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{name}: {error}");
        }
        for login in [
            (BOB, "second"),
            ("EXAMPLE\\bob", "second"),
            ("OTHER\\bob", "first"),
            ("THIRD\\bob", "first"),
            ("THIRD\\bob", "second"),
            ("OTHER\\alice", "Passw0rd!"),
            ("alice", "first"),
        ] {
            let name = format!("{package:?} {login:?}");
            let error = client.authenticate(&of(login)).await.expect_err(&name);
            assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{name}: {error}");
        }
    }
}

#[tokio::test]
async fn users_of_two_domains_are_not_the_same() {
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        users: vec![
            User::new(BOB, BOB_PASSWORD).with_domain("NORTH"),
            User::new(BOB, "Mason-2026").with_domain("SOUTH"),
        ],
        ..config
    })
    .await;
    let config = ClientConfig::default();
    let (client, relay) = fixture.severable_client(config.clone()).await;
    let north = tree_of(&client, Some(("NORTH\\bob", BOB_PASSWORD))).await;
    let options = rw().create(true).lease(LeaseState::RWH).durable(true);
    let file = north.open("mine.txt", &options).await.expect("open");
    let handle = file.durable_handle().expect("durable");
    relay.sever();

    let client = fixture.client(config.clone()).await;
    let south = tree_of(&client, Some(("SOUTH\\bob", "Mason-2026"))).await;
    let error = reconnect(&south, &handle).await.expect_err("another user");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    let client = fixture.client(config).await;
    let north = tree_of(&client, Some(("north\\BOB", BOB_PASSWORD))).await;
    north.reconnect(&handle).await.expect("the owner reconnects");
}

/// [MS-FSA] 2.1.5.15.11: a handle only kept to be used again does not keep its file from being replaced.
#[tokio::test]
async fn a_disconnected_handle_does_not_keep_its_file() {
    // The handle does not expire during the test.
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        durable_handle_timeout: Duration::from_secs(3600),
        ..config
    })
    .await;
    let (tree, relay) = severable_tree(&fixture, ClientConfig::default()).await;
    let options = rw().create(true).lease(LeaseState::RWH).durable(true);
    let file = tree.open("replaced.txt", &options).await.expect("open");
    let handle = file.durable_handle().expect("durable");
    relay.sever();
    let other = fixture.tree(ClientConfig::default()).await;
    other.write_file("new.txt", b"new").await.expect("write");
    // Until the server notices the lost connection, the file is open.
    let deadline = Instant::now() + crate::common::PATIENCE;
    while let Err(error) = other.rename("new.txt", "replaced.txt", true).await {
        assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
        assert!(Instant::now() < deadline, "the holder is gone");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(other.read_file("replaced.txt").await.expect("read"), b"new");
    let error = other.reconnect(&handle).await.expect_err("closed");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND), "{error}");
}
