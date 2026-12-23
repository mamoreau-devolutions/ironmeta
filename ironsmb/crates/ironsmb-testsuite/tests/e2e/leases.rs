//! Oplocks and leases: grants, breaks and their acknowledgments ([MS-SMB2] 3.2.5.19, 3.3.4.6, 3.3.4.7,
//! 3.3.5.22).

use std::sync::atomic::Ordering;
use std::time::Instant;

use ironsmb_server::Dialect;
use ironsmb_tokio::pdu::fscc::{AccessMask, OplockLevel, ShareAccess};
use ironsmb_tokio::pdu::oplock::LeaseState;
use ironsmb_tokio::pdu::{HEADER_SIZE, NtStatus};
use ironsmb_tokio::{Break, Caching, Client, ClientConfig, EncryptionMode, File, OpenOptions, Tree};
use tokio::sync::broadcast;

use crate::common::{Fixture, SHARE, credentials};
use crate::forger::altering_relay;

async fn connect(fixture: &Fixture, config: ClientConfig) -> (Client, Tree) {
    let client = fixture.client(config).await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    (client, tree)
}

fn rw() -> OpenOptions {
    OpenOptions::new().read(true).write(true)
}

async fn next_break(breaks: &mut broadcast::Receiver<Break>) -> Break {
    tokio::time::timeout(crate::common::PATIENCE, breaks.recv())
        .await
        .expect("break in time")
        .expect("break")
}

fn lease_state(file: &File) -> LeaseState {
    match file.caching() {
        Caching::Lease { state, .. } => state,
        other => panic!("not a lease: {other:?}"),
    }
}

/// The server encrypts the session (not the share): the client's break acknowledgment goes encrypted too, else the
/// server refuses it and the other open waits for the break to time out.
#[tokio::test]
async fn break_acknowledgments_follow_session_encryption() {
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        encrypt_sessions: true,
        ..config
    })
    .await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    assert!(holder.is_encrypted());
    holder.write_file("leased.txt", b"cached").await.expect("write");
    let mut breaks = holder_client.breaks();
    let cached = holder
        .open("leased.txt", &rw().lease(LeaseState::RWH))
        .await
        .expect("open with a lease");
    let started = Instant::now();
    let reader = other.open("leased.txt", &rw()).await.expect("second open");
    assert!(
        started.elapsed() < crate::common::ACKNOWLEDGED,
        "acknowledged, not timed out: {:?}",
        started.elapsed()
    );
    assert!(matches!(next_break(&mut breaks).await, Break::Lease { .. }));
    reader.close().await.expect("close");
    cached.close().await.expect("close");
}

#[tokio::test]
async fn lease_breaks_between_connections() {
    let dialects = [
        Dialect::SMB_2_1,
        Dialect::SMB_3_0,
        Dialect::SMB_3_0_2,
        Dialect::SMB_3_1_1,
    ];
    for dialect in dialects {
        for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
            if encryption == EncryptionMode::Required && !dialect.is_smb3() {
                continue;
            }
            let fixture = Fixture::start().await;
            let config = ClientConfig {
                encryption,
                ..ClientConfig::default().with_dialect_range(dialect, dialect)
            };
            let (holder_client, holder) = connect(&fixture, config.clone()).await;
            let (_, other) = connect(&fixture, config).await;
            holder.write_file("leased.txt", b"cached").await.expect("write");
            let mut breaks = holder_client.breaks();

            let cached = holder
                .open("leased.txt", &rw().lease(LeaseState::RWH))
                .await
                .expect("open with a lease");
            assert_eq!(lease_state(&cached), LeaseState::RWH, "{dialect:?}");

            // Another client's open waits until the lease loses write caching; the client acknowledges it.
            let started = Instant::now();
            let reader = other.open("leased.txt", &rw()).await.expect("second open");
            assert!(
                started.elapsed() < crate::common::ACKNOWLEDGED,
                "acknowledged, not timed out"
            );
            let Break::Lease { current, new, .. } = next_break(&mut breaks).await else {
                panic!("lease break expected");
            };
            assert_eq!((current, new), (LeaseState::RWH, LeaseState::RH), "{dialect:?}");
            assert_eq!(lease_state(&cached), LeaseState::RH);

            // A write through the other open breaks read caching.
            reader.write_at(0, b"changed").await.expect("write");
            let Break::Lease { new, .. } = next_break(&mut breaks).await else {
                panic!("lease break expected");
            };
            assert_eq!(new, LeaseState::empty());
            assert_eq!(lease_state(&cached), LeaseState::empty());

            reader.close().await.expect("close");
            cached.close().await.expect("close");
        }
    }
}

#[tokio::test]
async fn opens_with_one_lease_key_share_it() {
    let fixture = Fixture::start().await;
    let (client, tree) = connect(&fixture, ClientConfig::default()).await;
    tree.write_file("shared.txt", b"x").await.expect("write");
    let mut breaks = client.breaks();
    let options = rw().lease(LeaseState::RWH);
    let first = tree.open("shared.txt", &options).await.expect("open");
    let second = tree.open("shared.txt", &options).await.expect("open again");
    assert_eq!(lease_state(&first), LeaseState::RWH);
    assert_eq!(lease_state(&second), LeaseState::RWH);
    second.write_at(0, b"y").await.expect("write");
    assert!(breaks.try_recv().is_err(), "no break within one lease");

    // A different key on the same client is another owner: its lease starts without write caching.
    let third = tree
        .open("shared.txt", &rw().lease(LeaseState::RWH))
        .await
        .expect("open with another key");
    assert_eq!(lease_state(&third), LeaseState::RH);
    assert!(matches!(
        next_break(&mut breaks).await,
        Break::Lease {
            new: LeaseState::RH,
            ..
        }
    ));
    assert_eq!(
        lease_state(&first),
        LeaseState::RH,
        "both opens of the lease follow the break"
    );
    assert_eq!(lease_state(&second), LeaseState::RH);
}

#[tokio::test]
async fn batch_oplock_breaks_to_level_ii_then_none() {
    for dialect in [Dialect::SMB_2_0_2, Dialect::SMB_3_1_1] {
        let fixture = Fixture::start().await;
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (holder_client, holder) = connect(&fixture, config.clone()).await;
        let (_, other) = connect(&fixture, config).await;
        holder.write_file("oplocked.txt", b"x").await.expect("write");
        let mut breaks = holder_client.breaks();

        let cached = holder
            .open("oplocked.txt", &rw().oplock(OplockLevel::BATCH))
            .await
            .expect("open with an oplock");
        assert_eq!(cached.caching(), Caching::Oplock(OplockLevel::BATCH), "{dialect:?}");

        let second = other
            .open("oplocked.txt", &rw().oplock(OplockLevel::BATCH))
            .await
            .expect("second open");
        assert_eq!(
            second.caching(),
            Caching::Oplock(OplockLevel::II),
            "shared files get level II"
        );
        assert!(matches!(
            next_break(&mut breaks).await,
            Break::Oplock {
                new_level: OplockLevel::II,
                ..
            }
        ));
        assert_eq!(cached.caching(), Caching::Oplock(OplockLevel::II));

        // A write breaks level II to none, without acknowledgment.
        second.write_at(0, b"y").await.expect("write");
        assert!(matches!(
            next_break(&mut breaks).await,
            Break::Oplock {
                new_level: OplockLevel::NONE,
                ..
            }
        ));
        assert_eq!(cached.caching(), Caching::None);
    }
}

#[tokio::test]
async fn closing_the_holder_releases_a_waiting_open() {
    let fixture = Fixture::start().await;
    let (_, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    holder.write_file("closed.txt", b"x").await.expect("write");
    let cached = holder
        .open("closed.txt", &rw().oplock(OplockLevel::EXCLUSIVE))
        .await
        .expect("open");
    let opening = tokio::spawn(async move { other.open("closed.txt", &rw()).await.map(|_| ()) });
    cached.close().await.expect("close");
    tokio::time::timeout(crate::common::PATIENCE, opening)
        .await
        .expect("in time")
        .expect("task")
        .expect("open");
}

#[tokio::test]
async fn leases_fall_back_to_oplocks_on_2_0_2_and_without_server_support() {
    let fixture = Fixture::start().await;
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_0_2);
    let (_, tree) = connect(&fixture, config).await;
    tree.write_file("old.txt", b"x").await.expect("write");
    let options = rw().oplock(OplockLevel::EXCLUSIVE).lease(LeaseState::RWH);
    let file = tree.open("old.txt", &options).await.expect("open");
    assert_eq!(file.caching(), Caching::Oplock(OplockLevel::EXCLUSIVE));

    let no_leases = Fixture::with_config(|mut config| {
        config.leasing = false;
        config
    })
    .await;
    let (_, tree) = connect(&no_leases, ClientConfig::default()).await;
    tree.write_file("plain.txt", b"x").await.expect("write");
    let file = tree
        .open("plain.txt", &rw().lease(LeaseState::RWH))
        .await
        .expect("open");
    assert_eq!(file.caching(), Caching::None);
}

/// Directory leases ([MS-SMB2] 3.3.5.9.11, [MS-FSA] 2.1.4.12): read and handle caching on a directory, which
/// loses read caching when another client changes its entries, but not when the holder does through opens that
/// name it as their parent lease.
#[tokio::test]
async fn directory_leases_break_on_changes_by_others() {
    let fixture = Fixture::start().await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    assert!(holder_client.connection_info().supports_directory_leasing());
    holder.create_directory("cached").await.expect("mkdir");
    let mut breaks = holder_client.breaks();
    let dir_options = || OpenOptions::new().read(true).directory(true).lease(LeaseState::RWH);

    // No write caching on a directory.
    let directory = holder.open("cached", &dir_options()).await.expect("open the directory");
    assert_eq!(lease_state(&directory), LeaseState::RH);

    // The holder's own changes, through leased opens below the directory, keep it.
    let own = holder
        .open("cached/own.txt", &rw().create(true).lease(LeaseState::RWH))
        .await
        .expect("create through the holder");
    own.write_all_at(0, b"mine").await.expect("write");
    own.set_len(2).await.expect("truncate");
    own.close().await.expect("close");
    assert!(breaks.try_recv().is_err(), "the holder's changes break nothing");
    assert_eq!(lease_state(&directory), LeaseState::RH);

    // Another client adds an entry: all of it goes ([MS-FSA] 2.1.4.12), acknowledged.
    other
        .write_file("cached/theirs.txt", b"theirs")
        .await
        .expect("other create");
    let Break::Lease { current, new, .. } = next_break(&mut breaks).await else {
        panic!("lease break expected");
    };
    assert_eq!((current, new), (LeaseState::RH, LeaseState::empty()));
    assert_eq!(lease_state(&directory), LeaseState::empty());

    // A new lease on the directory (another key) breaks on a removal, a rename and a size change too.
    for change in ["remove", "rename", "truncate"] {
        let directory = holder.open("cached", &dir_options()).await.expect("open again");
        assert_eq!(lease_state(&directory), LeaseState::RH, "{change}");
        match change {
            "remove" => other.remove_file("cached/theirs.txt").await.expect("remove"),
            "rename" => other
                .rename("cached/own.txt", "cached/renamed.txt", false)
                .await
                .expect("rename"),
            _ => {
                let file = other.open("cached/renamed.txt", &rw()).await.expect("open");
                file.set_len(0).await.expect("truncate");
            }
        }
        let Break::Lease { new, .. } = next_break(&mut breaks).await else {
            panic!("lease break expected after {change}");
        };
        assert_eq!(new, LeaseState::empty(), "{change}");
        directory.close().await.expect("close");
    }

    // A read-only lease breaks to nothing, without an acknowledgment.
    let directory = holder
        .open(
            "cached",
            &OpenOptions::new().read(true).directory(true).lease(LeaseState::READ),
        )
        .await
        .expect("open");
    assert_eq!(lease_state(&directory), LeaseState::READ);
    other
        .write_file("cached/more.txt", b"more")
        .await
        .expect("other create");
    let Break::Lease { new, .. } = next_break(&mut breaks).await else {
        panic!("lease break expected");
    };
    assert_eq!(new, LeaseState::empty());
}

#[tokio::test]
async fn no_directory_leases_without_support() {
    // The server does not grant them.
    let fixture = Fixture::with_config(|mut config| {
        config.directory_leasing = false;
        config
    })
    .await;
    let (client, tree) = connect(&fixture, ClientConfig::default()).await;
    assert!(!client.connection_info().supports_directory_leasing());
    tree.create_directory("plain").await.expect("mkdir");
    let options = OpenOptions::new().read(true).directory(true).lease(LeaseState::RWH);
    let directory = tree.open("plain", &options).await.expect("open");
    assert_eq!(directory.caching(), Caching::None);

    // SMB 2.1 has file leases only.
    let fixture = Fixture::start().await;
    let (client, tree) = connect(
        &fixture,
        ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_2_1),
    )
    .await;
    assert!(!client.connection_info().supports_directory_leasing());
    tree.create_directory("plain").await.expect("mkdir");
    let directory = tree.open("plain", &options).await.expect("open");
    assert_eq!(directory.caching(), Caching::None);
}

/// Opening with OVERWRITE_IF truncates the file: what others cached for reading is stale, so their read leases
/// break ([MS-FSA] 2.1.5.1.2.1), but not the lease of the client that overwrites.
#[tokio::test]
async fn overwriting_opens_break_read_caching() {
    let fixture = Fixture::start().await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    holder.write_file("cached.txt", b"cached").await.expect("write");
    let mut breaks = holder_client.breaks();
    let cached = holder
        .open("cached.txt", &rw().lease(LeaseState::READ))
        .await
        .expect("open with a lease");
    assert_eq!(lease_state(&cached), LeaseState::READ);

    let truncated = other
        .open("cached.txt", &rw().truncate(true))
        .await
        .expect("overwriting open");
    let Break::Lease { current, new, .. } = next_break(&mut breaks).await else {
        panic!("lease break expected");
    };
    assert_eq!((current, new), (LeaseState::READ, LeaseState::empty()));
    assert_eq!(lease_state(&cached), LeaseState::empty());
    truncated.close().await.expect("close");
    cached.close().await.expect("close");
}

/// [MS-FSA] 2.1.4.12, 2.1.5.1.2: an open for attributes only, or one that fails anyway, breaks no caching.
#[tokio::test]
async fn opens_that_touch_no_data_break_nothing() {
    let fixture = Fixture::start().await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    for options in [rw().lease(LeaseState::RWH), rw().oplock(OplockLevel::BATCH)] {
        holder.write_file("quiet.txt", b"x").await.expect("write");
        let mut breaks = holder_client.breaks();
        let cached = holder.open("quiet.txt", &options).await.expect("open");
        let granted = cached.caching();
        assert!(other.exists("quiet.txt").await.expect("stat"));
        assert!(breaks.try_recv().is_err(), "a stat breaks {granted:?}");
        let new = rw().create_new(true);
        let error = other.open("quiet.txt", &new).await.expect_err("it exists");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION), "{error}");
        assert!(breaks.try_recv().is_err(), "a CREATE that fails breaks {granted:?}");
        assert_eq!(cached.caching(), granted);
        cached.close().await.expect("close");
    }
}

/// [MS-FSA] 2.1.5.8: a byte-range lock breaks the read caching of the others, who could read the range from it.
#[tokio::test]
async fn locks_break_read_caching() {
    let fixture = Fixture::start().await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    holder.write_file("locked.txt", b"x").await.expect("write");
    let mut breaks = holder_client.breaks();
    let cached = holder
        .open("locked.txt", &rw().lease(LeaseState::READ))
        .await
        .expect("open");
    let locker = other.open("locked.txt", &rw()).await.expect("open");
    assert!(breaks.try_recv().is_err(), "nothing to break yet");
    locker.lock(0, 1, true).await.expect("lock");
    assert!(matches!(next_break(&mut breaks).await, Break::Lease { .. }));
    assert_eq!(lease_state(&cached), LeaseState::empty());
}

/// [MS-FSA] 2.1.5.1.2: a sharing violation breaks handle caching first, so that the holder may close the handle.
#[tokio::test]
async fn sharing_violations_break_handle_caching() {
    let fixture = Fixture::start().await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    holder.write_file("exclusive.txt", b"x").await.expect("write");
    let mut breaks = holder_client.breaks();
    let exclusive = rw().share(ShareAccess::empty()).lease(LeaseState::RH);
    let cached = holder.open("exclusive.txt", &exclusive).await.expect("open");
    let error = other.open("exclusive.txt", &rw()).await.expect_err("not shared");
    assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{error}");
    assert!(matches!(
        next_break(&mut breaks).await,
        Break::Lease {
            new: LeaseState::READ,
            ..
        }
    ));
    assert_eq!(lease_state(&cached), LeaseState::READ);
}

/// [MS-SMB2] 3.3.5.9.8: a lease key names a lease on one file.
#[tokio::test]
async fn a_lease_key_is_for_one_file() {
    let fixture = Fixture::start().await;
    let (_, tree) = connect(&fixture, ClientConfig::default()).await;
    let options = rw().create(true).lease(LeaseState::RWH);
    let first = tree.open("one.txt", &options).await.expect("open");
    let error = tree.open("other.txt", &options).await.expect_err("the key is taken");
    assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER), "{error}");
    assert!(!fixture.path("other.txt").exists());
    first.close().await.expect("close");
    tree.open("other.txt", &options).await.expect("the key is free");
}

/// An open for attributes only leaves write caching alone, and gets no caching beside it.
#[tokio::test]
async fn nobody_caches_beside_a_write_cache() {
    let fixture = Fixture::start().await;
    let (_, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    let attributes = OpenOptions {
        access: AccessMask::FILE_READ_ATTRIBUTES,
        ..OpenOptions::new()
    };
    for options in [rw().lease(LeaseState::RWH), rw().oplock(OplockLevel::BATCH)] {
        holder.write_file("alone.txt", b"x").await.expect("write");
        let cached = holder.open("alone.txt", &options).await.expect("open");
        let leased = attributes.clone().lease(LeaseState::RH);
        let leased = other.open("alone.txt", &leased).await.expect("open");
        assert_eq!(leased.caching().lease_state(), LeaseState::empty());
        let second = attributes.clone().oplock(OplockLevel::II);
        let second = other.open("alone.txt", &second).await.expect("open");
        assert_eq!(second.caching(), Caching::None);
        assert_eq!(cached.caching().lease_state(), LeaseState::RWH);
        for file in [leased, second, cached] {
            file.close().await.expect("close");
        }
    }
}

/// [MS-FSA] 2.1.4.12: renaming or deleting a file breaks the handle caching of the others.
#[tokio::test]
async fn renames_and_deletions_break_handle_caching() {
    let fixture = Fixture::start().await;
    let (holder_client, holder) = connect(&fixture, ClientConfig::default()).await;
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    for delete in [false, true] {
        holder.write_file("moving.txt", b"x").await.expect("write");
        let mut breaks = holder_client.breaks();
        let cached = holder
            .open("moving.txt", &rw().lease(LeaseState::RH))
            .await
            .expect("open");
        let mover = other
            .open("moving.txt", &OpenOptions::new().delete(true))
            .await
            .expect("open");
        assert!(breaks.try_recv().is_err(), "nothing to break yet");
        if delete {
            mover.set_delete_on_close(true).await.expect("delete");
        } else {
            other.rename("moving.txt", "moved.txt", true).await.expect("rename");
        }
        assert!(matches!(
            next_break(&mut breaks).await,
            Break::Lease {
                new: LeaseState::READ,
                ..
            }
        ));
        mover.close().await.expect("close");
        cached.close().await.expect("close");
    }
}

/// [MS-SMB2] 3.2.5.7.5: the opens of one lease share its state, whichever got it.
#[tokio::test]
async fn a_promoted_lease_is_seen_by_all_its_opens() {
    let fixture = Fixture::start().await;
    for dialect in [Dialect::SMB_2_1, Dialect::SMB_3_1_1] {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let (_, tree) = connect(&fixture, config).await;
        tree.write_file("promoted.txt", b"x").await.expect("write");
        let key = [7; 16];
        let first = tree
            .open("promoted.txt", &rw().lease_with_key(key, LeaseState::READ))
            .await
            .expect("open");
        assert_eq!(lease_state(&first), LeaseState::READ);
        let second = tree
            .open("promoted.txt", &rw().lease_with_key(key, LeaseState::RWH))
            .await
            .expect("open");
        assert_eq!(lease_state(&second), LeaseState::RWH);
        assert_eq!(lease_state(&first), LeaseState::RWH, "{dialect:?}");
    }
}

/// [MS-SMB2] 3.2.5.19.2: a lease break whose epoch is not newer than the lease's changes nothing.
#[tokio::test]
async fn late_lease_breaks_are_ignored() {
    let fixture = Fixture::start().await;
    let (relay, forging) = altering_relay(fixture.connect(), |frame| {
        // NewEpoch of a lease break notification ([MS-SMB2] 2.2.23.2): the epoch the lease was granted with.
        if u16::from_le_bytes([frame[12], frame[13]]) == 18 && frame[HEADER_SIZE] == 44 {
            frame[HEADER_SIZE + 2..HEADER_SIZE + 4].copy_from_slice(&1u16.to_le_bytes());
        }
    });
    let client = Client::connect_stream(relay, "localhost", ClientConfig::default())
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let holder = session.tree_connect(SHARE).await.expect("tree connect");
    let (_, other) = connect(&fixture, ClientConfig::default()).await;
    holder.write_file("late.txt", b"x").await.expect("write");
    let cached = holder
        .open("late.txt", &rw().lease(LeaseState::READ))
        .await
        .expect("open");
    let mut breaks = client.breaks();
    forging.store(true, Ordering::SeqCst);
    let writer = other.open("late.txt", &rw()).await.expect("open");
    writer.write_at(0, b"y").await.expect("write");
    // The notification went out before the answer to the write: it comes before the answer to this.
    holder.metadata("late.txt").await.expect("stat");
    assert_eq!(lease_state(&cached), LeaseState::READ);
    assert!(breaks.try_recv().is_err());
}

/// A break that crosses the close of its open is not one of the next open with the same lease key.
#[tokio::test]
async fn a_break_of_a_closed_lease_is_not_for_the_next_open() {
    use ironsmb_tokio::pdu::oplock::{LeaseBreakNotification, OplockBreakResponse};
    use ironsmb_tokio::pdu::{Command, Header, HeaderFlags, Message, ResponseBody, transport_frame};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = Fixture::start().await;
    let (mut server_read, mut server_write) = tokio::io::split(fixture.connect());
    let (client_end, relay) = tokio::io::duplex(1 << 20);
    let (mut relay_read, mut relay_write) = tokio::io::split(relay);
    let (inject, mut injected) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move { tokio::io::copy(&mut relay_read, &mut server_write).await });
    tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        loop {
            tokio::select! {
                biased;
                Some(frame) = injected.recv() => relay_write.write_all(&frame).await.expect("inject"),
                read = server_read.read(&mut buf) => match read {
                    Ok(n @ 1..) if relay_write.write_all(&buf[..n]).await.is_ok() => {}
                    _ => break,
                },
            }
        }
    });
    let config = crate::common::patient(ClientConfig::default());
    let client = Client::connect_stream(client_end, "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let key = [9; 16];
    let options = rw().create(true).lease_with_key(key, LeaseState::RWH);
    let file = tree.open("again.txt", &options).await.expect("open");
    let Caching::Lease { epoch, .. } = file.caching() else {
        panic!("no lease")
    };
    file.close().await.expect("close");

    let mut header = Header::new(Command::OplockBreak);
    header.flags |= HeaderFlags::SERVER_TO_REDIR;
    header.message_id = u64::MAX;
    let notice = OplockBreakResponse::LeaseNotification(LeaseBreakNotification {
        new_epoch: epoch + 1,
        ack_required: true,
        lease_key: key,
        current_state: LeaseState::RWH,
        new_state: LeaseState::empty(),
    });
    let message = Message::response(header, ResponseBody::OplockBreak(notice))
        .encode()
        .expect("encode");
    inject
        .send(transport_frame(&message).expect("frame"))
        .expect("the relay runs");
    // Its answer comes after the notification.
    tree.write_file("other.txt", b"other").await.expect("write");

    let next = tree.open("again.txt", &options).await.expect("open again");
    assert_eq!(lease_state(&next), LeaseState::RWH);
    next.close().await.expect("close");
}
