//! Byte-range locks and CANCEL ([MS-SMB2] 3.3.5.14, 3.3.5.16).

use std::time::Duration;

use ironsmb_tokio::pdu::{CompletionFilter, NtStatus};
use ironsmb_tokio::{ClientConfig, Error, File, OpenOptions, Tree};

use crate::common::{Fixture, PATIENCE};

async fn open_rw(tree: &Tree, path: &str) -> File {
    tree.open(path, &OpenOptions::new().read(true).write(true).create(true))
        .await
        .expect("open")
}

fn status_of(error: &Error) -> Option<NtStatus> {
    match error {
        Error::Status { status, .. } => Some(*status),
        _ => None,
    }
}

#[tokio::test]
async fn conflicting_locks_between_connections() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("locked.bin", &[7u8; 1000]).await.expect("write");
    let a = open_rw(&first, "locked.bin").await;
    let b = open_rw(&second, "locked.bin").await;

    a.lock(0, 100, true).await.expect("exclusive lock");
    assert!(
        !b.try_lock(50, 10, false).await.expect("try lock"),
        "overlaps the exclusive lock"
    );
    assert!(b.try_lock(100, 100, false).await.expect("try lock"), "next to it");
    assert!(
        a.try_lock(150, 10, false).await.expect("try lock"),
        "shared over shared"
    );
    assert!(
        !a.try_lock(150, 1, true).await.expect("try lock"),
        "exclusive over shared"
    );

    // Reads and writes respect the locks.
    let error = b
        .read_at(10, 10)
        .await
        .expect_err("read in a range locked by another open");
    assert_eq!(status_of(&error), Some(NtStatus::FILE_LOCK_CONFLICT));
    assert_eq!(b.read_at(500, 10).await.expect("read elsewhere").len(), 10);
    assert_eq!(a.read_at(10, 10).await.expect("owner reads").len(), 10);
    a.write_at(10, b"mine").await.expect("owner writes");
    let error = a.write_at(150, b"x").await.expect_err("write in a shared range");
    assert_eq!(status_of(&error), Some(NtStatus::FILE_LOCK_CONFLICT));

    let error = b.unlock(0, 100).await.expect_err("not b's lock");
    assert_eq!(status_of(&error), Some(NtStatus::RANGE_NOT_LOCKED));
    a.unlock(0, 100).await.expect("unlock");
    assert!(b.try_lock(0, 100, false).await.expect("try lock"));

    // Closing a handle releases its locks.
    b.close().await.expect("close");
    assert!(
        a.try_lock(0, 200, true).await.is_ok_and(|granted| !granted),
        "a's own shared lock remains"
    );
    a.unlock(150, 10).await.expect("unlock shared");
    assert!(a.try_lock(0, 200, true).await.expect("try lock"));
    a.close().await.expect("close");
}

#[tokio::test]
async fn several_ranges_are_taken_together() {
    use ironsmb_tokio::pdu::{LockElement, LockFlags};

    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&tree, "multi.bin").await;
    let b = open_rw(&tree, "multi.bin").await;
    a.lock(20, 10, true).await.expect("lock");

    let element = |offset| LockElement {
        offset,
        length: 5,
        flags: LockFlags::EXCLUSIVE_LOCK | LockFlags::FAIL_IMMEDIATELY,
    };
    let error = b
        .lock_ranges(&[element(0), element(22)])
        .await
        .expect_err("the second range conflicts");
    assert_eq!(status_of(&error), Some(NtStatus::LOCK_NOT_GRANTED));
    assert!(
        b.try_lock(0, 5, true).await.expect("try lock"),
        "the first range was rolled back"
    );

    // Several locks must all fail immediately.
    let blocking = LockElement {
        offset: 100,
        length: 1,
        flags: LockFlags::SHARED_LOCK,
    };
    let error = b.lock_ranges(&[blocking, blocking]).await.expect_err("invalid");
    assert_eq!(status_of(&error), Some(NtStatus::INVALID_PARAMETER));
}

#[tokio::test]
async fn blocked_lock_is_granted_on_release() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&first, "wait.bin").await;
    let b = open_rw(&second, "wait.bin").await;
    a.lock(0, 10, true).await.expect("lock");

    let waiter = tokio::spawn(async move { b.lock(5, 10, true).await.map(|()| b) });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiter.is_finished(), "the lock must wait");

    // Other requests on the waiting connection keep flowing.
    second.metadata("wait.bin").await.expect("metadata while a lock waits");

    a.unlock(0, 10).await.expect("unlock");
    let b = tokio::time::timeout(PATIENCE, waiter)
        .await
        .expect("granted after the release")
        .expect("join")
        .expect("lock");
    assert!(!a.try_lock(0, 10, false).await.expect("try lock"), "b holds it now");
    b.unlock(5, 10).await.expect("unlock");
}

#[tokio::test]
async fn blocked_lock_is_granted_when_the_owner_disconnects() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    let a = open_rw(&first, "gone.bin").await;
    let b = open_rw(&second, "gone.bin").await;
    a.lock(0, 10, false).await.expect("shared lock");

    let waiter = tokio::spawn(async move { b.lock(0, 1, true).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished());
    drop(a);
    first.disconnect().await.expect("tree disconnect");
    tokio::time::timeout(PATIENCE, waiter)
        .await
        .expect("granted after the tree disconnect")
        .expect("join")
        .expect("lock");
}

#[tokio::test]
async fn dropping_a_blocked_lock_cancels_it() {
    for config in [
        ClientConfig::default(),
        ClientConfig {
            encryption: ironsmb_tokio::EncryptionMode::Required,
            ..ClientConfig::default()
        },
    ] {
        let fixture = Fixture::start().await;
        let first = fixture.tree(config.clone()).await;
        let second = fixture.tree(config.clone()).await;
        let a = open_rw(&first, "cancel.bin").await;
        let b = open_rw(&second, "cancel.bin").await;
        a.lock(0, 10, true).await.expect("lock");

        // The timeout drops the request future, which sends CANCEL.
        let result = tokio::time::timeout(Duration::from_millis(200), b.lock(0, 10, true)).await;
        assert!(result.is_err(), "still waiting when the timeout fires");
        // The CANCEL goes out before the next request of the connection, which the server handles in order: once
        // that request is answered, the lock is cancelled. Then check that it is not granted later.
        second
            .metadata("cancel.bin")
            .await
            .expect("round trip after the CANCEL");
        a.unlock(0, 10).await.expect("unlock");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            a.try_lock(0, 10, true).await.expect("try lock"),
            "the cancelled lock was not granted"
        );
        assert!(!b.try_lock(0, 10, false).await.expect("try lock"));
        second
            .metadata("cancel.bin")
            .await
            .expect("the connection is still usable");
    }
}

/// The request timeout is not for the requests that wait for others than the server.
#[tokio::test]
async fn locks_pipes_and_watches_have_no_timeout() {
    const TIMEOUT: Duration = Duration::from_secs(1);
    let fixture = Fixture::with_config(|config| {
        config.with_pipe(
            "echo",
            std::sync::Arc::new(|| Box::new(ironsmb_server::EchoPipe::default())),
        )
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let ipc = tree.session().tree_connect("IPC$").await.expect("IPC$");
    let pipe = ipc
        .open("echo", &OpenOptions::new().read(true).write(true))
        .await
        .expect("pipe");
    let holder = open_rw(&tree, "locked.bin").await;
    let other = open_rw(&tree, "locked.bin").await;
    let watcher = tree.watch("", CompletionFilter::FILE_NAME, false).await.expect("watch");
    holder.lock(0, 10, true).await.expect("lock");

    let client = tree.session().client().clone();
    client.set_request_timeout(Some(TIMEOUT));
    let waiting = async {
        tokio::join!(pipe.read_at(0, 100), other.lock(0, 10, true), async {
            watcher.next().await
        })
    };
    tokio::pin!(waiting);
    tokio::time::timeout(TIMEOUT * 2, &mut waiting)
        .await
        .expect_err("nothing happened yet");

    client.set_request_timeout(Some(PATIENCE));
    let (answers, ()) = tokio::join!(waiting, async {
        pipe.write_at(0, b"late").await.expect("write");
        holder.unlock(0, 10).await.expect("unlock");
        tree.write_file("new.txt", b"x").await.expect("write");
    });
    let (read, locked, changes) = answers;
    assert_eq!(read.expect("read"), b"late");
    locked.expect("lock");
    assert_eq!(changes.expect("changes").changes[0].file_name, "new.txt");
}

/// [MS-FSA] 2.1.5.7: a range whose last byte would be past 2^64 - 1 is refused; one ending exactly there is not.
#[tokio::test]
async fn ranges_past_the_end_of_the_file_space_are_invalid() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = open_rw(&tree, "range.bin").await;
    let error = file.try_lock(u64::MAX - 1, 10, true).await.expect_err("past 2^64");
    assert_eq!(status_of(&error), Some(NtStatus::INVALID_LOCK_RANGE), "{error}");
    assert!(file.try_lock(u64::MAX - 9, 10, true).await.expect("up to 2^64 - 1"));
    file.unlock(u64::MAX - 9, 10).await.expect("unlock");
}

/// The locks of an open follow its file when it is renamed.
#[tokio::test]
async fn locks_follow_a_rename() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("before.bin", &[7; 100]).await.expect("write");
    let holder = first
        .open("before.bin", &OpenOptions::new().read(true).write(true).delete(true))
        .await
        .expect("open");
    assert!(holder.try_lock(0, 10, true).await.expect("lock"));
    first.rename("before.bin", "after.bin", false).await.expect("rename");
    let other = open_rw(&second, "after.bin").await;
    assert!(!other.try_lock(0, 10, true).await.expect("conflict"), "still locked");
    holder.unlock(0, 10).await.expect("unlock");
    assert!(other.try_lock(0, 10, true).await.expect("free"));
}
