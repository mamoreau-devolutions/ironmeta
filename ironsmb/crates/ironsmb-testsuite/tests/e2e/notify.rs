//! Change notifications ([MS-SMB2] 3.3.5.19, [MS-FSCC] 2.7.1).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ironsmb_tokio::pdu::fscc::{FileAction, FileNotifyInformation};
use ironsmb_tokio::pdu::{
    ChangeNotifyFlags, ChangeNotifyRequest, CompletionFilter, HeaderFlags, NtStatus, RequestBody,
};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, OpenOptions, Tree, Watcher};

use crate::common::{Fixture, SHARE, credentials, patient};
use crate::forger::altering_relay;

const NAMES: CompletionFilter = CompletionFilter::FILE_NAME.union(CompletionFilter::DIR_NAME);

fn change(action: FileAction, name: &str) -> FileNotifyInformation {
    FileNotifyInformation {
        action,
        file_name: name.to_owned(),
    }
}

/// Writes `count` files named `prefix` and a number, 32 at a time: one after the other, their round trips add up to
/// minutes on a machine whose network stalls.
async fn write_files(tree: &Tree, prefix: &str, count: usize, data: &'static [u8]) {
    let mut next = 0;
    while next < count {
        let end = count.min(next + 32);
        let mut writes = tokio::task::JoinSet::new();
        for i in next..end {
            let (tree, name) = (tree.clone(), format!("{prefix}{i:03}"));
            writes.spawn(async move { tree.write_file(&name, data).await });
        }
        while let Some(written) = writes.join_next().await {
            written.expect("task").expect("write");
        }
        next = end;
    }
}

/// Fails a test that makes many requests, each within its own timeout, when all of them take too long.
async fn bounded(test: impl Future<Output = ()>) {
    tokio::time::timeout(2 * crate::common::PATIENCE, test)
        .await
        .expect("the test in time");
}

/// Collects changes until `count` arrived.
async fn collect(watcher: &Watcher, count: usize) -> Vec<FileNotifyInformation> {
    let mut all = Vec::new();
    while all.len() < count {
        let changes = tokio::time::timeout(crate::common::PATIENCE, watcher.next())
            .await
            .expect("changes in time")
            .expect("change notify");
        assert!(!changes.overflow, "unexpected overflow");
        all.extend(changes.changes);
    }
    all
}

#[tokio::test]
async fn reports_file_changes_made_by_other_connections() {
    let fixture = Fixture::start().await;
    let watching = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    watching.create_directory("watched").await.expect("mkdir");
    let watcher = watching
        .watch("watched", NAMES | CompletionFilter::SIZE, false)
        .await
        .expect("watch");

    // The first request has nothing to report: it gets an interim response and completes later.
    let pending = tokio::spawn({
        let other = other.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            other.write_file(r"watched\a.txt", b"hello").await.expect("write");
        }
    });
    let changes = collect(&watcher, 2).await;
    pending.await.expect("writer");
    assert_eq!(
        changes,
        [
            change(FileAction::ADDED, "a.txt"),
            change(FileAction::MODIFIED, "a.txt")
        ]
    );

    // Changes are buffered between requests.
    other
        .rename(r"watched\a.txt", r"watched\b.txt", false)
        .await
        .expect("rename");
    other.create_directory(r"watched\sub").await.expect("mkdir");
    other.remove_file(r"watched\b.txt").await.expect("delete");
    assert_eq!(
        collect(&watcher, 4).await,
        [
            change(FileAction::RENAMED_OLD_NAME, "a.txt"),
            change(FileAction::RENAMED_NEW_NAME, "b.txt"),
            change(FileAction::ADDED, "sub"),
            change(FileAction::REMOVED, "b.txt"),
        ]
    );
    watcher.close().await.expect("close");
}

#[tokio::test]
async fn watch_tree_reports_subdirectories() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory_all(r"top\deep").await.expect("mkdir");
    let shallow = tree.watch("top", NAMES, false).await.expect("watch");
    let deep = tree.watch("top", NAMES, true).await.expect("watch");
    // Start both watches before the changes.
    for watcher in [&shallow, &deep] {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), watcher.next())
                .await
                .is_err(),
            "nothing yet"
        );
    }
    tree.write_file(r"top\deep\inner.txt", b"x").await.expect("write");
    tree.write_file(r"top\outer.txt", b"x").await.expect("write");
    assert_eq!(collect(&shallow, 1).await, [change(FileAction::ADDED, "outer.txt")]);
    assert_eq!(
        collect(&deep, 2).await,
        [
            change(FileAction::ADDED, r"deep\inner.txt"),
            change(FileAction::ADDED, "outer.txt")
        ]
    );
}

#[tokio::test]
async fn filter_selects_changes() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("sized.txt", b"").await.expect("create");
    let watcher = tree.watch("", CompletionFilter::SIZE, false).await.expect("watch");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watcher.next())
            .await
            .is_err()
    );
    tree.write_file("other.txt", b"").await.expect("create, not reported");
    tree.remove_file("other.txt").await.expect("delete, not reported");
    let file = tree
        .open("sized.txt", &OpenOptions::new().write(true))
        .await
        .expect("open");
    file.write_at(0, b"grow").await.expect("write");
    file.close().await.expect("close");
    assert_eq!(collect(&watcher, 1).await, [change(FileAction::MODIFIED, "sized.txt")]);
}

static WATCHED: AtomicBool = AtomicBool::new(false);

/// `watch` returns once the server says that it has the request: anyone's changes count from then on.
#[tokio::test]
async fn watches_once_the_server_does() {
    bounded(async {
        let fixture = Fixture::start().await;
        let (relay, seeing) = altering_relay(fixture.addr(), |frame| {
            // CHANGE_NOTIFY and STATUS_PENDING.
            if frame[12] == 15 && frame[8..12] == 0x103_u32.to_le_bytes() {
                WATCHED.store(true, Ordering::SeqCst);
            }
        })
        .await;
        seeing.store(true, Ordering::SeqCst);
        let client = Client::connect(relay, "localhost", patient(ClientConfig::default()))
            .await
            .expect("connect");
        let session = client.authenticate(&credentials()).await.expect("log in");
        let tree = session.tree_connect(SHARE).await.expect("tree connect");
        let _watcher = tree.watch("", NAMES, false).await.expect("watch");
        assert!(WATCHED.load(Ordering::SeqCst));
    })
    .await;
}

/// The watch begins when `watch` returns, not at the first `next`.
#[tokio::test]
async fn changes_before_the_first_wait_are_not_missed() {
    bounded(async {
        let fixture = Fixture::start().await;
        let tree = fixture.tree(ClientConfig::default()).await;
        for i in 0..50 {
            let name = format!("early{i}");
            let watcher = tree.watch("", NAMES, false).await.expect("watch");
            tree.create_directory(&name).await.expect("mkdir");
            assert_eq!(collect(&watcher, 1).await, [change(FileAction::ADDED, &name)]);
        }
    })
    .await;
}

#[tokio::test]
async fn cancelled_request_keeps_the_watch() {
    bounded(cancelled_request()).await;
}

async fn cancelled_request() {
    for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
        let fixture = Fixture::start().await;
        let tree = fixture
            .tree(ClientConfig {
                encryption,
                ..ClientConfig::default()
            })
            .await;
        let watcher = tree.watch("", NAMES, false).await.expect("watch");
        // Dropping the future sends CANCEL; the server answers the request with STATUS_CANCELLED.
        for _ in 0..3 {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), watcher.next())
                    .await
                    .is_err()
            );
        }
        tree.write_file("after.txt", b"x").await.expect("write");
        assert_eq!(collect(&watcher, 1).await, [change(FileAction::ADDED, "after.txt")]);
        // The connection still works, and its credits were given back.
        write_files(&tree, "more-", 64, b"x").await;
    }
}

#[tokio::test]
async fn too_many_changes_overflow() {
    bounded(too_many_changes()).await;
}

async fn too_many_changes() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let watcher = tree.watch("", NAMES, false).await.expect("watch");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watcher.next())
            .await
            .is_err()
    );
    write_files(&tree, "f", 600, b"").await;
    // The request left waiting above takes the first changes; the overflow comes with the next one.
    let mut changes = watcher.next().await.expect("change notify");
    if !changes.overflow {
        assert!(!changes.changes.is_empty());
        changes = watcher.next().await.expect("change notify");
    }
    assert!(changes.overflow);
    assert!(changes.changes.is_empty());
}

/// A `next()` dropped while waiting (under a timeout) keeps its request on the server: the change that answers
/// it reaches the next call, even when it lands as the first call is dropped.
#[tokio::test]
async fn a_dropped_wait_loses_no_change() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    let watcher = tree.watch("", NAMES, false).await.expect("watch");
    for round in 0..20 {
        // Give up waiting at about the moment the change comes.
        let name = format!("race-{round}.txt");
        let (waited, written) = tokio::join!(tokio::time::timeout(Duration::from_millis(5), watcher.next()), async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            other.write_file(&name, b"x").await
        });
        written.expect("write");
        let mut seen = match waited {
            Ok(changes) => changes.expect("change notify").changes,
            Err(_) => Vec::new(),
        };
        while !seen.iter().any(|c| c.file_name == name) {
            let changes = tokio::time::timeout(crate::common::PATIENCE, watcher.next())
                .await
                .unwrap_or_else(|_| panic!("round {round}: the change of {name} was lost"))
                .expect("change notify");
            seen.extend(changes.changes);
        }
    }
    watcher.close().await.expect("close");
}

/// The handle of a watched directory follows a rename, and so does its watch.
#[tokio::test]
async fn a_watch_follows_its_directory() {
    let fixture = Fixture::start().await;
    let watching = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    watching.create_directory("before").await.expect("mkdir");
    let watcher = watching.watch("before", NAMES, false).await.expect("watch");
    // Starts the watch.
    other.write_file(r"before\a.txt", b"a").await.expect("write");
    let _ = tokio::time::timeout(Duration::from_millis(200), watcher.next()).await;
    other.rename("before", "after", false).await.expect("rename");
    other.write_file(r"after\b.txt", b"b").await.expect("write");
    let changes = tokio::time::timeout(crate::common::PATIENCE, async {
        loop {
            let changes = watcher.next().await.expect("change notify").changes;
            if changes.contains(&change(FileAction::ADDED, "b.txt")) {
                return;
            }
        }
    })
    .await;
    changes.expect("the change after the rename");
}

/// [MS-FSA] 2.1.5.15.12: who watches one of two directories sees a file moved between them go or come.
#[tokio::test]
async fn moves_between_directories_are_no_renames() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    for directory in ["from", "to"] {
        tree.create_directory(directory).await.expect("mkdir");
    }
    other.write_file(r"from\a.txt", b"a").await.expect("write");
    let from = tree.watch("from", NAMES, false).await.expect("watch");
    let to = tree.watch("to", NAMES, false).await.expect("watch");
    for watcher in [&from, &to] {
        let early = tokio::time::timeout(Duration::from_millis(50), watcher.next()).await;
        assert!(early.is_err(), "nothing yet");
    }
    other.rename(r"from\a.txt", r"to\b.txt", false).await.expect("move");
    assert_eq!(collect(&from, 1).await, [change(FileAction::REMOVED, "a.txt")]);
    assert_eq!(collect(&to, 1).await, [change(FileAction::ADDED, "b.txt")]);
}

/// [MS-FSA] 2.1.5.15.12: a file replaced by a rename changes, and the renamed one goes.
#[tokio::test]
async fn a_replaced_file_is_reported() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("dir").await.expect("mkdir");
    for name in [r"dir\new.txt", r"dir\old.txt"] {
        other.write_file(name, b"x").await.expect("write");
    }
    let filter = NAMES | CompletionFilter::LAST_WRITE;
    let watcher = tree.watch("dir", filter, false).await.expect("watch");
    let early = tokio::time::timeout(Duration::from_millis(50), watcher.next()).await;
    assert!(early.is_err(), "nothing yet");
    other
        .rename(r"dir\new.txt", r"dir\old.txt", true)
        .await
        .expect("replace");
    assert_eq!(
        collect(&watcher, 2).await,
        [
            change(FileAction::REMOVED, "new.txt"),
            change(FileAction::MODIFIED, "old.txt"),
        ]
    );
}

/// [MS-FSA] 2.1.5.11: a handle watches what its first request named.
#[tokio::test]
async fn the_first_request_says_what_is_watched() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    tree.create_directory("dir").await.expect("mkdir");
    let options = OpenOptions::new().read(true).directory(true);
    let handle = tree.open("dir", &options).await.expect("open");
    let notify = |filter| {
        let body = RequestBody::ChangeNotify(ChangeNotifyRequest {
            flags: ChangeNotifyFlags::empty(),
            output_buffer_length: 4096,
            file_id: handle.file_id(),
            completion_filter: filter,
        });
        session.request_raw(body, tree.tree_id(), false, HeaderFlags::empty())
    };
    let early = tokio::time::timeout(Duration::from_millis(100), notify(NAMES)).await;
    assert!(early.is_err(), "nothing yet");
    let early = tokio::time::timeout(Duration::from_millis(100), notify(CompletionFilter::SECURITY)).await;
    assert!(early.is_err(), "nothing yet");
    tree.write_file(r"dir\new.txt", b"x").await.expect("write");
    let answer = tokio::time::timeout(crate::common::PATIENCE, notify(CompletionFilter::SECURITY))
        .await
        .expect("a name was added")
        .expect("notify");
    assert_eq!(answer.header.status, NtStatus::SUCCESS);
}

/// [MS-FSA] 2.1.5.11: nothing more is to come of a directory that goes with its handle.
#[tokio::test]
async fn a_directory_to_be_deleted_is_not_watched() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions::new()
        .read(true)
        .create(true)
        .directory(true)
        .delete_on_close(true);
    let handle = tree.open("gone", &options).await.expect("open");
    let error = tokio::time::timeout(crate::common::PATIENCE, handle.change_notify(NAMES, false))
        .await
        .expect("an answer")
        .expect_err("to be deleted");
    assert_eq!(error.status(), Some(NtStatus::DELETE_PENDING), "{error}");
}

/// [MS-FSA] 2.1.5.15.3: who waits for changes of a directory learns that another client deletes it.
#[tokio::test]
async fn watchers_learn_of_the_deletion() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let other = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("gone").await.expect("mkdir");
    let watcher = tree.watch("gone", NAMES, false).await.expect("watch");
    let waiting = tokio::spawn(async move { watcher.next().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished(), "nothing yet");
    let handle = other
        .open("gone", &OpenOptions::new().directory(true).delete(true))
        .await;
    let handle = handle.expect("open by another client");
    handle.set_delete_on_close(true).await.expect("delete");
    let error = tokio::time::timeout(crate::common::PATIENCE, waiting)
        .await
        .expect("an answer")
        .expect("task")
        .expect_err("deleted");
    assert_eq!(error.status(), Some(NtStatus::DELETE_PENDING), "{error}");
}

/// [MS-FSA] 2.1.5.15.12: a file renamed to its own name did not change.
#[tokio::test]
async fn a_rename_to_the_same_name_is_no_change() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("dir").await.expect("mkdir");
    tree.write_file(r"dir\a.txt", b"a").await.expect("write");
    let watcher = tree.watch("dir", NAMES, false).await.expect("watch");
    let early = tokio::time::timeout(Duration::from_millis(50), watcher.next()).await;
    assert!(early.is_err(), "nothing yet");
    tree.rename(r"dir\a.txt", r"dir\a.txt", true).await.expect("rename");
    tree.write_file(r"dir\b.txt", b"b").await.expect("write");
    assert_eq!(collect(&watcher, 1).await, [change(FileAction::ADDED, "b.txt")]);
}

/// [MS-FSA] 2.1.5.4: a WRITE of nothing changes nothing.
#[tokio::test]
async fn empty_writes_are_no_change() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("dir").await.expect("mkdir");
    tree.write_file(r"dir\a.txt", b"a").await.expect("write");
    let file = tree
        .open(r"dir\a.txt", &OpenOptions::new().write(true))
        .await
        .expect("open");
    let everything = NAMES | CompletionFilter::SIZE | CompletionFilter::LAST_WRITE;
    let watcher = tree.watch("dir", everything, false).await.expect("watch");
    let early = tokio::time::timeout(Duration::from_millis(50), watcher.next()).await;
    assert!(early.is_err(), "nothing yet");
    file.write_at(0, b"").await.expect("write");
    tree.create_directory(r"dir\sub").await.expect("mkdir");
    assert_eq!(collect(&watcher, 1).await, [change(FileAction::ADDED, "sub")]);
}
