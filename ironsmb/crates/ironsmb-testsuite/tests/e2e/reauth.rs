//! Session expiry and reauthentication ([MS-SMB2] 3.2.4.2.3.1, 3.3.5.5.2).

use std::time::Duration;

use ironsmb_server::{Dialect, User};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::{ClientConfig, EncryptionMode, OpenOptions};

use crate::common::{Fixture, PASSWORD, SHARE, USER, credentials_for, pattern};

/// Long enough for a session setup, a tree connect and a transfer to fit in it on a loaded machine.
/// The server expires the sessions when the test says so, rather than after a lifetime, which would make the tests
/// depend on how fast a loaded machine runs them. `session_lifetime_expires_sessions` checks the lifetime itself.
async fn expiring() -> Fixture {
    Fixture::start().await
}

#[tokio::test]
async fn expired_session_reauthenticates_on_every_dialect() {
    let fixture = expiring().await;
    for dialect in Dialect::ALL {
        let tree = fixture
            .tree(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        let name = format!("file-{:04x}.bin", dialect.0);
        let data = pattern(100_000, 3);
        tree.write_file(&name, &data).await.expect("write");
        assert_eq!(tree.session().reauthentications(), 0);

        fixture.expire_sessions();
        assert_eq!(
            tree.read_file(&name).await.expect("read after expiry"),
            data,
            "{dialect:?}"
        );
        assert_eq!(tree.session().reauthentications(), 1, "{dialect:?}");

        // The keys did not change: signed and encrypted traffic keeps working.
        tree.write_file(&name, b"again")
            .await
            .expect("write after reauthentication");
        assert_eq!(tree.read_file(&name).await.expect("read"), b"again");
    }
}

#[tokio::test]
async fn reauthentication_keeps_encryption_and_signing() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = true;
        config
    })
    .await;
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2, Dialect::SMB_3_1_1] {
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let tree = fixture.tree(config).await;
        assert!(tree.session().is_encrypted());
        tree.write_file("secret.txt", b"classified").await.expect("write");
        tree.session()
            .reauthenticate()
            .await
            .expect("explicit reauthentication");
        assert_eq!(tree.session().reauthentications(), 1);
        fixture.expire_sessions();
        assert_eq!(tree.read_file("secret.txt").await.expect("read"), b"classified");
        assert_eq!(tree.session().reauthentications(), 2);
    }
}

#[tokio::test]
async fn concurrent_requests_reauthenticate_once() {
    let fixture = expiring().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("shared.bin", &pattern(10_000, 1)).await.expect("write");
    fixture.expire_sessions();

    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let tree = tree.clone();
            tokio::spawn(async move { tree.read_file("shared.bin").await })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.expect("join").expect("read").len(), 10_000);
    }
    assert_eq!(tree.session().reauthentications(), 1);
}

#[tokio::test]
async fn expired_session_still_closes_handles() {
    let fixture = expiring().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("open.txt", b"x").await.expect("write");
    let file = tree
        .open("open.txt", &OpenOptions::new().read(true))
        .await
        .expect("open");
    fixture.expire_sessions();
    // CLOSE is allowed on an expired session, so no reauthentication happens.
    file.close().await.expect("close");
    assert_eq!(tree.session().reauthentications(), 0);
}

#[tokio::test]
async fn reauthentication_with_new_credentials() {
    let fixture = Fixture::with_config(|config| config.with_user(User::new("bob", "Builder-2026"))).await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let session = tree.session().clone();

    // A wrong password fails the reauthentication, and the server tears the session down.
    let error = session
        .reauthenticate_with(&credentials_for(USER, "not-the-password"))
        .await
        .expect_err("wrong password");
    assert!(error.to_string().contains("LOGON_FAILURE"), "{error}");
    let error = tree.read_file("anything").await.expect_err("session is gone");
    assert!(error.to_string().contains("USER_SESSION_DELETED"), "{error}");

    // Another user cannot take over a session.
    let tree = fixture.tree(ClientConfig::default()).await;
    let error = tree
        .session()
        .reauthenticate_with(&credentials_for("bob", "Builder-2026"))
        .await
        .expect_err("another user");
    assert!(error.to_string().contains("ACCESS_DENIED"), "{error}");

    // The same user with (possibly new) credentials succeeds.
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.session()
        .reauthenticate_with(&credentials_for(USER, PASSWORD))
        .await
        .expect("same user");
    tree.write_file("ok.txt", b"ok").await.expect("write");
}

#[tokio::test]
async fn session_lifetime_expires_sessions() {
    // Long enough that one request does not see the session expire twice (which fails it) on a loaded machine.
    const LIFETIME: Duration = Duration::from_secs(1);
    let fixture = Fixture::with_config(|mut config| {
        config.session_lifetime = Some(LIFETIME);
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("aging.txt", b"old").await.expect("write");
    tokio::time::sleep(LIFETIME + LIFETIME / 2).await;
    assert_eq!(tree.read_file("aging.txt").await.expect("read after expiry"), b"old");
    // At least once: on a loaded machine the new session may expire again before the read is done.
    assert!(tree.session().reauthentications() >= 1);
}

/// A request that waits (a change notification) does not hold up a reauthentication, nor the requests after it.
#[tokio::test]
async fn a_waiting_request_does_not_block_reauthentication() {
    let fixture = expiring().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("file.txt", b"data").await.expect("write");
    tree.create_directory("watched").await.expect("mkdir");
    let watcher = tree
        .watch("watched", ironsmb_tokio::pdu::CompletionFilter::FILE_NAME, false)
        .await
        .expect("watch");
    let waiting = tokio::spawn(async move { watcher.next().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    fixture.expire_sessions();
    let read = tokio::time::timeout(Duration::from_secs(10), tree.read_file("file.txt"))
        .await
        .expect("not blocked");
    assert_eq!(read.expect("read"), b"data");
    assert!(!waiting.is_finished());
    tree.write_file(r"watched\new.txt", b"").await.expect("write");
    let changes = waiting.await.expect("task").expect("changes");
    assert!(!changes.changes.is_empty());
}

/// Nothing is sent in a session once its logoff is: the other sessions of the connection go on.
#[tokio::test]
async fn nothing_goes_after_the_logoff() {
    // A server ends a connection with an encrypted message for a session it does not know.
    let fixture = Fixture::start().await;
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let tree = fixture.tree(config).await;
    let options = OpenOptions::new().read(true).write(true).create(true);
    let held = tree.open("held.txt", &options).await.expect("open");
    held.lock(0, 1, true).await.expect("lock");
    let ending = tree
        .session()
        .client()
        .authenticate(&credentials_for(USER, PASSWORD))
        .await
        .expect("a second session");
    let other = ending.tree_connect(SHARE).await.expect("tree connect");
    let before = other.open("held.txt", &options).await.expect("open");
    let after = other.open("held.txt", &options).await.expect("open");
    let file = other.open("held.txt", &options).await.expect("open");
    let mut locking = Box::pin(file.lock(0, 1, true));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut locking)
            .await
            .is_err()
    );
    // What is dropped just before the logoff is closed in the background, perhaps after it.
    drop(before);
    ending.logoff().await.expect("logoff");
    drop(locking);
    drop(file);
    let error = after.read_at(0, 1).await.expect_err("the session is gone");
    assert_eq!(error.status(), Some(NtStatus::USER_SESSION_DELETED));
    drop(after);
    tokio::time::sleep(Duration::from_millis(100)).await;
    held.write_all_at(0, b"still here").await.expect("write");
}

/// The server answers nothing more in a session that ended: what waits there (a watch, a lock) ends with it.
#[tokio::test]
async fn waiting_requests_end_with_their_session() {
    let fixture = expiring().await;
    let holder = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions::new().read(true).write(true).create(true);
    let held = holder.open("locked.txt", &options).await.expect("open");
    held.lock(0, 1, true).await.expect("lock");
    for failed in [false, true] {
        let tree = fixture.tree(ClientConfig::default()).await;
        let watcher = tree
            .watch("", ironsmb_tokio::pdu::CompletionFilter::FILE_NAME, false)
            .await
            .expect("watch");
        let file = tree.open("locked.txt", &options).await.expect("open");
        let watching = tokio::spawn(async move { watcher.next().await });
        let locking = tokio::spawn(async move { file.lock(0, 1, true).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let session = tree.session().clone();
        if failed {
            let wrong = credentials_for(USER, "wrong");
            session.reauthenticate_with(&wrong).await.expect_err("refused");
        } else {
            session.logoff().await.expect("logoff");
        }
        let ended = tokio::time::timeout(Duration::from_secs(20), async { (watching.await, locking.await) });
        let (watching, locking) = ended.await.expect("they end");
        assert!(watching.expect("task").is_err(), "failed: {failed}");
        assert!(locking.expect("task").is_err(), "failed: {failed}");
    }
}
