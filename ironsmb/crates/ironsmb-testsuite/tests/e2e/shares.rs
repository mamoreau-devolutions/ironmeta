//! Share enumeration through srvsvc NetrShareEnum over the `\PIPE\srvsvc` named pipe ([MS-SRVS]).

use std::time::Duration;

use ironsmb_server::{Dialect, Share};
use ironsmb_tokio::pdu::NtStatus;
use ironsmb_tokio::pdu::rpc::{STYPE_DISKTREE, STYPE_IPC, STYPE_SPECIAL};
use ironsmb_tokio::{ClientConfig, EncryptionMode, OpenOptions};

use crate::common::{Fixture, SHARE};

#[tokio::test]
async fn lists_shares_on_every_dialect() {
    let other = tempfile::tempdir().expect("temporary directory");
    let other_path = other.path().to_path_buf();
    let fixture = Fixture::with_config(move |config| {
        config.with_share(Share::new("public", other_path).with_remark("For everyone"))
    })
    .await;
    for dialect in Dialect::ALL {
        let session = fixture
            .session(ClientConfig::default().with_dialect_range(dialect, dialect))
            .await;
        let mut shares = session.list_shares().await.expect("list shares");
        shares.sort_by(|a, b| a.name.cmp(&b.name));
        let summary: Vec<(&str, u32, &str)> = shares
            .iter()
            .map(|s| (s.name.as_str(), s.share_type, s.remark.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("IPC$", STYPE_IPC | STYPE_SPECIAL, "Remote IPC"),
                (SHARE, STYPE_DISKTREE, ""),
                ("public", STYPE_DISKTREE, "For everyone"),
            ],
            "{dialect:?}"
        );
        let disks: Vec<&str> = shares.iter().filter(|s| s.is_disk()).map(|s| s.name.as_str()).collect();
        assert_eq!(disks, [SHARE, "public"]);
        assert!(shares.iter().all(|s| s.is_special() == (s.name == "IPC$")));
    }
}

#[tokio::test]
async fn lists_many_shares_over_several_fragments() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().to_path_buf();
    let fixture = Fixture::with_config(move |mut config| {
        for i in 0..300 {
            config = config.with_share(
                Share::new(format!("share-{i:03}"), &path).with_remark(format!("remark number {i} {}", "x".repeat(40))),
            );
        }
        config
    })
    .await;
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let shares = fixture.session(config).await.list_shares().await.expect("list shares");
    // 300 shares, `data` and `IPC$`: about 40 KiB of NDR, so about ten RPC fragments.
    assert_eq!(shares.len(), 302);
    assert!(
        shares
            .iter()
            .any(|s| s.name == "share-299" && s.remark.starts_with("remark number 299 "))
    );
}

#[tokio::test]
async fn unknown_pipe() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let error = ipc
        .open("lsarpc", &OpenOptions::new().read(true).write(true))
        .await
        .expect_err("not served");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
}

/// A READ on a pipe with no message yet waits for one ([MS-SMB2] 3.3.5.12), as a blocking-mode pipe does on
/// Windows: an RPC client that reads while it writes gets the answer of its next write. CANCEL ends the wait.
#[tokio::test]
async fn pipe_read_waits_for_a_message() {
    use std::sync::Arc;
    use std::time::Duration;

    use ironsmb_server::{EchoPipe, PipeFactory};

    let fixture = Fixture::with_config(|config| {
        let echo: PipeFactory = Arc::new(|| Box::new(EchoPipe::default()));
        config.with_pipe("echo", echo)
    })
    .await;
    for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default()
        };
        let session = fixture.session(config).await;
        let ipc = session.tree_connect("IPC$").await.expect("IPC$");
        let pipe = Arc::new(
            ipc.open("echo", &OpenOptions::new().read(true).write(true))
                .await
                .expect("open the pipe"),
        );

        // The read goes first and waits.
        let reader = {
            let pipe = Arc::clone(&pipe);
            tokio::spawn(async move { pipe.read_at(0, 4096).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!reader.is_finished(), "the read did not wait");
        pipe.write_at(0, b"request").await.expect("write");
        let answer = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("the read completes after the write")
            .expect("task")
            .expect("read");
        assert_eq!(answer, b"request", "{encryption:?}");

        // A waiting read that is dropped is cancelled; the pipe goes on.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), pipe.read_at(0, 4096))
                .await
                .is_err()
        );
        pipe.write_at(0, b"again").await.expect("write");
        assert_eq!(pipe.read_at(0, 4096).await.expect("read"), b"again");
    }
}

/// A pipe served by its own task ([`ironsmb_server::async_pipe`]), which answers later (as a gateway relaying to
/// another server would): a transceive and a READ wait for the answer, and the task ends with the open.
#[tokio::test]
async fn async_pipes_answer_later() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use ironsmb_server::{PipeEnd, async_pipe};

    let ended = Arc::new(AtomicUsize::new(0));
    let fixture = Fixture::with_config({
        let ended = Arc::clone(&ended);
        move |config| {
            let pipe = async_pipe(move |mut end: PipeEnd| {
                let ended = Arc::clone(&ended);
                async move {
                    while let Some(request) = end.incoming.recv().await {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let mut answer = request;
                        answer.reverse();
                        if !end.outgoing.send(answer) {
                            break;
                        }
                    }
                    ended.fetch_add(1, Ordering::SeqCst);
                }
            });
            config.with_pipe("slow", pipe)
        }
    })
    .await;
    let session = fixture.session(ClientConfig::default()).await;
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let pipe = ipc
        .open("slow", &OpenOptions::new().read(true).write(true))
        .await
        .expect("open the pipe");

    let answer = tokio::time::timeout(Duration::from_secs(10), pipe.transceive(b"abc".to_vec(), 4096))
        .await
        .expect("the transceive completes")
        .expect("transceive");
    assert_eq!(answer, b"cba");

    pipe.write_at(0, b"xyz").await.expect("write");
    let answer = tokio::time::timeout(Duration::from_secs(10), pipe.read_at(0, 4096))
        .await
        .expect("the read completes")
        .expect("read");
    assert_eq!(answer, b"zyx");

    pipe.close().await.expect("close");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while ended.load(Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline, "the pipe task ends with the open");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A pipe whose messages the test puts there, without telling the connection.
struct Quiet(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

impl ironsmb_server::PipeHandler for Quiet {
    fn write(&mut self, _: &[u8]) {}

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.0.lock().expect("messages").pop()
    }
}

/// Messages go to the reads in the order these came: a new one does not overtake one that waits.
#[tokio::test]
async fn pipe_reads_are_answered_in_order() {
    let messages = std::sync::Arc::default();
    let served = std::sync::Arc::clone(&messages);
    let fixture = Fixture::with_config(move |config| {
        config.with_pipe(
            "quiet",
            std::sync::Arc::new(move || Box::new(Quiet(std::sync::Arc::clone(&served)))),
        )
    })
    .await;
    let session = fixture.session(ClientConfig::default()).await;
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let pipe = ipc.open("quiet", &OpenOptions::new().read(true).write(true)).await;
    let pipe = pipe.expect("open");
    let first = pipe.read_at(0, 100);
    tokio::pin!(first);
    let early = tokio::time::timeout(Duration::from_millis(100), &mut first).await;
    assert!(early.is_err(), "nothing to read yet");
    messages.lock().expect("messages").push(b"one".to_vec());
    let second = pipe.read_at(0, 100);
    tokio::pin!(second);
    let answered = tokio::time::timeout(crate::common::PATIENCE, async {
        tokio::select! {
            read = &mut first => ("first", read),
            read = &mut second => ("second", read),
        }
    });
    let (which, read) = answered.await.expect("an answer");
    assert_eq!((which, read.expect("read")), ("first", b"one".to_vec()));
}
