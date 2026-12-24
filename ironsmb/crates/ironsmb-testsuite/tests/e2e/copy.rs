//! Copies made by the server.

use std::time::Duration;

use ironsmb_server::CopyLimits;
use ironsmb_tokio::pdu::copychunk::{CopyChunk, CopyChunkRequest, CopyChunkResponse, decode_resume_key};
use ironsmb_tokio::pdu::fscc::{ShareAccess, fsctl};
use ironsmb_tokio::pdu::{NtStatus, ReadCursor};
use ironsmb_tokio::{Client, ClientConfig, Error, File, OpenOptions, Tree};

use crate::common::{Fixture, PATIENCE, SHARE, commands_relay, credentials, patient, pattern};

/// A server that copies little at a time.
async fn small_limits() -> Fixture {
    Fixture::with_config(|mut config| {
        config.copy_limits = Some(CopyLimits {
            chunks: 2,
            chunk_size: 1000,
            total: 1500,
        });
        config
    })
    .await
}

/// Waits until `path` is gone.
pub(crate) async fn until_gone(tree: &Tree, path: &str) {
    tokio::time::timeout(PATIENCE, async {
        while tree.exists(path).await.unwrap_or(true) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the part of a copy stays");
}

/// Leaves a copy at its first progress.
pub(crate) async fn leave_halfway(tree: &Tree, from: &str, to: &str) {
    let begun = tokio::sync::Notify::new();
    tokio::select! {
        biased;
        () = begun.notified() => {}
        result = tree.copy_file_with(from, to, true, |_| begun.notify_one()) => panic!("not left: {result:?}"),
    }
}

#[tokio::test]
async fn the_server_copies_files() {
    let fixture = Fixture::start().await;
    let (stream, mut commands) = commands_relay(fixture.connect());
    let client = Client::connect_stream(stream, "localhost", patient(ClientConfig::default()))
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");

    // More than one request's worth.
    let data = pattern(20 * 1024 * 1024 + 7, 3);
    std::fs::write(fixture.path("a.bin"), &data).expect("write");
    let mut seen = Vec::new();
    tree.copy_file_with("a.bin", "b.bin", false, |bytes| seen.push(bytes))
        .await
        .expect("copy");
    assert!(std::fs::read(fixture.path("b.bin")).expect("read") == data);
    assert_eq!(seen, [16 << 20, data.len() as u64]);
    while let Ok(command) = commands.try_recv() {
        assert!(!(8..=9).contains(&command), "a READ or a WRITE");
    }

    std::fs::write(fixture.path("empty"), b"").expect("write");
    let error = tree.copy_file("empty", "b.bin", false).await.expect_err("it exists");
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    let error = tree.copy_file("missing", "b.bin", true).await.expect_err("no source");
    assert!(error.is_not_found());
    // Onto itself, whatever the name says.
    let error = tree.copy_file("b.bin", r".\B.bin", true).await;
    if cfg!(windows) {
        assert_eq!(error.expect_err("itself").status(), Some(NtStatus::SHARING_VIOLATION));
    }
    let error = tree.copy_file("b.bin", "b.bin", true).await.expect_err("itself");
    assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION));
    assert!(std::fs::read(fixture.path("b.bin")).expect("read") == data);

    tree.copy_file("empty", "b.bin", true).await.expect("replace");
    assert_eq!(std::fs::read(fixture.path("b.bin")).expect("read"), b"");
}

#[tokio::test]
async fn a_copy_that_does_not_end_leaves_nothing() {
    let fixture = small_limits().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let data = pattern(200_001, 4);
    let source = fixture.path("a.bin");
    std::fs::write(&source, &data).expect("write");

    // The limits are those of the server.
    let mut seen = 0;
    tree.copy_file_with("a.bin", "b.bin", false, |bytes| {
        assert!(bytes - seen <= 1500);
        seen = bytes;
    })
    .await
    .expect("copy");
    assert_eq!(seen, data.len() as u64);
    assert!(std::fs::read(fixture.path("b.bin")).expect("read") == data);

    leave_halfway(&tree, "a.bin", "c.bin").await;
    until_gone(&tree, "c.bin").await;

    // The source gets shorter meanwhile.
    let error = tree
        .copy_file_with("a.bin", "d.bin", false, |_| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&source)
                .and_then(|file| file.set_len(1600))
                .expect("truncate");
        })
        .await
        .expect_err("half a file");
    assert_eq!(error.status(), Some(NtStatus::INVALID_VIEW_SIZE), "{error}");
    assert!(!fixture.path("d.bin").exists());

    // A part of it is locked by somebody else.
    let other = fixture.tree(ClientConfig::default()).await;
    let locked = other
        .open("a.bin", &OpenOptions::new().read(true).write(true))
        .await
        .expect("open");
    locked.lock(1550, 1, true).await.expect("lock");
    let error = tree.copy_file("a.bin", "d.bin", false).await.expect_err("locked");
    assert_eq!(error.status(), Some(NtStatus::FILE_LOCK_CONFLICT), "{error}");
    assert!(!fixture.path("d.bin").exists());
}

#[tokio::test]
async fn a_server_that_does_not_copy_changes_nothing() {
    let fixture = Fixture::with_config(|mut config| {
        config.copy_limits = None;
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    std::fs::write(fixture.path("a"), b"new").expect("write");
    std::fs::write(fixture.path("b"), b"old").expect("write");
    let error = tree.copy_file("a", "b", true).await.expect_err("not supported");
    assert_eq!(error.status(), Some(NtStatus::NOT_SUPPORTED));
    assert_eq!(std::fs::read(fixture.path("b")).expect("read"), b"old");
}

async fn key_of(file: &File) -> [u8; 24] {
    let output = file
        .fsctl(fsctl::SRV_REQUEST_RESUME_KEY, Vec::new(), 32)
        .await
        .expect("resume key");
    decode_resume_key(&output).expect("key")
}

async fn copy_range(target: &File, code: u32, source_key: [u8; 24], chunk: (u64, u64, u32)) -> Result<u32, Error> {
    let request = CopyChunkRequest {
        source_key,
        chunks: vec![CopyChunk {
            source_offset: chunk.0,
            target_offset: chunk.1,
            length: chunk.2,
        }],
    };
    let output = target.fsctl(code, request.encode(), 12).await?;
    let answer = CopyChunkResponse::decode(&mut ReadCursor::new(&output)).expect("response");
    assert_eq!((answer.chunks_written, answer.chunk_bytes_written), (1, 0));
    Ok(answer.total_bytes_written)
}

/// [MS-SMB2] 3.3.5.15.6: what the server asks of the two files.
#[tokio::test]
async fn the_files_of_a_copy() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    std::fs::write(fixture.path("a"), b"0123456789").expect("write");
    let source = tree.open("a", &OpenOptions::new().read(true)).await.expect("open");
    let blind = tree.open("a", &OpenOptions::new()).await.expect("open");
    let options = OpenOptions::new().write(true).create(true).share(ShareAccess::READ);
    let target = tree.open("b", &options).await.expect("open");
    let key = key_of(&source).await;

    let status = |result: Result<u32, Error>| result.expect_err("refused").status();
    let copy = |key, chunk| copy_range(&target, fsctl::SRV_COPYCHUNK_WRITE, key, chunk);
    assert_eq!(copy(key, (2, 0, 3)).await.expect("copy"), 3);
    assert_eq!(copy(key, (8, u64::MAX, 2)).await.expect("append"), 2);
    assert_eq!(std::fs::read(fixture.path("b")).expect("read"), b"23489");
    assert_eq!(status(copy(key, (8, 0, 3)).await), Some(NtStatus::INVALID_VIEW_SIZE));
    assert_eq!(status(copy(key, (0, 0, 0)).await), Some(NtStatus::INVALID_PARAMETER));
    let blind_key = key_of(&blind).await;
    assert_eq!(status(copy(blind_key, (0, 0, 1)).await), Some(NtStatus::ACCESS_DENIED));
    // It has to read the target too.
    let result = copy_range(&target, fsctl::SRV_COPYCHUNK, key, (0, 0, 1)).await;
    assert_eq!(status(result), Some(NtStatus::ACCESS_DENIED));

    // The key is good for the session, and as long as the file is open.
    let other = fixture.tree(ClientConfig::default()).await;
    let theirs = other.open("c", &OpenOptions::new().write(true).create(true)).await;
    let result = copy_range(&theirs.expect("open"), fsctl::SRV_COPYCHUNK_WRITE, key, (0, 0, 1)).await;
    assert_eq!(status(result), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
    source.close().await.expect("close");
    assert_eq!(
        status(copy(key, (0, 0, 1)).await),
        Some(NtStatus::OBJECT_NAME_NOT_FOUND)
    );
}
