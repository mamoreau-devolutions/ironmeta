//! The client against the in-process test server.

use std::time::Duration;

use ironsmb_server::{Cipher, Dialect, Share, SigningAlgorithm, User};
use ironsmb_tokio::pdu::fscc::{
    AccessMask, CreateDisposition, DirectoryEntry, FileAllInformation, FileAttributes, FileBasicInformation,
    FileInformationClass, FileTime, FsInformationClass, InfoType, ShareAccess,
};
use ironsmb_tokio::pdu::{
    CompletionFilter, HeaderFlags, NtStatus, QueryDirectoryFlags, QueryDirectoryRequest, ReadCursor, RequestBody,
    ResponseBody, WriteBuf,
};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, File, OpenOptions, Tree};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::common::{Fixture, PASSWORD, SHARE, USER, credentials, credentials_for, pattern};

fn config_for(dialect: Dialect) -> ClientConfig {
    ClientConfig::default().with_dialect_range(dialect, dialect)
}

/// Writes, reads back, lists, stats and deletes a file and a directory.
async fn exercise(fixture: &Fixture, tree: &Tree) {
    let data = pattern(300_000, 7);
    tree.create_directory("dir").await.expect("mkdir");
    tree.write_file("dir/file.bin", &data).await.expect("write");
    assert_eq!(std::fs::read(fixture.path("dir/file.bin")).expect("local read"), data);
    assert_eq!(tree.read_file("dir\\file.bin").await.expect("read"), data);

    let metadata = tree.metadata("dir/file.bin").await.expect("metadata");
    assert_eq!(metadata.len(), data.len() as u64);
    assert!(!metadata.is_dir());
    assert!(tree.metadata("dir").await.expect("dir metadata").is_dir());

    let names: Vec<String> = tree
        .list_directory("dir")
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert_eq!(names, ["file.bin"]);

    tree.remove_file("dir/file.bin").await.expect("rm");
    tree.remove_directory("dir").await.expect("rmdir");
    assert!(!fixture.path("dir").exists());
}

async fn dialect_round_trip(dialect: Dialect) {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(config_for(dialect)).await;
    assert_eq!(tree.session().client().dialect(), dialect);
    exercise(&fixture, &tree).await;
    tree.disconnect().await.expect("tree disconnect");
    fixture.shutdown().await;
}

#[tokio::test]
async fn smb_2_0_2() {
    dialect_round_trip(Dialect::SMB_2_0_2).await;
}

#[tokio::test]
async fn smb_2_1() {
    dialect_round_trip(Dialect::SMB_2_1).await;
}

#[tokio::test]
async fn smb_3_0() {
    dialect_round_trip(Dialect::SMB_3_0).await;
}

#[tokio::test]
async fn smb_3_0_2() {
    dialect_round_trip(Dialect::SMB_3_0_2).await;
}

#[tokio::test]
async fn smb_3_1_1() {
    dialect_round_trip(Dialect::SMB_3_1_1).await;
}

#[tokio::test]
async fn highest_common_dialect_is_selected() {
    let fixture = Fixture::with_config(|c| c.with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_3_0_2)).await;
    let client = fixture.client(ClientConfig::default()).await;
    assert_eq!(client.dialect(), Dialect::SMB_3_0_2);
}

#[tokio::test]
async fn no_common_dialect() {
    let fixture = Fixture::with_config(|c| c.with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_1_1)).await;
    let error = Client::connect(
        fixture.addr(),
        "localhost",
        ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_1),
    )
    .await
    .expect_err("negotiation must fail");
    assert_eq!(error.status(), Some(NtStatus::NOT_SUPPORTED), "{error}");
}

#[tokio::test]
async fn signing_algorithms() {
    for algorithm in [
        SigningAlgorithm::AesGmac,
        SigningAlgorithm::AesCmac,
        SigningAlgorithm::HmacSha256,
    ] {
        let fixture = Fixture::with_config(|mut c| {
            c.signing_algorithms = vec![algorithm];
            c.require_signing = true;
            c
        })
        .await;
        let config = ClientConfig {
            encryption: EncryptionMode::Disabled,
            ..config_for(Dialect::SMB_3_1_1)
        };
        let tree = fixture.tree(config).await;
        assert_eq!(tree.session().client().connection_info().signing_algorithm, algorithm);
        assert!(tree.session().info().signing_required);
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn signing_required_by_server_on_every_dialect() {
    for dialect in Dialect::ALL {
        let fixture = Fixture::with_config(|mut c| {
            c.require_signing = true;
            c
        })
        .await;
        let config = ClientConfig {
            encryption: EncryptionMode::Disabled,
            ..config_for(dialect)
        };
        let tree = fixture.tree(config).await;
        assert!(tree.session().info().signing_required, "{dialect}");
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn ciphers_3_1_1() {
    for cipher in [
        Cipher::Aes128Gcm,
        Cipher::Aes128Ccm,
        Cipher::Aes256Gcm,
        Cipher::Aes256Ccm,
    ] {
        let fixture = Fixture::with_config(|mut c| {
            c.ciphers = vec![cipher];
            c
        })
        .await;
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..config_for(Dialect::SMB_3_1_1)
        };
        let tree = fixture.tree(config).await;
        assert_eq!(tree.session().client().connection_info().cipher, Some(cipher));
        assert!(tree.session().is_encrypted(), "{cipher:?}");
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn encryption_3_0_and_3_0_2() {
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2] {
        let fixture = Fixture::start().await;
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..config_for(dialect)
        };
        let tree = fixture.tree(config).await;
        assert_eq!(
            tree.session().client().connection_info().cipher,
            Some(Cipher::Aes128Ccm)
        );
        assert!(tree.is_encrypted());
        exercise(&fixture, &tree).await;
    }
}

#[tokio::test]
async fn server_encrypts_sessions() {
    let fixture = Fixture::with_config(|mut c| {
        c.encrypt_sessions = true;
        c
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(tree.session().is_encrypted());
    exercise(&fixture, &tree).await;
}

#[tokio::test]
async fn server_encryption_rejects_smb2() {
    let fixture = Fixture::with_config(|mut c| {
        c.encrypt_sessions = true;
        c
    })
    .await;
    let client = fixture.client(config_for(Dialect::SMB_2_1)).await;
    let error = client.authenticate(&credentials()).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

#[tokio::test]
async fn encrypted_share() {
    let fixture = Fixture::with_config(|mut c| {
        let path = c.shares[0].path.clone();
        c.shares.push(Share::new("secret", path).encrypted());
        c
    })
    .await;
    let session = fixture.session(ClientConfig::default()).await;
    assert!(!session.is_encrypted());
    let plain = session.tree_connect(SHARE).await.expect("plain share");
    assert!(!plain.is_encrypted());
    let secret = session.tree_connect("secret").await.expect("encrypted share");
    assert!(secret.is_encrypted());
    exercise(&fixture, &secret).await;
    exercise(&fixture, &plain).await;
}

#[tokio::test]
async fn encrypted_share_needs_smb3() {
    let fixture = Fixture::with_config(|mut c| {
        c.shares[0].encrypt = true;
        c
    })
    .await;
    let session = fixture.session(config_for(Dialect::SMB_2_1)).await;
    let error = session.tree_connect(SHARE).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

#[tokio::test]
async fn large_file_multi_credit() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let data = pattern(24 * 1024 * 1024 + 12_345, 3);
    tree.write_file("big.bin", &data).await.expect("write");
    assert_eq!(
        std::fs::metadata(fixture.path("big.bin")).expect("stat").len(),
        data.len() as u64
    );
    let read = tree.read_file("big.bin").await.expect("read");
    assert!(read == data, "content mismatch");
}

#[tokio::test]
async fn large_file_without_large_mtu() {
    let fixture = Fixture::with_config(|mut c| {
        c.large_mtu = false;
        c
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(!tree.session().client().connection_info().supports_large_mtu());
    let data = pattern(1024 * 1024 + 17, 5);
    tree.write_file("medium.bin", &data).await.expect("write");
    assert!(tree.read_file("medium.bin").await.expect("read") == data);
}

#[tokio::test]
async fn large_directory_listing() {
    let fixture = Fixture::start().await;
    let count = 1500;
    std::fs::create_dir(fixture.path("many")).expect("mkdir");
    for i in 0..count {
        std::fs::write(fixture.path(&format!("many/file-with-a-longish-name-{i:05}.txt")), b"x").expect("write");
    }
    let tree = fixture.tree(ClientConfig::default()).await;
    let entries = tree.list_directory("many").await.expect("list");
    assert_eq!(entries.len(), count);
    assert!(entries.iter().all(|e| e.end_of_file == 1 && !e.is_directory()));

    let dir = tree
        .open("many", &OpenOptions::new().read(true).directory(true))
        .await
        .expect("open dir");
    let denied = tree
        .open("many", &OpenOptions::new().directory(true))
        .await
        .expect("open dir");
    let error = denied.list("*").await.expect_err("listing needs read access");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED));
    let matching = dir.list("*-0001?.txt").await.expect("pattern");
    assert_eq!(matching.len(), 10);
    dir.close().await.expect("close");
}

#[tokio::test]
async fn file_operations() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;

    // Random access writes and reads.
    let file = tree
        .open("rw.bin", &OpenOptions::new().read(true).write(true).create(true))
        .await
        .expect("create");
    file.write_all_at(0, b"hello world").await.expect("write");
    file.write_all_at(6, b"there").await.expect("overwrite");
    assert_eq!(file.read_at(0, 100).await.expect("read"), b"hello there");
    assert_eq!(file.read_at(6, 3).await.expect("read middle"), b"the");
    assert!(file.read_at(1000, 10).await.expect("read past the end").is_empty());
    file.set_len(5).await.expect("truncate");
    assert_eq!(file.metadata().await.expect("metadata").len(), 5);
    file.flush().await.expect("flush");
    file.close().await.expect("close");
    assert_eq!(std::fs::read(fixture.path("rw.bin")).expect("local"), b"hello");

    // Rename, with and without replacement.
    tree.write_file("other.bin", b"other").await.expect("write");
    let collision = tree.rename("rw.bin", "other.bin", false).await.expect_err("collision");
    assert_eq!(collision.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    tree.rename("rw.bin", "other.bin", true).await.expect("replace");
    assert_eq!(tree.read_file("other.bin").await.expect("read"), b"hello");
    assert!(!tree.exists("rw.bin").await.expect("exists"));

    tree.create_directory_all("a/b/c").await.expect("mkdir -p");
    tree.rename("other.bin", "a/b/c/moved.bin", false).await.expect("move");
    assert_eq!(std::fs::read(fixture.path("a/b/c/moved.bin")).expect("local"), b"hello");
    tree.rename("a/b", "a/renamed", false).await.expect("rename dir");
    assert!(fixture.path("a/renamed/c/moved.bin").exists());

    // Deletion rules.
    let not_empty = tree.remove_directory("a").await.expect_err("not empty");
    assert_eq!(not_empty.status(), Some(NtStatus::DIRECTORY_NOT_EMPTY));
    let missing = tree.read_file("nope.txt").await.expect_err("missing");
    assert!(missing.is_not_found(), "{missing}");
    let missing_dir = tree.read_file("nope/file.txt").await.expect_err("missing parent");
    assert_eq!(missing_dir.status(), Some(NtStatus::OBJECT_PATH_NOT_FOUND));
    let exists = tree.create_directory("a").await.expect_err("exists");
    assert_eq!(exists.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    let is_dir = tree.read_file("a").await.expect_err("directory");
    assert_eq!(is_dir.status(), Some(NtStatus::FILE_IS_A_DIRECTORY));

    let file = tree
        .open("a/renamed/c/moved.bin", &OpenOptions::new().delete(true))
        .await
        .expect("open");
    file.set_delete_on_close(true).await.expect("mark for deletion");
    file.close().await.expect("close");
    assert!(!fixture.path("a/renamed/c/moved.bin").exists());

    let volume = tree.volume_size().await.expect("volume");
    assert!(volume.total_bytes() > volume.available_bytes());
}

#[tokio::test]
async fn query_info_classes() {
    let fixture = Fixture::start().await;
    std::fs::write(fixture.path("info.txt"), b"12345").expect("write");
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = tree.open("info.txt", &OpenOptions::new()).await.expect("open");
    let all = file
        .query_info(InfoType::FILE, FileInformationClass::ALL.0, 4096)
        .await
        .expect("all information");
    let mut cursor = ReadCursor::new(&all);
    let info = FileAllInformation::decode(&mut cursor).expect("decode");
    assert_eq!(info.standard.end_of_file, 5);
    assert_eq!(info.name, "\\info.txt");
    let truncated = file.query_info(InfoType::FILE, FileInformationClass::ALL.0, 104).await;
    assert!(truncated.is_ok(), "variable-size classes are truncated: {truncated:?}");
    let too_small = file
        .query_info(InfoType::FILE, FileInformationClass::BASIC.0, 8)
        .await
        .expect_err("fixed-size class with a small buffer");
    assert_eq!(too_small.status(), Some(NtStatus::INFO_LENGTH_MISMATCH));
}

#[tokio::test]
async fn concurrent_requests() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..16u8 {
        let tree = tree.clone();
        tasks.spawn(async move {
            let name = format!("concurrent-{i}.bin");
            let data = pattern(200_000 + usize::from(i) * 1000, i);
            tree.write_file(&name, &data).await.expect("write");
            assert!(tree.read_file(&name).await.expect("read") == data);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("task");
    }
    assert_eq!(std::fs::read_dir(fixture.root()).expect("list").count(), 16);
}

#[tokio::test]
async fn wrong_password() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let error = client
        .authenticate(&credentials_for(USER, "not the password"))
        .await
        .expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");

    // The connection stays usable for another attempt.
    client.authenticate(&credentials()).await.expect("second attempt");
}

#[tokio::test]
async fn unknown_user() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let error = client
        .authenticate(&credentials_for("mallory", PASSWORD))
        .await
        .expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
}

#[tokio::test]
async fn domain_qualified_user() {
    let fixture = Fixture::with_config(|mut c| {
        c.users = vec![User::new(USER, PASSWORD).with_domain("WORKGROUP")];
        c
    })
    .await;
    let client = fixture.client(ClientConfig::default()).await;
    client
        .authenticate(&credentials_for(&format!("WORKGROUP\\{USER}"), PASSWORD))
        .await
        .expect("DOMAIN\\user");
    client.authenticate(&credentials()).await.expect("user");
    let error = client
        .authenticate(&credentials_for(&format!("OTHER\\{USER}"), PASSWORD))
        .await
        .expect_err("another domain");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
}

#[tokio::test]
async fn passwords_are_per_user() {
    let fixture = Fixture::with_config(|c| c.with_user(User::new("bob", "builder-pass"))).await;
    let client = fixture.client(ClientConfig::default()).await;
    let error = client
        .authenticate(&credentials_for("bob", PASSWORD))
        .await
        .expect_err("alice's password must not log bob in");
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
    client
        .authenticate(&credentials_for("bob", "builder-pass"))
        .await
        .expect("bob");
}

#[tokio::test]
async fn unknown_share() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let error = session.tree_connect("nope").await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::BAD_NETWORK_NAME), "{error}");
    session.tree_connect("IPC$").await.expect("IPC$");
}

#[tokio::test]
async fn read_only_share() {
    let fixture = Fixture::with_config(|mut c| {
        c.shares[0].read_only = true;
        c
    })
    .await;
    std::fs::write(fixture.path("ro.txt"), b"read only").expect("write");
    let tree = fixture.tree(ClientConfig::default()).await;
    assert_eq!(tree.read_file("ro.txt").await.expect("read"), b"read only");
    let error = tree.write_file("new.txt", b"x").await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    let error = tree.remove_file("ro.txt").await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

#[tokio::test]
async fn path_traversal_is_rejected() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    assert!(tree.read_file("../outside").await.is_err());
    assert!(tree.read_file("a/../../outside").await.is_err());
}

#[tokio::test]
async fn logoff_and_reconnect() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let client = session.client().clone();
    let tree = session.tree_connect(SHARE).await.expect("tree");
    tree.write_file("x.txt", b"x").await.expect("write");
    tree.disconnect().await.expect("disconnect");
    session.logoff().await.expect("logoff");
    client.echo().await.expect("echo after logoff");
    let session = client.authenticate(&credentials()).await.expect("new session");
    let tree = session.tree_connect(SHARE).await.expect("tree");
    assert_eq!(tree.read_file("x.txt").await.expect("read"), b"x");
}

#[tokio::test]
async fn two_sessions_on_one_connection() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let first = client.authenticate(&credentials()).await.expect("first");
    let second = client.authenticate(&credentials()).await.expect("second");
    assert_ne!(first.session_id(), second.session_id());
    let a = first.tree_connect(SHARE).await.expect("tree a");
    let b = second.tree_connect(SHARE).await.expect("tree b");
    a.write_file("shared.txt", b"from a").await.expect("write");
    assert_eq!(b.read_file("shared.txt").await.expect("read"), b"from a");
}

#[tokio::test]
async fn negotiate_package_uses_ntlm() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let mut credentials = credentials();
    credentials.package = ironsmb_tokio::connector::SspiPackage::Negotiate;
    let session = client.authenticate(&credentials).await.expect("SPNEGO");
    session.tree_connect(SHARE).await.expect("tree");
}

/// OPEN_IF opens a file of a read-only share, and does not create one.
#[tokio::test]
async fn open_if_creates_nothing_on_a_read_only_share() {
    let fixture = Fixture::with_config(|mut c| {
        c.shares[0].read_only = true;
        c
    })
    .await;
    std::fs::write(fixture.path("old.txt"), b"old").expect("write");
    let tree = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions {
        disposition: CreateDisposition::OPEN_IF,
        ..OpenOptions::new().read(true)
    };
    let error = tree.open("new.txt", &options).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert!(!fixture.path("new.txt").exists());
    let file = tree.open("old.txt", &options).await.expect("open");
    assert_eq!(file.read_to_end().await.expect("read"), b"old");
}

/// [MS-SMB2] 2.2.13 defines dispositions 0 to 5; any other is refused, and creates nothing.
#[tokio::test]
async fn unknown_dispositions_are_refused() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions {
        disposition: CreateDisposition(6),
        ..OpenOptions::new().read(true)
    };
    let error = tree.open("new.txt", &options).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER), "{error}");
    assert!(!fixture.path("new.txt").exists());
}

/// [MS-FSA] 2.1.5.15.1: an allocation size smaller than the file truncates it, a larger one leaves it.
#[tokio::test]
async fn a_smaller_allocation_truncates() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = tree
        .open("file.bin", &OpenOptions::new().read(true).write(true).create(true))
        .await
        .expect("open");
    file.write_all_at(0, &[7; 10_000]).await.expect("write");
    for (allocation, size) in [(1u64 << 20, 10_000), (4096, 4096), (0, 0)] {
        file.set_info(
            InfoType::FILE,
            FileInformationClass::ALLOCATION.0,
            allocation.to_le_bytes().to_vec(),
        )
        .await
        .expect("set allocation");
        assert_eq!(
            file.metadata().await.expect("metadata").end_of_file,
            size,
            "{allocation}"
        );
    }
}

/// [MS-FSA] 2.1.5.5: a deleted file goes with its last open; until then it cannot be opened again.
#[tokio::test]
async fn a_deleted_file_goes_with_its_last_open() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("doomed.txt", b"doomed").await.expect("write");
    let reader = second
        .open("doomed.txt", &OpenOptions::new().read(true))
        .await
        .expect("open");
    first.remove_file("doomed.txt").await.expect("remove");
    let error = first.read_file("doomed.txt").await.expect_err("being deleted");
    assert_eq!(error.status(), Some(NtStatus::DELETE_PENDING), "{error}");
    assert_eq!(reader.read_to_end().await.expect("read"), b"doomed");
    reader.close().await.expect("close");
    assert!(!fixture.path("doomed.txt").exists());
    first
        .write_file("doomed.txt", b"again")
        .await
        .expect("the name is free");
}

/// A request that cannot be encoded gives its credits back.
#[tokio::test]
async fn requests_that_cannot_be_encoded_cost_no_credit() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let name = "x".repeat(40_000);
    for _ in 0..1000 {
        let error = tree
            .open(&name, &OpenOptions::new().read(true))
            .await
            .expect_err("a name over 64 KiB");
        assert_eq!(error.status(), None, "refused by the client: {error}");
    }
    tree.write_file("after.txt", b"after").await.expect("credits are left");
}

/// A client whose requests stop while the test holds the lock.
pub(crate) async fn gated_client(
    server: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    server_name: &str,
) -> (Client, std::sync::Arc<tokio::sync::Mutex<()>>) {
    let (client_end, relay_end) = tokio::io::duplex(4096);
    let (mut from_client, mut to_client) = tokio::io::split(relay_end);
    let (mut from_server, mut to_server) = tokio::io::split(server);
    // Taken by the test, it stops what the client sends.
    let gate = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let passage = std::sync::Arc::clone(&gate);
    tokio::spawn(async move { tokio::io::copy(&mut from_server, &mut to_client).await });
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        while let Ok(n @ 1..) = from_client.read(&mut buffer).await {
            drop(passage.lock().await);
            to_server.write_all(&buffer[..n]).await.expect("relay");
        }
    });
    let client = Client::connect_stream(client_end, server_name, crate::common::patient(ClientConfig::default()))
        .await
        .expect("connect");
    (client, gate)
}

/// What a caller closes is closed, also when the caller leaves while the request waits for the connection: nobody else
/// would do it for as long as the session, or the connection, lasts.
#[tokio::test]
async fn a_closing_whose_caller_leaves_is_made() {
    let fixture = Fixture::start().await;
    for closing in ["file", "tree", "session"] {
        let (client, gate) = gated_client(fixture.connect(), "localhost").await;
        let session = client.authenticate(&credentials()).await.expect("authenticate");
        let tree = session.tree_connect(SHARE).await.expect("tree connect");
        let other = fixture.tree(ClientConfig::default()).await;
        closes_though_the_caller_leaves(closing, &client, &tree, "", &gate, &other).await;
    }
}

/// Leaves the `closing` of a file, of its tree or of its session while the gate holds the request, and sees with
/// `other` that the server has the file closed, the connection being there still.
pub(crate) async fn closes_though_the_caller_leaves(
    closing: &str,
    client: &Client,
    tree: &Tree,
    directory: &str,
    gate: &tokio::sync::Mutex<()>,
    other: &Tree,
) {
    let alone = OpenOptions::new().write(true).create(true).share(ShareAccess::empty());
    let path = format!("{directory}alone.bin");
    let big = tree.open(&format!("{directory}big.bin"), &alone).await.expect("open");
    let mut file = Some(tree.open(&path, &alone).await.expect("open"));

    let held = gate.lock().await;
    // It has the connection, and does not get through.
    let mut write = Box::pin(big.write_at(0, &[7; 60_000]));
    let blocked = tokio::time::timeout(Duration::from_millis(200), &mut write).await;
    assert!(blocked.is_err(), "the frame cannot have left whole");
    let leaving = async {
        match closing {
            "file" => file.take().expect("open").close().await,
            "tree" => tree.clone().disconnect().await,
            _ => tree.session().clone().logoff().await,
        }
    };
    let left = tokio::time::timeout(Duration::from_millis(200), leaving).await;
    assert!(left.is_err(), "{closing}: the connection was free");
    drop(held);
    let _ = write.await;
    client.echo().await.expect("the connection goes on");

    let limit = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let error = match other.open(&path, &alone).await {
            // Not dropped: that closes it in the background, after what the caller does next.
            Ok(file) => break file.close().await.expect("close"),
            Err(error) => error,
        };
        assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{closing}: {error}");
        assert!(
            tokio::time::Instant::now() < limit,
            "{closing}: left open on the server"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A request dropped while its frame is being written does not leave half a frame on the stream.
#[tokio::test]
async fn a_dropped_write_leaves_whole_frames() {
    let fixture = Fixture::start().await;
    let (client, gate) = gated_client(fixture.connect(), "localhost").await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let file = tree
        .open("big.bin", &OpenOptions::new().write(true).create(true))
        .await
        .expect("open");

    let closed = gate.lock().await;
    let write = file.write_at(0, &[7; 60_000]);
    let dropped = tokio::time::timeout(Duration::from_millis(200), write).await;
    assert!(dropped.is_err(), "the frame cannot have left whole");
    drop(closed);
    client.echo().await.expect("the stream is still in step");
    file.close().await.expect("close");
}

/// [MS-SMB2] 3.3.5.9: an open must ask for something.
#[tokio::test]
async fn opens_without_any_access_are_refused() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("file.txt", b"data").await.expect("write");
    let options = OpenOptions {
        access: AccessMask::empty(),
        ..OpenOptions::new()
    };
    let error = tree.open("file.txt", &options).await.expect_err("must fail");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
}

/// [MS-FSA] 2.1.5.1.2.2: opens respect what the others share, both ways.
#[tokio::test]
async fn opens_respect_share_access() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("file.txt", b"data").await.expect("write");
    let read = OpenOptions::new().read(true);
    let write = OpenOptions::new().write(true);
    let exclusive = first
        .open("file.txt", &read.clone().share(ShareAccess::READ))
        .await
        .expect("open");
    let error = second.open("file.txt", &write).await.expect_err("writes not shared");
    assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{error}");
    let reader = second.open("file.txt", &read).await.expect("reads are shared");
    let error = second
        .open("file.txt", &read.clone().share(ShareAccess::WRITE))
        .await
        .expect_err("the others read");
    assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{error}");
    second
        .metadata("file.txt")
        .await
        .expect("attributes take no part in it");
    exclusive.close().await.expect("close");
    second.open("file.txt", &write).await.expect("nobody minds now");
    reader.close().await.expect("close");
}

/// A rename moves the opens of every session, with what they hold.
#[tokio::test]
async fn opens_of_other_sessions_follow_a_rename() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("old.txt", b"data").await.expect("write");
    let options = OpenOptions::new().read(true).write(true);
    let held = second.open("old.txt", &options).await.expect("open");
    held.lock(0, 1, true).await.expect("lock");
    first.rename("old.txt", "new.txt", false).await.expect("rename");
    // Another file with the old name has nothing to do with the open.
    first.write_file("old.txt", b"other file").await.expect("write");
    assert_eq!(held.metadata().await.expect("metadata").end_of_file, 4);
    let other = first.open("new.txt", &options).await.expect("open");
    assert!(
        !other.try_lock(0, 1, true).await.expect("try lock"),
        "locked under its new name"
    );
    other.close().await.expect("close");
    // The table of opens follows too: the file goes with its last open.
    first.remove_file("new.txt").await.expect("remove");
    assert_eq!(held.read_to_end().await.expect("read"), b"data");
    assert!(fixture.path("old.txt").exists());
    held.close().await.expect("close");
    assert!(!fixture.path("new.txt").exists());
}

/// A rename does not replace a file somebody has open.
#[tokio::test]
async fn a_rename_does_not_replace_an_open_file() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("a.txt", b"a").await.expect("write");
    first.write_file("b.txt", b"b").await.expect("write");
    let held = second
        .open("b.txt", &OpenOptions::new().read(true))
        .await
        .expect("open");
    let error = first.rename("a.txt", "b.txt", true).await.expect_err("b.txt is open");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    held.close().await.expect("close");
    first.rename("a.txt", "b.txt", true).await.expect("rename");
    assert_eq!(first.read_file("b.txt").await.expect("read"), b"a");
}

/// Names that differ in case are one file on Windows, with one set of locks.
#[cfg(windows)]
#[tokio::test]
async fn locks_hold_whatever_the_case_of_the_name() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("file.txt", b"data").await.expect("write");
    let options = OpenOptions::new().read(true).write(true);
    let lower = tree.open("file.txt", &options).await.expect("open");
    let upper = tree.open("FILE.TXT", &options).await.expect("open");
    lower.lock(0, 1, true).await.expect("lock");
    assert!(!upper.try_lock(0, 1, true).await.expect("try lock"));
}

/// Requests that wait give their credits back: something else limits how many there are.
#[tokio::test]
async fn waiting_requests_are_limited() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("watched").await.expect("mkdir");
    let mut waits = tokio::task::JoinSet::new();
    for _ in 0..600 {
        let watcher = tree
            .watch("watched", CompletionFilter::FILE_NAME, false)
            .await
            .expect("watch");
        waits.spawn(async move { watcher.next().await });
    }
    let refused = tokio::time::timeout(Duration::from_secs(30), waits.join_next())
        .await
        .expect("some are refused")
        .expect("a task")
        .expect("no panic")
        .expect_err("nothing changed");
    assert_eq!(refused.status(), Some(NtStatus::INSUFFICIENT_RESOURCES), "{refused}");
    waits.shutdown().await;
    tree.write_file("after.txt", b"after")
        .await
        .expect("the connection goes on");
}

/// [MS-SMB2] 3.3.5.11: FLUSH needs write access.
#[tokio::test]
async fn a_flush_needs_write_access() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("flush.txt", b"data").await.expect("write");
    let reader = tree
        .open("flush.txt", &OpenOptions::new().read(true))
        .await
        .expect("open");
    let error = reader.flush().await.expect_err("read only");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    let writer = tree
        .open("flush.txt", &OpenOptions::new().write(true))
        .await
        .expect("open");
    writer.flush().await.expect("flush");
}

/// [MS-FSA] 2.1.5.15.3: a file marked for deletion cannot be opened, until an open of it takes that back.
#[tokio::test]
async fn a_deletion_is_seen_by_every_open_and_can_be_taken_back() {
    let fixture = Fixture::start().await;
    let first = fixture.tree(ClientConfig::default()).await;
    let second = fixture.tree(ClientConfig::default()).await;
    first.write_file("undecided.txt", b"data").await.expect("write");
    let options = OpenOptions::new().read(true).delete(true);
    let one = first.open("undecided.txt", &options).await.expect("open");
    let other = second.open("undecided.txt", &options).await.expect("open");
    one.set_delete_on_close(true).await.expect("delete");
    let error = second.read_file("undecided.txt").await.expect_err("being deleted");
    assert_eq!(error.status(), Some(NtStatus::DELETE_PENDING), "{error}");
    other.set_delete_on_close(false).await.expect("keep");
    one.close().await.expect("close");
    other.close().await.expect("close");
    assert_eq!(first.read_file("undecided.txt").await.expect("read"), b"data");
}

/// [MS-FSA] 2.1.5.1.2, 2.1.5.15.3: a read-only file is not deleted, and the client is told.
#[tokio::test]
async fn a_read_only_file_cannot_be_deleted() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("kept.txt", b"data").await.expect("write");
    let path = fixture.path("kept.txt");
    let writable = std::fs::metadata(&path).expect("metadata").permissions();
    let mut read_only = writable.clone();
    read_only.set_readonly(true);
    std::fs::set_permissions(&path, read_only).expect("read-only");
    let error = tree.remove_file("kept.txt").await.expect_err("read-only");
    assert_eq!(error.status(), Some(NtStatus::CANNOT_DELETE), "{error}");
    let file = tree
        .open("kept.txt", &OpenOptions::new().read(true).delete(true))
        .await
        .expect("open");
    let error = file.set_delete_on_close(true).await.expect_err("read-only");
    assert_eq!(error.status(), Some(NtStatus::CANNOT_DELETE), "{error}");
    file.close().await.expect("close");
    assert!(path.exists());
    std::fs::set_permissions(&path, writable).expect("writable");
}

async fn set_basic(file: &File, info: FileBasicInformation) -> ironsmb_tokio::Result<()> {
    let mut buffer = WriteBuf::new();
    info.encode(&mut buffer);
    file.set_info(InfoType::FILE, FileInformationClass::BASIC.0, buffer.into_inner())
        .await
}

fn for_attributes() -> OpenOptions {
    OpenOptions {
        access: AccessMask::FILE_READ_ATTRIBUTES | AccessMask::FILE_WRITE_ATTRIBUTES,
        ..OpenOptions::new()
    }
}

/// [MS-FSA] 2.1.5.15.2: the read-only attribute is set and cleared, and a file can be created with it.
#[tokio::test]
async fn files_are_made_read_only() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions {
        attributes: FileAttributes::READONLY,
        ..OpenOptions::new().write(true).create_new(true)
    };
    let created = tree.open("born.txt", &options).await.expect("create");
    created.write_all_at(0, b"data").await.expect("its creator writes");
    created.close().await.expect("close");
    tree.write_file("made.txt", b"data").await.expect("write");
    let file = tree.open("made.txt", &for_attributes()).await.expect("open");
    let read_only = FileBasicInformation {
        file_attributes: FileAttributes::READONLY,
        ..FileBasicInformation::default()
    };
    set_basic(&file, read_only).await.expect("read-only");
    for name in ["born.txt", "made.txt"] {
        let on_disk = std::fs::metadata(fixture.path(name)).expect("metadata");
        assert!(on_disk.permissions().readonly(), "{name}");
        let error = tree.remove_file(name).await.expect_err("read-only");
        assert_eq!(error.status(), Some(NtStatus::CANNOT_DELETE), "{name}: {error}");
    }

    // The times of a read-only file can be changed.
    let modified = FileTime(130_000_000_000_000_000);
    let times = FileBasicInformation {
        last_write_time: modified,
        ..FileBasicInformation::default()
    };
    set_basic(&file, times).await.expect("times");
    let on_disk = std::fs::metadata(fixture.path("made.txt")).expect("metadata");
    assert_eq!(FileTime::from(on_disk.modified().expect("time")), modified);

    let normal = FileBasicInformation {
        file_attributes: FileAttributes::NORMAL,
        ..FileBasicInformation::default()
    };
    set_basic(&file, normal).await.expect("writable");
    file.close().await.expect("close");
    tree.remove_file("made.txt").await.expect("remove");
    let born = tree.open("born.txt", &for_attributes()).await.expect("open");
    set_basic(&born, normal).await.expect("writable");
}

/// [MS-FSA] 2.1.5.15.2: the times of directories are set too, and values that mean nothing are refused.
#[tokio::test]
async fn times_are_set_and_checked() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("dated").await.expect("mkdir");
    let directory = tree.open("dated", &for_attributes()).await.expect("open");
    let time = FileTime(130_000_000_000_000_000);
    let info = FileBasicInformation {
        creation_time: time,
        last_write_time: time,
        ..FileBasicInformation::default()
    };
    set_basic(&directory, info).await.expect("times");
    let on_disk = std::fs::metadata(fixture.path("dated")).expect("metadata");
    assert_eq!(FileTime::from(on_disk.modified().expect("time")), time);
    if cfg!(windows) {
        assert_eq!(FileTime::from(on_disk.created().expect("time")), time);
    }

    let below = FileTime(u64::MAX - 2);
    let refused = [
        FileBasicInformation {
            last_write_time: below,
            ..FileBasicInformation::default()
        },
        FileBasicInformation {
            change_time: below,
            ..FileBasicInformation::default()
        },
        FileBasicInformation {
            file_attributes: FileAttributes::TEMPORARY,
            ..FileBasicInformation::default()
        },
    ];
    for info in refused {
        let error = set_basic(&directory, info).await.expect_err("invalid");
        assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER), "{info:?}: {error}");
    }
    // -1 and -2 are about the automatic updates.
    let automatic = FileBasicInformation {
        last_access_time: FileTime(u64::MAX - 1),
        last_write_time: FileTime(u64::MAX),
        ..FileBasicInformation::default()
    };
    set_basic(&directory, automatic).await.expect("accepted");
    let on_disk = std::fs::metadata(fixture.path("dated")).expect("metadata");
    assert_eq!(FileTime::from(on_disk.modified().expect("time")), time);
}

/// [MS-FSA] 2.1.5.6.3: a listing keeps its pattern until it restarts with another one, and only the first request
/// tells that no file matches.
#[tokio::test]
async fn listings_keep_their_pattern() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    for name in ["a.txt", "b.txt", "c.log"] {
        tree.write_file(name, b"x").await.expect("write");
    }
    let options = OpenOptions::new().read(true).directory(true);
    let handle = tree.open("", &options).await.expect("open");
    let list = async |pattern: &str, flags: QueryDirectoryFlags| {
        let body = RequestBody::QueryDirectory(QueryDirectoryRequest {
            file_information_class: FileInformationClass::NAMES,
            flags,
            file_id: handle.file_id(),
            pattern: pattern.to_owned(),
            output_buffer_length: 65536,
            ..QueryDirectoryRequest::default()
        });
        let answer = session
            .request_raw(body, tree.tree_id(), false, HeaderFlags::empty())
            .await
            .expect("query");
        let names = match answer.body {
            ResponseBody::QueryDirectory(listing) => {
                DirectoryEntry::decode_list(FileInformationClass::NAMES, &listing.buffer)
                    .expect("entries")
                    .into_iter()
                    .map(|entry| entry.file_name)
                    .collect()
            }
            _ => Vec::new(),
        };
        (answer.header.status, names)
    };
    let (go_on, restart) = (QueryDirectoryFlags::empty(), QueryDirectoryFlags::RESTART_SCANS);
    let texts = vec![String::from("a.txt"), String::from("b.txt")];
    assert_eq!(list("*.txt", go_on).await, (NtStatus::SUCCESS, texts.clone()));
    assert_eq!(list("*.log", go_on).await, (NtStatus::NO_MORE_FILES, Vec::new()));
    assert_eq!(list("", restart).await, (NtStatus::SUCCESS, texts));
    assert_eq!(list("*.none", restart).await, (NtStatus::NO_MORE_FILES, Vec::new()));
}

/// [MS-FSA] 2.1.5.15.12: names that differ in case are one file on Windows, whatever their letters, and two files
/// elsewhere, the second of which is not replaced unasked.
#[tokio::test]
async fn renames_that_change_the_case() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("été.txt", b"summer").await.expect("write");
    if cfg!(windows) {
        tree.rename("été.txt", "ÉTÉ.txt", false).await.expect("rename");
    } else {
        tree.write_file("spring.txt", b"spring").await.expect("write");
        tree.write_file("SPRING.txt", b"other").await.expect("write");
        let error = tree.rename("spring.txt", "SPRING.txt", false).await;
        let error = error.expect_err("the name is taken");
        assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION), "{error}");
        assert_eq!(tree.read_file("SPRING.txt").await.expect("read"), b"other");
    }
}

/// [MS-FSA] 2.1.5.15.12: a rename does not replace a read-only file.
#[tokio::test]
async fn read_only_files_are_not_replaced() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("new.txt", b"new").await.expect("write");
    tree.write_file("kept.txt", b"kept").await.expect("write");
    let file = tree.open("kept.txt", &for_attributes()).await.expect("open");
    let read_only = FileBasicInformation {
        file_attributes: FileAttributes::READONLY,
        ..FileBasicInformation::default()
    };
    set_basic(&file, read_only).await.expect("read-only");
    file.close().await.expect("close");
    let error = tree.rename("new.txt", "kept.txt", true).await.expect_err("read-only");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert_eq!(tree.read_file("kept.txt").await.expect("read"), b"kept");

    // The fixture deletes its directory.
    let file = tree.open("kept.txt", &for_attributes()).await.expect("open");
    let normal = FileBasicInformation {
        file_attributes: FileAttributes::NORMAL,
        ..FileBasicInformation::default()
    };
    set_basic(&file, normal).await.expect("writable");
}

/// [MS-FSA] 2.1.5.1: directories are not overwritten, nor made by asking for it.
#[tokio::test]
async fn directories_are_not_overwritten() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions {
        disposition: CreateDisposition::OVERWRITE_IF,
        ..OpenOptions::new().directory(true)
    };
    let error = tree.open("dir", &options).await.expect_err("not for directories");
    assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER), "{error}");
    assert!(!fixture.path("dir").exists());
}

/// [MS-FSA] 2.1.5.8: directories have no ranges to lock.
#[tokio::test]
async fn directories_are_not_locked() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("dir").await.expect("mkdir");
    let reader = OpenOptions::new().read(true).directory(true);
    let dir = tree.open("dir", &reader).await.expect("open");
    let error = dir.lock(0, 1, true).await.expect_err("no ranges");
    assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER), "{error}");
}

/// [MS-SMB2] 3.3.5.11: a directory is flushed by those who may add to it.
#[tokio::test]
async fn readers_do_not_flush_directories() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.create_directory("dir").await.expect("mkdir");
    let reader = OpenOptions::new().read(true).directory(true);
    let dir = tree.open("dir", &reader).await.expect("open");
    let error = dir.flush().await.expect_err("a reader");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    let writer = tree.open("dir", &reader.write(true)).await.expect("open");
    writer.flush().await.expect("flush");
}

/// Offsets are signed ([MS-FSA] 2.1.5.3, 2.1.5.4, 2.1.5.15.5): no file goes past 2^63 - 1.
#[tokio::test]
async fn nothing_is_past_the_largest_file() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("a.txt", b"abc").await.expect("write");
    let file = tree.open("a.txt", &OpenOptions::new().read(true).write(true)).await;
    let file = file.expect("open");
    let last = i64::MAX.cast_unsigned();
    for (what, result) in [
        ("read", file.read_at(last, 1).await.map(drop)),
        ("write", file.write_at(last, b"x").await.map(drop)),
        ("truncate", file.set_len(last + 1).await),
    ] {
        let error = result.expect_err(what);
        assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER), "{what}: {error}");
    }
    assert_eq!(tree.read_file("a.txt").await.expect("read"), b"abc");
}

/// [MS-SMB2] 3.3.5.20.1: the attributes are for those who may read them.
#[tokio::test]
async fn attributes_need_the_right_to_read_them() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("a.txt", b"abc").await.expect("write");
    let options = OpenOptions {
        access: AccessMask::FILE_READ_DATA,
        ..OpenOptions::new()
    };
    let file = tree.open("a.txt", &options).await.expect("open");
    for class in [
        FileInformationClass::BASIC,
        FileInformationClass::ALL,
        FileInformationClass::NETWORK_OPEN,
        FileInformationClass::ATTRIBUTE_TAG,
    ] {
        let error = file
            .query_info(InfoType::FILE, class.0, 4096)
            .await
            .expect_err("no right");
        assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{class:?}: {error}");
    }
    let standard = file.query_info(InfoType::FILE, FileInformationClass::STANDARD.0, 4096);
    standard.await.expect("needs no right");
}

/// [MS-FSA] 2.1.5.12: only the name at the end of the volume and attribute information is truncated.
#[tokio::test]
async fn volume_information_is_not_cut_short() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let root = tree.open("", &OpenOptions::new().directory(true)).await.expect("open");
    for (class, fixed) in [(FsInformationClass::VOLUME, 24), (FsInformationClass::ATTRIBUTE, 12)] {
        let error = root.query_info(InfoType::FILESYSTEM, class.0, fixed - 4).await;
        let error = error.expect_err("less than the fixed part");
        assert_eq!(
            error.status(),
            Some(NtStatus::INFO_LENGTH_MISMATCH),
            "{class:?}: {error}"
        );
        let cut = root.query_info(InfoType::FILESYSTEM, class.0, fixed).await;
        assert_eq!(cut.expect("without its name").len(), fixed as usize, "{class:?}");
    }
}

/// [MS-FSA] 2.1.5.6.3: a pattern is the name of a file, with wildcards.
#[tokio::test]
async fn patterns_are_names() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let root = tree
        .open("", &OpenOptions::new().read(true).directory(true))
        .await
        .expect("open");
    for pattern in [r"dir\*", "a:b", "a|b", "a\u{1}"] {
        let error = root.list(pattern).await.expect_err(pattern);
        assert_eq!(
            error.status(),
            Some(NtStatus::OBJECT_NAME_INVALID),
            "{pattern:?}: {error}"
        );
    }
}

/// A server may never let the client hold what its largest reads and writes cost: they shrink. A request that waits for
/// something else (a watch here) gives no credits back, so nothing waits for its answer.
#[tokio::test]
async fn few_credits_make_small_requests() {
    let fixture = Fixture::with_config(|mut config| {
        config.max_credits = 4;
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let data = pattern(3_000_000, 5);
    let transfers = async |name: &str| {
        tree.write_file(name, &data).await.expect("write");
        assert!(tree.read_file(name).await.expect("read") == data);
        let file = tree.open(name, &OpenOptions::new().read(true)).await.expect("open");
        let read = file.read_at(0, 1 << 20).await.expect("read once");
        assert!(!read.is_empty() && data.starts_with(&read));
        file.close().await.expect("close");
    };
    transfers("a.bin").await;

    let watcher = tree
        .watch("", CompletionFilter::ATTRIBUTES, false)
        .await
        .expect("watch");
    tokio::time::timeout(Duration::from_secs(20), transfers("b.bin"))
        .await
        .expect("no wait for the watch");
    watcher.close().await.expect("close the watch");
}
