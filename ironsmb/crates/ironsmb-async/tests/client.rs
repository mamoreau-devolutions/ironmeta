//! The futures client against the in-process test server: in memory, over TCP and over a WebSocket through a
//! `/jet/fwd/tcp` stand-in, with every dialect, signing and encryption, files and named pipes.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::ops::ControlFlow;

mod common;
#[path = "../../ironsmb-testsuite/tests/e2e/forger.rs"]
mod forger;

use common::ws::{WsClient, through_gateway};
use common::{Fixture, SHARE, credentials, pattern};
use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
use ironsmb_async::pdu::fscc::ShareAccess;
use ironsmb_async::pdu::{Dialect, NtStatus};
use ironsmb_async::{Client, ClientConfig, EncryptionMode, Error, NoNetwork, OpenOptions, Tree};

async fn exercise_files(tree: &Tree, seed: u8) {
    // Several requests in flight, larger than one READ or WRITE of a small-MTU dialect.
    let data = pattern(300_000, seed);
    tree.create_directory_all("dir/sub").await.unwrap();
    tree.write_file("dir/sub/file.bin", &data).await.unwrap();
    assert_eq!(tree.read_file("dir/sub/file.bin").await.unwrap(), data);
    assert_eq!(tree.metadata("dir/sub/file.bin").await.unwrap().end_of_file, 300_000);

    tree.rename("dir/sub/file.bin", "dir/moved.bin", false).await.unwrap();
    assert!(!tree.exists("dir/sub/file.bin").await.unwrap());
    let names: Vec<String> = tree
        .list_directory("dir")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&String::from("moved.bin")) && names.contains(&String::from("sub")));

    // An open handle: write in the middle, truncate, read back.
    let file = tree
        .open("dir/moved.bin", &OpenOptions::new().read(true).write(true))
        .await
        .unwrap();
    assert_eq!(file.write_at(10, b"hello").await.unwrap(), 5);
    file.set_len(20).await.unwrap();
    let mut expected = data[..20].to_vec();
    expected[10..15].copy_from_slice(b"hello");
    assert_eq!(file.read_to_end().await.unwrap(), expected);
    file.flush().await.unwrap();
    file.close().await.unwrap();

    tree.remove_file("dir/moved.bin").await.unwrap();
    tree.remove_directory("dir/sub").await.unwrap();
    tree.remove_directory("dir").await.unwrap();
    let error = tree.metadata("dir").await.unwrap_err();
    assert!(error.is_not_found(), "{error}");
}

#[tokio::test]
async fn every_dialect_over_tcp() {
    let fixture = Fixture::start().await;
    for (i, dialect) in Dialect::ALL.into_iter().enumerate() {
        let config = ClientConfig::default().with_dialect_range(dialect, dialect);
        let client = fixture.tcp_client(config).await;
        let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
        let tree = session.tree_connect(SHARE).await.unwrap();
        assert_eq!(tree.session().client().dialect(), dialect);
        exercise_files(&tree, u8::try_from(i).unwrap()).await;
        tree.session().client().echo().await.unwrap();
        let session = tree.session().clone();
        tree.disconnect().await.unwrap();
        session.logoff().await.unwrap();
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn encrypted_and_signed_sessions() {
    let fixture = Fixture::with_config(ServerConfigExt::signing).await;
    for dialect in [Dialect::SMB_3_0, Dialect::SMB_3_0_2, Dialect::SMB_3_1_1] {
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let tree = fixture.tree(config).await;
        assert!(tree.is_encrypted());
        exercise_files(&tree, 7).await;
    }
    // Signed, not encrypted.
    let config = ClientConfig {
        require_signing: true,
        ..ClientConfig::default()
    };
    let tree = fixture.tree(config).await;
    assert!(!tree.is_encrypted());
    assert!(tree.session().info().signing_required);
    exercise_files(&tree, 9).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn copies_made_by_the_server() {
    let fixture = Fixture::with_config(|mut config| {
        config.copy_limits.as_mut().unwrap().chunks = 1;
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let data = pattern(3_000_000, 5);
    tree.write_file("a", &data).await.unwrap();
    let mut seen = Vec::new();
    tree.copy_file_with("a", "b", false, |bytes| {
        seen.push(bytes);
        ControlFlow::Continue(())
    })
    .await
    .unwrap();
    assert_eq!(seen, [1 << 20, 2 << 20, 3_000_000]);
    assert!(tree.read_file("b").await.unwrap() == data);
    let error = tree.copy_file("a", "b", false).await.unwrap_err();
    assert_eq!(error.status(), Some(NtStatus::OBJECT_NAME_COLLISION));
    let error = tree.copy_file("b", "b", true).await.unwrap_err();
    assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION));
    let error = tree
        .copy_file_with("a", "c", false, |_| ControlFlow::Break(()))
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::Interrupted));
    assert!(!tree.exists("c").await.unwrap());
    fixture.shutdown().await;
}

#[tokio::test]
async fn compressed_reads_and_writes() {
    use ironsmb_async::pdu::compression::CompressionAlgorithm;
    let fixture = Fixture::with_config(|mut config| {
        for share in &mut config.shares {
            share.compress_data = true;
        }
        config
    })
    .await;
    let text: Vec<u8> = b"compressed over futures I/O, "
        .iter()
        .copied()
        .cycle()
        .take(2 * 1024 * 1024)
        .collect();
    for algorithm in [
        CompressionAlgorithm::LZ77,
        CompressionAlgorithm::LZ77_HUFFMAN,
        CompressionAlgorithm::LZNT1,
    ] {
        for encryption in [EncryptionMode::Auto, EncryptionMode::Required] {
            let config = ClientConfig {
                compression: vec![algorithm, CompressionAlgorithm::PATTERN_V1],
                encryption,
                ..ClientConfig::default()
            };
            let tree = fixture.tree(config).await;
            assert!(tree.compresses_data());
            let compression = tree.session().client().connection_info().compression.clone().unwrap();
            assert_eq!(compression.algorithms[0], algorithm);
            tree.write_file("text.txt", &text).await.unwrap();
            assert_eq!(tree.read_file("text.txt").await.unwrap(), text);
            exercise_files(&tree, 3).await;
        }
    }
    // The named pipes of IPC$ are not compressed.
    let config = ClientConfig {
        compress_data: true,
        ..ClientConfig::default()
    };
    let session = fixture.session(config).await;
    assert!(!session.tree_connect("IPC$").await.unwrap().compresses_data());
    fixture.shutdown().await;
}

/// A page that goes away leaves nothing open: a dropped file is closed when the WebSocket still sends that, and with
/// its connection when it does not (this client asks for no durable handles).
#[tokio::test]
async fn a_client_that_goes_leaves_no_file_open() {
    let fixture = Fixture::start().await;
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .share(ShareAccess::empty());
    let other = fixture.tree(ClientConfig::default()).await;
    for close_gets_out in [true, false] {
        let (client, driver) = if close_gets_out {
            let (gateway, _) = through_gateway(fixture.connect(), 4096);
            let socket = WsClient::connect(gateway, "/jet/fwd/tcp/1?token=t").await.unwrap();
            Client::connect(socket, "localhost", ClientConfig::default())
                .await
                .unwrap()
        } else {
            let stream = common::ws::Compat(fixture.connect());
            Client::connect(stream, "localhost", ClientConfig::default())
                .await
                .unwrap()
        };
        let driver = tokio::spawn(driver);
        let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
        let tree = session.tree_connect(SHARE).await.unwrap();
        let file = tree.open("mine.txt", &options).await.unwrap();
        let error = other.open("mine.txt", &options).await.unwrap_err();
        assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{error}");
        if !close_gets_out {
            driver.abort();
            assert!(driver.await.unwrap_err().is_cancelled());
        }
        drop((file, tree, session, client));
        let reopened = async {
            loop {
                match other.open("mine.txt", &options).await {
                    Ok(file) => break file.close().await.unwrap(),
                    Err(error) => assert_eq!(error.status(), Some(NtStatus::SHARING_VIOLATION), "{error}"),
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), reopened)
            .await
            .expect("the file is closed");
    }
    fixture.shutdown().await;
}

/// Helpers on the server configuration.
trait ServerConfigExt {
    fn signing(self) -> Self;
}

impl ServerConfigExt for ironsmb_server::ServerConfig {
    fn signing(mut self) -> Self {
        self.require_signing = true;
        self
    }
}

#[tokio::test]
async fn wrong_password_fails() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let mut bad = credentials();
    bad.password = String::from("not it");
    let error = client.authenticate(&bad, &NoNetwork).await.unwrap_err();
    assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
    fixture.shutdown().await;
}

#[tokio::test]
async fn named_pipes() {
    let fixture = Fixture::start().await;
    for encryption in [EncryptionMode::Auto, EncryptionMode::Required] {
        let config = ClientConfig {
            encryption,
            ..ClientConfig::default()
        };
        let ipc = fixture.session(config).await.tree_connect("IPC$").await.unwrap();

        // Transact: one message in, the same message out, also when larger than the transact size.
        let pipe = ipc.open_pipe("echo").await.unwrap();
        assert_eq!(pipe.transact(b"ping").await.unwrap(), b"ping");
        let big = pattern(200_000, 3);
        assert_eq!(pipe.transact(&big).await.unwrap(), big);

        // Write and read, message by message.
        pipe.write_all(b"one").await.unwrap();
        pipe.write_all(b"two").await.unwrap();
        assert_eq!(pipe.read_message().await.unwrap(), b"one");
        assert_eq!(pipe.read(2).await.unwrap(), b"tw");
        assert_eq!(pipe.read(10).await.unwrap(), b"o");
        pipe.close().await.unwrap();

        // As a byte stream.
        let mut stream = ipc.open_pipe("\\PIPE\\echo").await.unwrap();
        stream.write_all(b"stream bytes").await.unwrap();
        stream.flush().await.unwrap();
        let mut back = [0u8; 12];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"stream bytes");
        stream.close().await.unwrap();

        // srvsvc answers a bind (the shape of a DCE/RPC bind_ack).
        let srvsvc = ipc.open_pipe("srvsvc").await.unwrap();
        let reply = srvsvc.transact(&srvsvc_bind()).await.unwrap();
        assert_eq!(&reply[..3], &[5, 0, 12], "bind_ack");
        srvsvc.close().await.unwrap();

        let error = ipc.open_pipe("nothere").await.unwrap_err();
        assert!(error.is_not_found(), "{error}");
    }
    fixture.shutdown().await;
}

/// A DCE/RPC bind to srvsvc 3.0 with NDR.
fn srvsvc_bind() -> Vec<u8> {
    let srvsvc: [u8; 16] = [
        0xC8, 0x4F, 0x32, 0x4B, 0x70, 0x16, 0xD3, 0x01, 0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88,
    ];
    let ndr: [u8; 16] = [
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
    ];
    let mut pdu = vec![5, 0, 11, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
    pdu.extend_from_slice(&4280u16.to_le_bytes());
    pdu.extend_from_slice(&4280u16.to_le_bytes());
    pdu.extend_from_slice(&0u32.to_le_bytes());
    pdu.extend_from_slice(&[1, 0, 0, 0]);
    pdu.extend_from_slice(&[0, 0, 1, 0]);
    pdu.extend_from_slice(&srvsvc);
    pdu.extend_from_slice(&[3, 0, 0, 0]);
    pdu.extend_from_slice(&ndr);
    pdu.extend_from_slice(&[2, 0, 0, 0]);
    let len = u16::try_from(pdu.len()).unwrap();
    pdu[8..10].copy_from_slice(&len.to_le_bytes());
    pdu
}

#[tokio::test]
async fn through_a_websocket_gateway() {
    let fixture = Fixture::start().await;
    // Messages from the gateway are cut at odd sizes: their boundaries carry no meaning.
    let (gateway, stats) = through_gateway(fixture.connect(), 1000);
    let ws = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=t")
        .await
        .unwrap();
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(ws, "localhost", config).await.unwrap();
    let driver = tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    exercise_files(&tree, 11).await;
    let ipc = session.tree_connect("IPC$").await.unwrap();
    let pipe = ipc.open_pipe("echo").await.unwrap();
    assert_eq!(pipe.transact(b"over the gateway").await.unwrap(), b"over the gateway");
    assert_eq!(stats.sessions.load(core::sync::atomic::Ordering::SeqCst), 1);

    client.connection().close();
    driver.await.unwrap().unwrap();
    assert!(client.echo().await.is_err());
    fixture.shutdown().await;
}

#[tokio::test]
async fn dropped_handles_are_closed_and_requests_cancelled() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    tree.write_file("locked.bin", &[0; 100]).await.unwrap();
    let a = tree
        .open("locked.bin", &OpenOptions::new().read(true).write(true))
        .await
        .unwrap();
    let b = tree
        .open("locked.bin", &OpenOptions::new().read(true).write(true))
        .await
        .unwrap();
    a.lock(0, 10, true).await.unwrap();
    // b waits for the lock; dropping the wait cancels it on the server.
    let wait = b.lock(0, 10, true);
    let timed_out = tokio::time::timeout(core::time::Duration::from_millis(200), wait).await;
    assert!(timed_out.is_err());
    a.unlock(0, 10).await.unwrap();
    // b can lock now: its cancelled request did not take the range.
    b.lock(0, 10, true).await.unwrap();
    b.unlock(0, 10).await.unwrap();
    drop(a);
    drop(b);
    // The drops sent CLOSEs: the file can be deleted (delete-on-close needs no other open to keep it).
    tree.remove_file("locked.bin").await.unwrap();
    assert!(!tree.exists("locked.bin").await.unwrap());
    fixture.shutdown().await;
}

#[tokio::test]
async fn connection_end_fails_requests() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    fixture.shutdown().await;
    let error = tree.list_directory("").await.unwrap_err();
    assert!(matches!(error, Error::Closed(_) | Error::Io(_)), "{error}");
}

/// As with the Tokio client: a response is checked with the keys of the session of its request, so one naming a
/// session the client does not know does not go through unchecked.
#[tokio::test]
async fn forged_responses_are_refused() {
    let fixture = Fixture::start().await;
    std::fs::write(fixture.dir.path().join("true.txt"), b"true").unwrap();
    let (stream, forging) = forger::forging_relay(fixture.connect());
    let config = ClientConfig {
        require_signing: true,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    let file = tree.open("true.txt", &OpenOptions::new().read(true)).await.unwrap();
    assert_eq!(file.read_at(0, 4).await.unwrap(), b"true"[..]);
    forging.store(true, std::sync::atomic::Ordering::SeqCst);
    let result = file.read_at(0, 4).await;
    assert!(matches!(result, Err(Error::Connector(_))), "{result:?}");
}

/// A server cannot have written or read more than it was asked to: the counts would send the caller past its data.
#[tokio::test]
async fn counts_beyond_the_request_are_refused() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let (stream, altering) = forger::altering_relay(fixture.connect(), forger::one_byte_more);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("count.txt", &options).await.unwrap();
    assert_eq!(file.write_at(0, b"data").await.unwrap(), 4);
    altering.store(true, std::sync::atomic::Ordering::SeqCst);
    let written = file.write_at(0, b"data").await;
    assert!(matches!(written, Err(Error::Protocol(_))), "{written:?}");
    let read = file.read_at(0, 4).await;
    assert!(matches!(read, Err(Error::Protocol(_))), "{read:?}");
    fixture.shutdown().await;
}

/// Nor can it return more than the client has room for.
#[tokio::test]
async fn outputs_beyond_the_request_are_refused() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let (stream, altering) = forger::altering_relay(fixture.connect(), forger::longer_outputs);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("output.txt", &options).await.unwrap();
    altering.store(true, std::sync::atomic::Ordering::SeqCst);
    let metadata = file.metadata().await;
    assert!(matches!(metadata, Err(Error::Protocol(_))), "{metadata:?}");
    let entries = tree.list_directory("").await;
    assert!(matches!(entries, Err(Error::Protocol(_))), "{entries:?}");
    fixture.shutdown().await;
}

/// Requests end with the driver, also when it is dropped before the connection ends.
#[tokio::test]
async fn dropping_the_driver_fails_requests() {
    let fixture = Fixture::start().await;
    let stream = fixture.connect();
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", ClientConfig::default())
        .await
        .unwrap();
    let driver = tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    let directory = tree
        .open("", &OpenOptions::new().read(true).directory(true))
        .await
        .unwrap();
    let filter = ironsmb_async::pdu::CompletionFilter::FILE_NAME;
    let watching = tokio::spawn(async move { directory.change_notify(filter, false).await.map(drop) });
    client.echo().await.unwrap();
    driver.abort();
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), watching)
        .await
        .expect("the request ends")
        .unwrap();
    assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
    fixture.shutdown().await;
}

/// A READ may return less than it was asked for before the end of the file: the rest is read, not lost.
#[tokio::test]
async fn short_reads_are_continued() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let data: Vec<u8> = (0..300_000u32).flat_map(u32::to_le_bytes).collect();
    std::fs::write(fixture.dir.path().join("short.bin"), &data).unwrap();
    let (stream, altering) = forger::altering_relay(fixture.connect(), forger::half_the_data);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    altering.store(true, std::sync::atomic::Ordering::SeqCst);
    let read = tree.read_file("short.bin").await.unwrap();
    assert_eq!(read.len(), data.len());
    assert!(read == data, "the same bytes");
    fixture.shutdown().await;
}

/// [MS-SMB2] 3.2.5.14.12: a negotiation that cannot be validated ends the connection.
#[tokio::test]
async fn a_doubtful_negotiation_ends_the_connection() {
    let fixture = Fixture::start().await;
    let (stream, forging) = forger::altering_relay(fixture.connect(), forger::unsigned_ioctls);
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_0_2);
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    client.echo().await.unwrap();
    forging.store(true, std::sync::atomic::Ordering::SeqCst);
    session.tree_connect(SHARE).await.unwrap_err();
    let error = client.echo().await.unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
    fixture.shutdown().await;
}

/// A server that does not finish the authentication has not proven who it is.
#[tokio::test]
async fn an_unfinished_authentication_is_refused() {
    let fixture = Fixture::start().await;
    let (stream, forging) = forger::altering_relay(fixture.connect(), forger::without_last_token);
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_0_2);
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    forging.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = client.authenticate(&credentials(), &NoNetwork).await.unwrap_err();
    assert!(error.to_string().contains("before the authentication"), "{error}");
    fixture.shutdown().await;
}

/// A write given up halfway does not count for the next one.
#[tokio::test]
async fn an_abandoned_pipe_write_is_not_the_next_one() {
    let fixture = Fixture::start().await;
    let ipc = fixture
        .session(ClientConfig::default())
        .await
        .tree_connect("IPC$")
        .await
        .unwrap();
    let mut pipe = ipc.open_pipe("echo").await.unwrap();
    // The stream's `write`: the pipe has one of its own.
    let abandoned = futures_util::io::AsyncWriteExt::write(&mut pipe, b"a long message");
    let _ = futures_util::future::poll_immediate(abandoned).await;
    let n = futures_util::io::AsyncWriteExt::write(&mut pipe, b"ab").await.unwrap();
    assert_eq!(n, 2, "bytes of this write");
    pipe.flush().await.unwrap();
    assert_eq!(pipe.read_message().await.unwrap(), b"a long message");
    assert_eq!(pipe.read_message().await.unwrap(), b"ab");
    fixture.shutdown().await;
}

/// A pipe message that goes on without data has no end.
#[tokio::test]
async fn an_endless_pipe_message_is_refused() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    // READ responses become STATUS_BUFFER_OVERFLOW without data.
    let (stream, altering) = forger::altering_relay(fixture.connect(), |frame| {
        if u16::from_le_bytes([frame[12], frame[13]]) == 8 {
            frame[8..12].copy_from_slice(&0x8000_0005u32.to_le_bytes());
            frame[68..72].fill(0);
            frame.truncate(80);
        }
    });
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let pipe = session
        .tree_connect("IPC$")
        .await
        .unwrap()
        .open_pipe("echo")
        .await
        .unwrap();
    // As many messages as a client that goes on would read, before it waits.
    for _ in 0..100 {
        pipe.write_all(b"x").await.unwrap();
    }
    altering.store(true, std::sync::atomic::Ordering::SeqCst);
    let read = tokio::time::timeout(std::time::Duration::from_secs(20), pipe.read_message()).await;
    let error = read.expect("an answer").unwrap_err();
    assert!(matches!(error, Error::Protocol(_)), "{error}");
}

/// A server may never let the client hold what its largest reads and writes cost: they shrink. A request that waits for
/// something else (a watch here) gives no credits back, so nothing waits for its answer, and it ends with its session.
#[tokio::test]
async fn few_credits_make_small_requests() {
    let fixture = Fixture::with_config(|mut config| {
        config.max_credits = 4;
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let data = pattern(3_000_000, 5);
    tree.write_file("a.bin", &data).await.unwrap();
    assert!(tree.read_file("a.bin").await.unwrap() == data);

    let directory = tree.open("", &OpenOptions::new().read(true)).await.unwrap();
    let filter = ironsmb_async::pdu::CompletionFilter::ATTRIBUTES;
    let watching = tokio::spawn(async move { directory.change_notify(filter, false).await.map(drop) });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let patience = std::time::Duration::from_secs(20);
    let transfers = async {
        tree.write_file("b.bin", &data).await.unwrap();
        assert!(tree.read_file("b.bin").await.unwrap() == data);
    };
    tokio::time::timeout(patience, transfers)
        .await
        .expect("no wait for the watch");
    tree.session().clone().logoff().await.unwrap();
    let ended = tokio::time::timeout(patience, watching)
        .await
        .expect("it ends")
        .unwrap();
    assert_eq!(ended.unwrap_err().status(), Some(NtStatus::USER_SESSION_DELETED));
    fixture.shutdown().await;
}

/// Nothing is sent in a session once its logoff is: the other sessions of the connection go on.
#[tokio::test]
async fn nothing_goes_after_the_logoff() {
    let fixture = Fixture::start().await;
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let tree = fixture.tree(config).await;
    let options = OpenOptions::new().read(true).write(true).create(true);
    let held = tree.open("held.txt", &options).await.unwrap();
    let ending = tree
        .session()
        .client()
        .authenticate(&credentials(), &NoNetwork)
        .await
        .unwrap();
    let other = ending.tree_connect(SHARE).await.unwrap();
    let dropped = other.open("held.txt", &options).await.unwrap();
    let file = other.open("held.txt", &options).await.unwrap();
    let directory = other.open("", &OpenOptions::new().read(true)).await.unwrap();
    let filter = ironsmb_async::pdu::CompletionFilter::ATTRIBUTES;
    let mut watching = Box::pin(directory.change_notify(filter, false));
    let moment = std::time::Duration::from_millis(100);
    assert!(tokio::time::timeout(moment, &mut watching).await.is_err());
    ending.logoff().await.unwrap();
    drop(watching);
    drop(dropped);
    let error = file.read_at(0, 1).await.unwrap_err();
    assert_eq!(error.status(), Some(NtStatus::USER_SESSION_DELETED));
    drop(file);
    tokio::time::sleep(moment).await;
    held.write_at(0, b"still here").await.unwrap();
    fixture.shutdown().await;
}

/// As with the Tokio client: a name in a listing cannot lead out of its directory.
#[tokio::test]
async fn listed_names_have_no_separators() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    std::fs::write(fixture.dir.path().join("..#up.txt"), [1]).unwrap();
    let (stream, altering) = forger::altering_relay(fixture.connect(), forger::separators_in_names);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", config)
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    assert_eq!(tree.list_directory("").await.unwrap()[0].file_name, "..#up.txt");
    altering.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = tree.list_directory("").await.unwrap_err();
    assert!(error.to_string().contains("separator"), "{error}");
}

/// As with the Tokio client: what is deleted or renamed is the link itself, not what it leads to.
#[tokio::test]
async fn links_are_not_followed_to_delete_them() {
    let fixture = Fixture::start().await;
    let (stream, opens) = forger::create_options_relay(fixture.connect());
    let (client, driver) = Client::connect(common::ws::Compat(stream), "localhost", ClientConfig::default())
        .await
        .unwrap();
    tokio::spawn(driver);
    let session = client.authenticate(&credentials(), &NoNetwork).await.unwrap();
    let tree = session.tree_connect(SHARE).await.unwrap();
    tree.create_directory("dir").await.unwrap();
    tree.write_file("a.txt", b"a").await.unwrap();
    opens.lock().unwrap().clear();
    tree.rename("a.txt", "b.txt", false).await.unwrap();
    tree.remove_file("b.txt").await.unwrap();
    tree.remove_directory("dir").await.unwrap();
    let opens = opens.lock().unwrap().clone();
    // FILE_OPEN_REPARSE_POINT.
    assert_eq!(opens.iter().filter(|options| *options & 0x0020_0000 != 0).count(), 3);
    assert_eq!(opens.len(), 3);
}
