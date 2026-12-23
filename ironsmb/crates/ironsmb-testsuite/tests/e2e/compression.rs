//! SMB 3.1.1 compression ([MS-SMB2] 2.2.42, 3.1.4.4, 3.1.5.3): negotiation, compressed WRITE requests and READ
//! responses with every algorithm, chained and unchained, under encryption, and seen on the wire.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironsmb_server::ServerConfig;
use ironsmb_tokio::pdu::Dialect;
use ironsmb_tokio::pdu::compression::{CompressionAlgorithm, CompressionContext};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, Tree};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::common::{Fixture, PATIENCE, SHARE, credentials, pattern};

/// Frames that crossed a [`sniffing_client`] relay, by direction.
#[derive(Default)]
struct Wire {
    compressed_requests: AtomicUsize,
    compressed_responses: AtomicUsize,
    request_bytes: AtomicUsize,
    response_bytes: AtomicUsize,
}

/// Copies transport frames from `from` to `to`, counting them.
async fn relay(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    compressed: impl Fn(),
    bytes: impl Fn(usize),
) {
    loop {
        let mut header = [0u8; 4];
        if from.read_exact(&mut header).await.is_err() {
            return;
        }
        let len = usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let mut payload = vec![0u8; len];
        if from.read_exact(&mut payload).await.is_err() {
            return;
        }
        if payload.starts_with(&[0xFC, b'S', b'M', b'B']) {
            compressed();
        }
        bytes(len);
        if to.write_all(&header).await.is_err() || to.write_all(&payload).await.is_err() {
            return;
        }
    }
}

/// A client of the test server whose frames go through a relay that looks at them.
async fn sniffing_client(fixture: &Fixture, config: ClientConfig) -> (Client, Arc<Wire>) {
    sniffing_client_to(fixture.connect(), "localhost", config).await
}

async fn sniffing_client_to(
    server: impl AsyncRead + AsyncWrite + Send + 'static,
    server_name: &str,
    config: ClientConfig,
) -> (Client, Arc<Wire>) {
    let (client_end, relay_end) = tokio::io::duplex(1 << 20);
    let wire = Arc::new(Wire::default());
    let (server_read, server_write) = tokio::io::split(server);
    let (relay_read, relay_write) = tokio::io::split(relay_end);
    let up = Arc::clone(&wire);
    tokio::spawn(relay(
        relay_read,
        server_write,
        move || {
            up.compressed_requests.fetch_add(1, Ordering::Relaxed);
        },
        {
            let up = Arc::clone(&wire);
            move |n| {
                up.request_bytes.fetch_add(n, Ordering::Relaxed);
            }
        },
    ));
    let down = Arc::clone(&wire);
    tokio::spawn(relay(
        server_read,
        relay_write,
        move || {
            down.compressed_responses.fetch_add(1, Ordering::Relaxed);
        },
        {
            let down = Arc::clone(&wire);
            move |n| {
                down.response_bytes.fetch_add(n, Ordering::Relaxed);
            }
        },
    ));
    let client = Client::connect_stream(client_end, server_name, config)
        .await
        .expect("connect");
    client.set_request_timeout(Some(PATIENCE));
    (client, wire)
}

async fn tree_of(client: &Client) -> Tree {
    client
        .authenticate(&credentials())
        .await
        .expect("authenticate")
        .tree_connect(SHARE)
        .await
        .expect("tree connect")
}

/// Text-like data that compresses well, with runs that Pattern_V1 picks up.
fn compressible(len: usize) -> Vec<u8> {
    let words = b"the server compresses what the client asks for, and the client what the share wants. ";
    let mut data: Vec<u8> = words.iter().copied().cycle().take(len / 2).collect();
    data.extend(std::iter::repeat_n(0u8, len - data.len()));
    data
}

async fn compressing_share() -> Fixture {
    Fixture::with_config(|mut config: ServerConfig| {
        for share in &mut config.shares {
            share.compress_data = true;
        }
        config
    })
    .await
}

#[tokio::test]
async fn shares_that_ask_for_it_compress_reads_and_writes() {
    let fixture = compressing_share().await;
    let (client, wire) = sniffing_client(&fixture, crate::common::patient(ClientConfig::default())).await;
    let info = client.connection_info();
    assert_eq!(info.dialect, Dialect::SMB_3_1_1);
    let negotiated = info.compression.clone().expect("compression negotiated");
    assert!(negotiated.chained);
    assert_eq!(negotiated.algorithms, CompressionAlgorithm::SUPPORTED);
    let tree = tree_of(&client).await;
    assert!(tree.compresses_data());

    let data = compressible(3 * 1024 * 1024);
    tree.write_file("big.txt", &data).await.expect("write");
    assert_eq!(tree.read_file("big.txt").await.expect("read"), data);
    assert_eq!(std::fs::read(fixture.path("big.txt")).expect("on disk"), data);

    let requests = wire.compressed_requests.load(Ordering::Relaxed);
    let responses = wire.compressed_responses.load(Ordering::Relaxed);
    assert!(requests >= 1, "compressed WRITE requests: {requests}");
    assert!(responses >= 1, "compressed READ responses: {responses}");
    // Both ways, the data took far less room than it does on disk.
    assert!(wire.request_bytes.load(Ordering::Relaxed) < data.len() / 4);
    assert!(wire.response_bytes.load(Ordering::Relaxed) < data.len() / 4);

    // Data that does not compress goes as is.
    let noise = pattern(1 << 20, 5);
    tree.write_file("noise.bin", &noise).await.expect("write");
    assert_eq!(tree.read_file("noise.bin").await.expect("read"), noise);
}

#[tokio::test]
async fn every_algorithm_chained_and_unchained() {
    for chained in [true, false] {
        for algorithm in [
            CompressionAlgorithm::LZ77,
            CompressionAlgorithm::LZ77_HUFFMAN,
            CompressionAlgorithm::LZNT1,
            CompressionAlgorithm::LZ4,
        ] {
            let fixture = Fixture::with_config(|mut config: ServerConfig| {
                config.compression = Some(CompressionContext {
                    algorithms: CompressionAlgorithm::SUPPORTED.to_vec(),
                    chained,
                });
                config
            })
            .await;
            let config = ClientConfig {
                compression: vec![algorithm, CompressionAlgorithm::PATTERN_V1],
                compress_data: true,
                ..crate::common::patient(ClientConfig::default())
            };
            let (client, wire) = sniffing_client(&fixture, config).await;
            let negotiated = client.connection_info().compression.clone().expect("negotiated");
            assert_eq!(negotiated.chained, chained);
            assert_eq!(negotiated.algorithms[0], algorithm);
            let tree = tree_of(&client).await;
            assert!(tree.compresses_data(), "the client asked for it");
            let data = compressible(300_000);
            tree.write_file("file.txt", &data).await.expect("write");
            assert_eq!(
                tree.read_file("file.txt").await.expect("read"),
                data,
                "{} chained={chained}",
                algorithm.name()
            );
            assert!(
                wire.compressed_requests.load(Ordering::Relaxed) > 0,
                "{}",
                algorithm.name()
            );
            assert!(
                wire.compressed_responses.load(Ordering::Relaxed) > 0,
                "{}",
                algorithm.name()
            );
        }
    }
}

#[tokio::test]
async fn pattern_v1_alone_compresses_runs_when_chained() {
    let fixture = compressing_share().await;
    let config = ClientConfig {
        compression: vec![CompressionAlgorithm::PATTERN_V1],
        ..crate::common::patient(ClientConfig::default())
    };
    let (client, wire) = sniffing_client(&fixture, config).await;
    let tree = tree_of(&client).await;
    let zeros = vec![0u8; 1 << 20];
    tree.write_file("zeros.bin", &zeros).await.expect("write");
    assert_eq!(tree.read_file("zeros.bin").await.expect("read"), zeros);
    assert!(wire.compressed_requests.load(Ordering::Relaxed) > 0);
    assert!(wire.request_bytes.load(Ordering::Relaxed) < 10_000);
}

#[tokio::test]
async fn compression_inside_encryption() {
    let fixture = compressing_share().await;
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..crate::common::patient(ClientConfig::default())
    };
    let (client, wire) = sniffing_client(&fixture, config).await;
    let tree = tree_of(&client).await;
    assert!(tree.session().is_encrypted());
    let data = compressible(2 * 1024 * 1024);
    tree.write_file("secret.txt", &data).await.expect("write");
    assert_eq!(tree.read_file("secret.txt").await.expect("read"), data);
    // Compressed, then encrypted: the relay sees only TRANSFORM headers, and few bytes.
    assert_eq!(wire.compressed_requests.load(Ordering::Relaxed), 0);
    assert!(wire.request_bytes.load(Ordering::Relaxed) < data.len() / 4);
    assert!(wire.response_bytes.load(Ordering::Relaxed) < data.len() / 4);
}

#[tokio::test]
async fn no_compression_unless_both_sides_want_it() {
    // The client offers none.
    let fixture = compressing_share().await;
    let config = ClientConfig {
        compression: Vec::new(),
        ..crate::common::patient(ClientConfig::default())
    };
    let (client, wire) = sniffing_client(&fixture, config).await;
    assert!(client.connection_info().compression.is_none());
    let tree = tree_of(&client).await;
    assert!(!tree.compresses_data());
    let data = compressible(500_000);
    tree.write_file("plain.txt", &data).await.expect("write");
    assert_eq!(tree.read_file("plain.txt").await.expect("read"), data);
    assert_eq!(wire.compressed_requests.load(Ordering::Relaxed), 0);
    assert_eq!(wire.compressed_responses.load(Ordering::Relaxed), 0);

    // The server supports none.
    let fixture = Fixture::with_config(|mut config: ServerConfig| {
        config.compression = None;
        config
    })
    .await;
    let config = ClientConfig {
        compress_data: true,
        ..crate::common::patient(ClientConfig::default())
    };
    let (client, wire) = sniffing_client(&fixture, config).await;
    assert!(client.connection_info().compression.is_none());
    let tree = tree_of(&client).await;
    assert!(!tree.compresses_data());
    tree.write_file("plain.txt", &data).await.expect("write");
    assert_eq!(tree.read_file("plain.txt").await.expect("read"), data);
    assert_eq!(wire.compressed_requests.load(Ordering::Relaxed), 0);

    // Before 3.1.1 there is no compression.
    let fixture = compressing_share().await;
    let config =
        crate::common::patient(ClientConfig::default()).with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_3_0_2);
    let (client, _) = sniffing_client(&fixture, config).await;
    assert!(client.connection_info().compression.is_none());
    assert!(!tree_of(&client).await.compresses_data());
}

/// Against a real server (see `remote.rs`): Windows Server 2022 and later negotiate compression (2025 adds LZ4);
/// the algorithms a server does not negotiate are skipped.
/// Each LZ algorithm compresses our WRITE requests, which the server must decompress, and the server compresses
/// the READ responses we ask for, which we must decompress.
#[tokio::test]
async fn remote_compression() {
    let Some(target) = crate::remote::target() else { return };
    for algorithm in [
        CompressionAlgorithm::LZ77,
        CompressionAlgorithm::LZ77_HUFFMAN,
        CompressionAlgorithm::LZNT1,
        CompressionAlgorithm::LZ4,
    ] {
        let config = ClientConfig {
            compression: vec![algorithm, CompressionAlgorithm::PATTERN_V1],
            compress_data: true,
            ..crate::common::patient(ClientConfig::default())
        };
        let (client, wire) = sniffing_client_to(
            TcpStream::connect(target.address.as_str()).await.expect("connect"),
            &target.host,
            config,
        )
        .await;
        // Servers without it are fine: Samba has no SMB2 compression, Windows Server 2022 no LZ4.
        let Some(negotiated) = client.connection_info().compression.clone() else {
            continue;
        };
        if negotiated.algorithms.first() != Some(&algorithm) {
            continue;
        }
        let tree = client
            .authenticate(&crate::common::credentials_for(&target.user, &target.password))
            .await
            .expect("authenticate")
            .tree_connect(&target.share)
            .await
            .expect("tree connect");
        assert!(tree.compresses_data());
        let dir = crate::remote::unique_dir("compression");
        tree.create_directory(&dir).await.expect("mkdir");
        let file = format!("{dir}/compressed.txt");
        let data = compressible(2 * 1024 * 1024 + 5);
        tree.write_file(&file, &data).await.expect("write");
        assert_eq!(tree.metadata(&file).await.expect("stat").len(), data.len() as u64);
        let back = tree.read_file(&file).await.expect("read");
        assert!(back == data, "{}: the data read back differs", algorithm.name());
        let noise = pattern(300_000, 2);
        tree.write_file(&file, &noise).await.expect("write noise");
        assert!(tree.read_file(&file).await.expect("read noise") == noise);
        tree.remove_file(&file).await.expect("rm");
        tree.remove_directory(&dir).await.expect("rmdir");
        let requests = wire.compressed_requests.load(Ordering::Relaxed);
        let responses = wire.compressed_responses.load(Ordering::Relaxed);
        assert!(requests > 0, "{}: no compressed request", algorithm.name());
        assert!(responses > 0, "{}: no compressed response", algorithm.name());
    }

    // Compressed, then encrypted: the relay sees TRANSFORM headers, carrying far fewer bytes than the data.
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        compress_data: true,
        ..crate::common::patient(ClientConfig::default())
    };
    let (client, wire) = sniffing_client_to(
        TcpStream::connect(target.address.as_str()).await.expect("connect"),
        &target.host,
        config,
    )
    .await;
    let tree = client
        .authenticate(&crate::common::credentials_for(&target.user, &target.password))
        .await
        .expect("authenticate")
        .tree_connect(&target.share)
        .await
        .expect("tree connect");
    assert!(tree.is_encrypted());
    if !tree.compresses_data() {
        // A server without compression (Samba): nothing more to see here.
        return;
    }
    let dir = crate::remote::unique_dir("compression-encrypted");
    tree.create_directory(&dir).await.expect("mkdir");
    let file = format!("{dir}/compressed.txt");
    let data = compressible(4 * 1024 * 1024);
    let before = (
        wire.request_bytes.load(Ordering::Relaxed),
        wire.response_bytes.load(Ordering::Relaxed),
    );
    tree.write_file(&file, &data).await.expect("write");
    assert!(tree.read_file(&file).await.expect("read") == data);
    let sent = wire.request_bytes.load(Ordering::Relaxed) - before.0;
    let received = wire.response_bytes.load(Ordering::Relaxed) - before.1;
    tree.remove_file(&file).await.expect("rm");
    tree.remove_directory(&dir).await.expect("rmdir");
    assert!(sent < data.len() / 4, "sent {sent} bytes");
    assert!(received < data.len() / 4, "received {received} bytes");
}
