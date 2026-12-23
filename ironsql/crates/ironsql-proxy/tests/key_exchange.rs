//! The TLS key exchange each connection really negotiates, read from the ServerHello on the wire: post-quantum
//! (`X25519MLKEM768`) in TDS 8.0 between the clients, the server and both sides of the terminating proxy, X25519 with a
//! peer that has no better. Also the ClientHello, too long for one TCP segment, arriving in pieces.

#![expect(clippy::unwrap_used, reason = "tests")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::net::{self, MemoryListener, MemoryServer};
use common::{Delivery, ServerHello, Tap, X25519, X25519_MLKEM768};
use ironsql_proxy::{ForwardAll, LoginDecision, LoginRequest, RelayOptions, TerminateConfig};
use ironsql_server::{Handler, Query, Reply, ServerConfig, ServerTlsConfig, Session};
use ironsql_tokio::{Client, Config, Credentials, EncryptionMode};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use tokio_util::compat::TokioAsyncReadCompatExt as _;

const POST_QUANTUM: ServerHello = ServerHello::Tls13(X25519_MLKEM768);
const CLASSICAL: ServerHello = ServerHello::Tls13(X25519);

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        vec![Reply::scalar("sql", query.sql)]
    }
}

fn server() -> MemoryServer {
    let (certificate, key) = common::certificate();
    let config = ServerConfig {
        tls: Some(ServerTlsConfig::new(vec![certificate], key).unwrap()),
        ..ServerConfig::default()
    };
    MemoryServer::start(config, Echo)
}

fn config(address: SocketAddr, encryption: EncryptionMode) -> Config {
    let mut config = Config::new();
    config.set_server(&format!("127.0.0.1,{}", address.port())).unwrap();
    config.credentials = Credentials::SqlServer {
        username: String::from("sa"),
        password: String::from("Passw0rd"),
    };
    config.encryption = encryption;
    // Sent in the ClientHello, as with a real server (an IP address is not).
    config.host_name_in_certificate = Some(String::from("sql.example.com"));
    config.trust_server_certificate = true;
    if encryption == EncryptionMode::Strict {
        // It ignores `trust_server_certificate`.
        config.server_certificate_sha256 =
            Some(ironsql_tokio::connector::certificate::sha256(&common::certificate().0));
    }
    config.connect_retry_count = 0;
    config
}

/// As [`Client::connect`], in memory.
async fn connect(config: Config) -> ironsql_tokio::Result<Client> {
    Client::connect_over(net::connect(config.port.unwrap())?, config).await
}

/// As [`ironsql_proxy::terminate`], in memory.
async fn terminate<S, A, F>(
    client: S,
    config: &TerminateConfig,
    authenticator: A,
    filter: F,
) -> Result<F, ironsql_proxy::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    A: ironsql_proxy::Authenticator,
    F: ironsql_proxy::MessageFilter,
{
    let upstream = net::connect(config.upstream.port.unwrap())?;
    ironsql_proxy::terminate_streams(client, upstream, config, authenticator, filter).await
}

/// A login and a query with `ironsql-tokio`.
async fn tokio_client(address: SocketAddr, encryption: EncryptionMode) {
    let mut client = connect(config(address, encryption)).await.unwrap();
    let row = client
        .query("SELECT 1", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "SELECT 1");
    client.close().await.unwrap();
}

/// A login and a query with `ironsql-async`, its TLS on `provider`.
async fn async_client(address: SocketAddr, encryption: EncryptionMode, provider: CryptoProvider) {
    let tls = ironsql_async::RustlsConnector::new(Arc::new(provider));
    let options = ironsql_async::ConnectOptions {
        tls: Some(&tls),
        ..ironsql_async::ConnectOptions::default()
    };
    let stream = net::connect(address.port()).unwrap();
    let mut client = ironsql_async::Client::connect(stream.compat(), config(address, encryption), options)
        .await
        .unwrap();
    let row = client.simple_query("SELECT 1").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "SELECT 1");
    client.close().await.unwrap();
}

/// A provider with one classical group.
fn classical_provider(group: &'static dyn SupportedKxGroup) -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![group],
        ..default_provider()
    }
}

fn accept_all(_: &LoginRequest) -> LoginDecision {
    LoginDecision::Accept
}

/// A terminating proxy in front of `upstream`, speaking TDS 8.0 to it.
fn terminating_proxy(upstream: SocketAddr) -> SocketAddr {
    let (certificate, key) = common::certificate();
    let config = TerminateConfig::new(config(upstream, EncryptionMode::Strict))
        .with_tls(ServerTlsConfig::new(vec![certificate], key).unwrap());
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let config = config.clone();
            tokio::spawn(async move { terminate(client, &config, accept_all, ForwardAll).await });
        }
    });
    address
}

/// A TDS 8.0 server whose TLS has only `group`: this TLS in front of `server`, logged in to on each client's behalf.
fn classical_server(server: SocketAddr, group: &'static dyn SupportedKxGroup) -> SocketAddr {
    let (certificate, key) = common::certificate();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(classical_provider(group)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.into()], key.try_into().unwrap())
        .unwrap();
    tls.alpn_protocols = vec![b"tds/8.0".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let mut config = TerminateConfig::new(config(server, EncryptionMode::NotSupported));
    config.client_transport_is_tls = true;
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (acceptor, config) = (acceptor.clone(), config.clone());
            tokio::spawn(async move {
                let client = acceptor.accept(client).await.unwrap();
                terminate(client, &config, accept_all, ForwardAll).await
            });
        }
    });
    address
}

/// The test server, its ClientHello whole and in pieces.
#[tokio::test]
async fn post_quantum_in_tds8_only() {
    let server = server();
    for delivery in [Delivery::AsSent, Delivery::Pieces] {
        let tap = Tap::new(server.address(), delivery);
        tokio_client(tap.address, EncryptionMode::Strict).await;
        // More than the 1,460 bytes of an Ethernet TCP segment.
        assert!(tap.client_hello_len() > 1_460, "{}", tap.client_hello_len());
        assert_eq!(tap.take_server_hello(), POST_QUANTUM, "{delivery:?}");
        async_client(tap.address, EncryptionMode::Strict, default_provider()).await;
        assert_eq!(tap.take_server_hello(), POST_QUANTUM, "{delivery:?}");

        // TDS 7.x stays on TLS 1.2, which has no post-quantum key exchange.
        tokio_client(tap.address, EncryptionMode::On).await;
        assert_eq!(tap.take_server_hello(), ServerHello::Tls12, "{delivery:?}");
        async_client(tap.address, EncryptionMode::On, default_provider()).await;
        assert_eq!(tap.take_server_hello(), ServerHello::Tls12, "{delivery:?}");
    }
}

/// Both sides of the terminating proxy, the client's ClientHello whole and in pieces.
#[tokio::test]
async fn post_quantum_on_both_sides_of_the_proxy() {
    let server = server();
    let upstream = Tap::new(server.address(), Delivery::AsSent);
    let proxy = terminating_proxy(upstream.address);
    for delivery in [Delivery::AsSent, Delivery::Pieces] {
        let client = Tap::new(proxy, delivery);
        tokio_client(client.address, EncryptionMode::Strict).await;
        assert_eq!(client.take_server_hello(), POST_QUANTUM, "{delivery:?}");
        assert_eq!(upstream.take_server_hello(), POST_QUANTUM, "{delivery:?}");
        async_client(client.address, EncryptionMode::Strict, default_provider()).await;
        assert_eq!(client.take_server_hello(), POST_QUANTUM, "{delivery:?}");
        assert_eq!(upstream.take_server_hello(), POST_QUANTUM, "{delivery:?}");
    }
}

/// Through the relay, which recognizes TDS 8.0 from the first byte and passes the handshake on.
#[tokio::test]
async fn post_quantum_through_the_relay() {
    let server = server();
    let upstream = server.address();
    let mut listener = MemoryListener::bind();
    let relay = listener.address();
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            tokio::spawn(async move {
                let options = RelayOptions::default();
                ironsql_proxy::relay_streams(client, net::connect(upstream.port()).unwrap(), options, ForwardAll).await
            });
        }
    });
    for delivery in [Delivery::AsSent, Delivery::Pieces] {
        let tap = Tap::new(relay, delivery);
        tokio_client(tap.address, EncryptionMode::Strict).await;
        assert_eq!(tap.take_server_hello(), POST_QUANTUM, "{delivery:?}");
        async_client(tap.address, EncryptionMode::Strict, default_provider()).await;
        assert_eq!(tap.take_server_hello(), POST_QUANTUM, "{delivery:?}");
    }
}

/// A server with X25519 only takes it from the first flight of ironsql-tokio, which the terminating proxy uses too: no
/// HelloRetryRequest. Servers with only P-256 or P-384 get it after one.
#[tokio::test]
async fn falls_back_with_a_classical_server() {
    let server = server();
    let x25519 = classical_server(server.address(), kx_group::X25519);
    let tap = Tap::new(x25519, Delivery::AsSent);
    tokio_client(tap.address, EncryptionMode::Strict).await;
    assert_eq!(tap.take_server_hello(), CLASSICAL);
    // ironsql-async sends what its caller's provider prefers: rustls's own order has P-384 before X25519.
    async_client(tap.address, EncryptionMode::Strict, default_provider()).await;
    assert_eq!(tap.take_server_hello(), ServerHello::Tls13Retried(X25519));

    // As the server of the terminating proxy: each side has its own key exchange.
    let client = Tap::new(terminating_proxy(tap.address), Delivery::AsSent);
    tokio_client(client.address, EncryptionMode::Strict).await;
    assert_eq!(client.take_server_hello(), POST_QUANTUM);
    assert_eq!(tap.take_server_hello(), CLASSICAL);

    for (group, number) in [(kx_group::SECP256R1, 0x0017), (kx_group::SECP384R1, 0x0018)] {
        let tap = Tap::new(classical_server(server.address(), group), Delivery::AsSent);
        tokio_client(tap.address, EncryptionMode::Strict).await;
        assert_eq!(tap.take_server_hello(), ServerHello::Tls13Retried(number));
    }
}

/// A client with X25519 only, with the server and the terminating proxy.
#[tokio::test]
async fn falls_back_with_a_classical_client() {
    let server = server();
    let upstream = Tap::new(server.address(), Delivery::AsSent);
    async_client(
        upstream.address,
        EncryptionMode::Strict,
        classical_provider(kx_group::X25519),
    )
    .await;
    assert_eq!(upstream.take_server_hello(), CLASSICAL);

    let client = Tap::new(terminating_proxy(upstream.address), Delivery::AsSent);
    async_client(
        client.address,
        EncryptionMode::Strict,
        classical_provider(kx_group::X25519),
    )
    .await;
    assert_eq!(client.take_server_hello(), CLASSICAL);
    assert_eq!(upstream.take_server_hello(), POST_QUANTUM);
}
