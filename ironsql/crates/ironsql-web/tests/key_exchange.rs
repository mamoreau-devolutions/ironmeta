//! The browser's TLS provider against rustls servers with aws-lc-rs, natively: the group each handshake negotiated.

#![cfg(not(target_arch = "wasm32"))]
#![expect(clippy::unwrap_used, reason = "tests")]

#[path = "../../ironsql-proxy/tests/common/mod.rs"]
mod common;

use std::sync::Arc;

use common::{Delivery, ServerHello, Tap, X25519, X25519_MLKEM768};
use ironsql_async::{
    Client, Config, ConnectOptions, Credentials, EncryptionMode, NegotiatedEncryption, PreloginFramed, RustlsConnector,
    TlsConnector as _, TlsOptions,
};
use ironsql_server::{Handler, Query, Reply, Server, ServerConfig, ServerTlsConfig, Session};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::{HandshakeKind, NamedGroup};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

#[derive(Clone)]
struct Echo;

impl Handler for Echo {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        vec![Reply::scalar("sql", query.sql)]
    }
}

/// The project's server: post-quantum in TDS 8.0, TLS 1.2 in TDS 7.x, and the session works in both. A client
/// with only the X25519 of `rustls-rustcrypto` gets it.
#[tokio::test]
async fn with_the_test_server() {
    let (certificate, key) = common::certificate();
    let config = ServerConfig {
        tls: Some(ServerTlsConfig::new(vec![certificate], key).unwrap()),
        ..ServerConfig::default()
    };
    let server = Server::bind("127.0.0.1:0", config, Echo)
        .await
        .unwrap()
        .spawn()
        .unwrap();
    let tap = Tap::new(server.local_addr(), Delivery::AsSent).await;

    let strict = (EncryptionMode::Strict, NegotiatedEncryption::Strict);
    let full = (EncryptionMode::On, NegotiatedEncryption::Full);
    let login_only = (EncryptionMode::Off, NegotiatedEncryption::LoginOnly);
    let web = ironsql_web::tls_provider;
    let mut classical = rustls_rustcrypto::provider();
    classical.kx_groups.retain(|group| group.name() == NamedGroup::X25519);
    for (provider, (mode, encryption), hello) in [
        (web(), strict, ServerHello::Tls13(X25519_MLKEM768)),
        (web(), full, ServerHello::Tls12),
        (web(), login_only, ServerHello::Tls12),
        (classical, strict, ServerHello::Tls13(X25519)),
    ] {
        let mut config = Config::new();
        config.set_server("localhost").unwrap();
        config.credentials = Credentials::SqlServer {
            username: String::from("sa"),
            password: String::from("Passw0rd"),
        };
        config.encryption = mode;
        config.trust_server_certificate = true;
        if mode == EncryptionMode::Strict {
            // It ignores `trust_server_certificate`.
            let pin = ironsql_async::connector::certificate::sha256(&common::certificate().0);
            config.server_certificate_sha256 = Some(pin);
        }
        let tls = RustlsConnector::new(Arc::new(provider));
        let options = ConnectOptions {
            tls: Some(&tls),
            ..ConnectOptions::default()
        };
        let stream = TcpStream::connect(tap.address).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let mut client = Client::connect(stream.compat(), config, options).await.unwrap();
        assert_eq!(client.connection_info().encryption, encryption);
        if mode == EncryptionMode::Strict && hello == ServerHello::Tls13(X25519_MLKEM768) {
            assert!(tap.client_hello_len() > 1_216, "{}", tap.client_hello_len());
        }
        let row = client.simple_query("SELECT 1").await.unwrap().into_row().unwrap();
        assert_eq!(row.get::<String>(0).unwrap(), "SELECT 1");
        client.close().await.unwrap();
        assert_eq!(tap.take_server_hello(), hello, "{mode:?}");
    }
}

/// Servers without the hybrid: X25519 comes from the same first flight, P-256 takes a second round trip, and TLS 1.2
/// works too.
#[tokio::test]
async fn with_classical_servers() {
    let (certificate, key) = common::certificate();
    let tls12 = &rustls::version::TLS12;
    let tls13 = &rustls::version::TLS13;
    for (offered, version, group, kind) in [
        (kx_group::X25519, tls13, NamedGroup::X25519, HandshakeKind::Full),
        (
            kx_group::SECP256R1,
            tls13,
            NamedGroup::secp256r1,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
        (kx_group::X25519, tls12, NamedGroup::X25519, HandshakeKind::Full),
    ] {
        let mut provider = default_provider();
        provider.kx_groups = vec![offered];
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone().into()], key.clone().try_into().unwrap())
            .unwrap();
        let acceptor = futures_rustls::TlsAcceptor::from(Arc::new(config));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let connector = RustlsConnector::new(Arc::new(ironsql_web::tls_provider()));
        let options = TlsOptions {
            server_name: String::from("localhost"),
            ca_certificate: Some(certificate.clone()),
            ..TlsOptions::default()
        };
        let connect = connector.connect(PreloginFramed::new(Box::new(client.compat()), false), &options);
        let (client, server) = tokio::join!(connect, acceptor.accept(server.compat()));
        let _client = client.unwrap();
        let server = server.unwrap();
        let connection = server.get_ref().1;
        assert_eq!(connection.protocol_version(), Some(version.version));
        assert_eq!(connection.negotiated_key_exchange_group().unwrap().name(), group);
        assert_eq!(connection.handshake_kind(), Some(kind));
    }
}
