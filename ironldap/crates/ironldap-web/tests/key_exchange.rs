//! The browser's TLS provider against rustls servers with aws-lc-rs, natively: the group each handshake negotiated.

#![cfg(not(target_arch = "wasm32"))]
#![expect(clippy::unwrap_used, reason = "test code")]

#[path = "../../ironldap-async/tests/common/server.rs"]
mod server;

use std::sync::Arc;

use ironldap_async::Client;
use ironldap_async::pdu::{Filter, SearchRequest, SearchScope};
use ironldap_async::tls::{self, TlsOptions, TlsStream};
use ironldap_server::{Server, ServerConfig};
use ironldap_web::tls_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{HandshakeKind, NamedGroup, ProtocolVersion};
use server::{ADMIN, BASE, PASSWORD, USERS};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt as _};

async fn connect(port: u16) -> Compat<TcpStream> {
    TcpStream::connect(("127.0.0.1", port)).await.unwrap().compat()
}

fn group<S>(stream: &TlsStream<S>) -> NamedGroup {
    stream.get_ref().1.negotiated_key_exchange_group().unwrap().name()
}

/// The project's server, over LDAPS and StartTLS: post-quantum, and the session works.
#[tokio::test]
async fn post_quantum_with_the_test_server() {
    let (ca, chain, key) = server::certificates();
    let ldap = Server::new(server::directory(), ServerConfig::default())
        .with_tls(chain, key, None)
        .unwrap();
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ldaps = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ports = (plain.local_addr().unwrap().port(), ldaps.local_addr().unwrap().port());
    let other = ldap.clone();
    tokio::spawn(async move { ldap.listen(plain).await });
    tokio::spawn(async move { other.listen_ldaps(ldaps).await });

    let options = TlsOptions::new(Arc::new(tls_provider())).with_roots(&ca).unwrap();
    let start_tls = Client::new(connect(ports.0).await)
        .start_tls("localhost", &options)
        .await
        .unwrap();
    let ldaps = Client::new(
        tls::connect(connect(ports.1).await, "localhost", &options)
            .await
            .unwrap(),
    );
    for mut client in [start_tls, ldaps] {
        assert_eq!(group(&client.get_ref()), NamedGroup::X25519MLKEM768);
        client.simple_bind(ADMIN, PASSWORD).await.unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        let users = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
        assert_eq!(client.search(users, Vec::new()).await.unwrap().entries.len(), USERS);
        client.unbind().await.unwrap();
    }
}

/// Servers without the hybrid: X25519 comes from the same first flight, P-256 takes a second round trip, and TLS 1.2
/// works too.
#[tokio::test]
async fn classical_servers() {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

    let (ca, chain, key) = server::certificates();
    let chain: Vec<_> = chain.into_iter().map(CertificateDer::from).collect();
    let tls12 = &rustls::version::TLS12;
    let tls13 = &rustls::version::TLS13;
    for (offered, version, expected, kind) in [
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
            .with_single_cert(
                chain.clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())),
            )
            .unwrap();
        let acceptor = futures_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = async {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream.compat()).await.unwrap()
        };
        let options = TlsOptions::new(Arc::new(tls_provider())).with_roots(&ca).unwrap();
        let connect = async { tls::connect(connect(port).await, "localhost", &options).await.unwrap() };
        let (_server, client) = tokio::join!(accept, connect);
        assert_eq!(group(&client), expected);
        let connection = client.get_ref().1;
        assert_eq!(connection.handshake_kind(), Some(kind));
        let expected_version = if core::ptr::eq(version, tls12) {
            ProtocolVersion::TLSv1_2
        } else {
            ProtocolVersion::TLSv1_3
        };
        assert_eq!(connection.protocol_version(), Some(expected_version));
    }
}
