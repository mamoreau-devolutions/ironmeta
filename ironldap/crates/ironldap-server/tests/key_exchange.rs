//! The TLS key exchange that is really negotiated, read from the ServerHello on the wire: post-quantum
//! (`X25519MLKEM768`) on LDAPS and StartTLS, and on both sides of the proxy.

#![expect(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

mod common;
#[path = "../../ironldap-async/tests/common/server.rs"]
mod server;

use std::sync::{Arc, Mutex};

use ironldap_connector::acceptor::ChannelBindingCheck;
use ironldap_connector::{Credentials, Direction, SspiPackage, Verdict};
use ironldap_server::{Server, ServerConfig};
use ironldap_tokio::proxy::{self, ProxyConfig};
use ironldap_tokio::{Auth, ClientConfig, TlsMode, server_tls_config};
use server::{ADMIN, PASSWORD, certificates, directory};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const X25519_MLKEM768: u16 = 0x11EC;
/// A ciphertext and an X25519 public key.
const SERVER_SHARE_LEN: usize = 1088 + 32;

/// The bytes a server sent.
type Sent = Arc<Mutex<Vec<u8>>>;

/// Forwards one connection at a time to `target`, keeping what the target sends.
async fn tap(target: u16) -> (u16, Sent) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sent = Sent::default();
    let shared = Arc::clone(&sent);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                let server = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
                let mut buffer = vec![0; 16 * 1024];
                while let Ok(len @ 1..) = from_server.read(&mut buffer).await {
                    shared.lock().unwrap().extend_from_slice(&buffer[..len]);
                    if to_client.write_all(&buffer[..len]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, sent)
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

/// The group and the length of the key share of the first ServerHello ([RFC 8446] 4.1.3 and 4.2.8), which may follow
/// a StartTLS response. A HelloRetryRequest, a second round trip, has a group and no share: it fails here.
///
/// [RFC 8446]: https://www.rfc-editor.org/rfc/rfc8446
fn key_share(sent: &Sent) -> (u16, usize) {
    let sent = sent.lock().unwrap();
    let start = sent
        .windows(11)
        .position(|w| w[..3] == [22, 3, 3] && w[5] == 2 && w[9..] == [3, 3])
        .expect("a ServerHello");
    // The record header (5), the handshake header (4), the version (2), the random (32).
    let session_id = start + 5 + 4 + 2 + 32;
    // The cipher suite (2) and the compression method (1).
    let extensions = session_id + 1 + usize::from(sent[session_id]) + 3;
    let end = extensions + 2 + u16_at(&sent, extensions);
    let mut at = extensions + 2;
    while at < end {
        let len = u16_at(&sent, at + 2);
        if u16_at(&sent, at) == 51 {
            assert!(len > 4, "a HelloRetryRequest");
            return (u16::try_from(u16_at(&sent, at + 4)).unwrap(), u16_at(&sent, at + 6));
        }
        at += 4 + len;
    }
    panic!("no key share: not TLS 1.3");
}

fn config(ca: &[u8], port: u16, tls: TlsMode) -> ClientConfig {
    let mut config = ClientConfig::new("127.0.0.1")
        .with_port(port)
        .with_tls(tls)
        .with_auth(Auth::Simple {
            name: ADMIN.to_owned(),
            password: PASSWORD.to_owned(),
        });
    config.tls_options.server_name = Some(String::from("localhost"));
    config.tls_options.ca_certificate = Some(ca.to_vec());
    config
}

async fn check(client: &ClientConfig, taps: &[&Sent]) {
    let client = common::connect(client).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().unwrap();
    for sent in taps {
        assert_eq!(key_share(sent), (X25519_MLKEM768, SERVER_SHARE_LEN));
        sent.lock().unwrap().clear();
    }
}

#[tokio::test]
async fn post_quantum_by_default() {
    let (ca, chain, key) = certificates();
    let server = Server::new(directory(), ServerConfig::default())
        .with_tls(chain.clone(), key.clone(), None)
        .unwrap();
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ldaps = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (plain_port, plain_sent) = tap(plain.local_addr().unwrap().port()).await;
    let (ldaps_port, ldaps_sent) = tap(ldaps.local_addr().unwrap().port()).await;
    let other = server.clone();
    tokio::spawn(async move { server.listen(plain).await });
    tokio::spawn(async move { other.listen_ldaps(ldaps).await });

    check(&config(&ca, plain_port, TlsMode::StartTls), &[&plain_sent]).await;
    check(&config(&ca, ldaps_port, TlsMode::Ldaps), &[&ldaps_sent]).await;

    // The proxy, with TLS of its own on each side.
    let proxy_tls = server_tls_config(&chain, &key).unwrap();
    for (upstream, upstream_sent, tls) in [
        (config(&ca, ldaps_port, TlsMode::Ldaps), &ldaps_sent, TlsMode::StartTls),
        (config(&ca, plain_port, TlsMode::StartTls), &plain_sent, TlsMode::Ldaps),
    ] {
        let config = Arc::new(ProxyConfig::new(upstream).with_tls(Arc::clone(&proxy_tls)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (port, client_sent) = tap(listener.local_addr().unwrap().port()).await;
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let forward = |_: Direction, _: &ironldap_pdu::LdapMessage| Verdict::Forward;
                    if tls == TlsMode::Ldaps {
                        proxy::relay_ldaps(stream, &config, forward).await
                    } else {
                        proxy::relay(stream, &config, forward).await
                    }
                });
            }
        });
        check(&self::config(&ca, port, tls), &[&client_sent, upstream_sent]).await;
    }
}

/// An ML-DSA certificate: its signature algorithm names no hash, which [RFC 5929] 4.1 leaves undefined. All of
/// ironldap takes SHA-256 then, so that a bind with channel bindings works against the server that requires them.
///
/// `data/ml-dsa-44.cer` and its key are for this test only (`openssl req -x509 -newkey ML-DSA-44`).
///
/// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
#[tokio::test]
async fn channel_binding_with_an_ml_dsa_certificate() {
    let certificate = include_bytes!("data/ml-dsa-44.cer");
    let key = include_bytes!("data/ml-dsa-44.key");
    let sha256 = picky::hash::HashAlgorithm::SHA2_256.digest(certificate);
    assert_eq!(ironldap_tokio::certificate_hash(certificate), sha256);

    let config = ServerConfig {
        channel_binding: ChannelBindingCheck::Always,
        ..ServerConfig::default()
    };
    let server = Server::new(directory(), config)
        .with_tls(vec![certificate.to_vec()], key.to_vec(), None)
        .unwrap();
    let ldaps = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ldaps.local_addr().unwrap().port();
    tokio::spawn(async move { server.listen_ldaps(ldaps).await });
    let mut client = self::config(certificate, port, TlsMode::Ldaps);
    client.auth = Auth::Sasl(Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm));
    let client = common::connect(&client).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().unwrap();
}
