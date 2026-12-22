//! RPC over HTTPS through an RPC proxy with Extended Protection: the HTTP authentication of each channel bound to
//! the proxy's TLS certificate (`tls-server-end-point`), and the proxy's channel binding policy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials, SecurityProvider, SspiProvider};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::RpcClient;
use ironmsrpc_tokio::http::{
    ChannelBinding, HttpTransport, ProxyAuth, ProxyOptions, RpcProxyChannels, TlsProxyConnector, tls_server_end_point,
};
use tokio::net::TcpListener;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);

#[derive(Debug)]
struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut answer = call.client.unwrap_or_default().as_bytes().to_vec();
        answer.extend_from_slice(stub);
        Ok(answer)
    }
}

/// A certificate for 127.0.0.1, signed by a CA: the CA and the certificate (DER), and the proxy's TLS
/// configuration.
fn test_pki() -> (Vec<u8>, Vec<u8>, Arc<rustls::ServerConfig>) {
    test_pki_with(rustls::crypto::aws_lc_rs::default_provider())
}

fn test_pki_with(provider: rustls::crypto::CryptoProvider) -> (Vec<u8>, Vec<u8>, Arc<rustls::ServerConfig>) {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let validity = || (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    // SHA-384, so that the binding is not the SHA-256 that MD5, SHA-1 and unknown algorithms fall back to.
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_384);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP384).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("RPC proxy test CA"), &ca_key)
        .ca(true)
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP384).unwrap();
    let (from, to) = validity();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(DirectoryName::new_common_name("rpcproxy"), key.to_public_key().unwrap())
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_ip_address(vec![127, 0, 0, 1])))
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let leaf = leaf.to_der().unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_pkcs8().unwrap())),
        )
        .unwrap();
    (ca.to_der().unwrap(), leaf, Arc::new(config))
}

/// The TLS version and key exchange group of each handshake a server finished.
type Handshakes = Arc<Mutex<Vec<(rustls::ProtocolVersion, rustls::NamedGroup)>>>;

fn record(handshakes: &Handshakes, tls: &rustls::ServerConnection) {
    let version = tls.protocol_version().unwrap();
    let group = tls.negotiated_key_exchange_group().unwrap().name();
    handshakes.lock().unwrap().push((version, group));
}

/// A provider without post-quantum groups, as servers that predate them.
fn classical() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

    rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::SECP256R1],
        ..default_provider()
    }
}

/// An RPC proxy on a TLS endpoint, with the server behind it.
async fn spawn_https_proxy(tls: Arc<rustls::ServerConfig>, policy: ChannelBinding, certificate: &[u8]) -> SocketAddr {
    spawn_recording_https_proxy(tls, policy, certificate, Handshakes::default()).await
}

/// [`spawn_https_proxy`] that records its TLS handshakes.
async fn spawn_recording_https_proxy(
    tls: Arc<rustls::ServerConfig>,
    policy: ChannelBinding,
    certificate: &[u8],
    handshakes: Handshakes,
) -> SocketAddr {
    let authenticator = Arc::new(SspiAuthenticator::new(
        "TESTSERVER",
        vec![User::new("alice", "EXAMPLE", "Passw0rd!")],
    ));
    let channels = RpcProxyChannels::with_authenticator(authenticator).with_channel_binding(policy, certificate);
    let server = Server::new(Services::new(vec![Arc::new(Echo)]), ConnectionConfig::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let (tls, channels, server) = (Arc::clone(&tls), channels.clone(), server.clone());
            let handshakes = Arc::clone(&handshakes);
            tokio::spawn(async move {
                let Ok(stream) = tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await else {
                    return;
                };
                record(&handshakes, stream.get_ref().1);
                if let Ok(Some(connection)) = channels.offer(stream).await {
                    let _ = server.serve(connection.transport).await;
                }
            });
        }
    });
    address
}

fn credentials(package: AuthPackage) -> Credentials {
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = package;
    credentials
}

/// What the client binds its authentication to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Client {
    /// The TLS connection's certificate.
    Bound,
    /// Nothing.
    Unbound,
    /// Another certificate (a channel to another server, as a relaying attacker's).
    OtherChannel,
}

fn proxy_auth(package: AuthPackage, client: Client, other_certificate: &[u8]) -> ProxyAuth {
    let other = tls_server_end_point(other_certificate);
    ProxyAuth::bound(
        if package == AuthPackage::Ntlm {
            "NTLM"
        } else {
            "Negotiate"
        },
        move |bindings| {
            let network = ironmsrpc_tokio::default_network_client();
            let provider = SspiProvider::new(&credentials(package), "HTTP/proxy.example.com", network)?.for_http();
            let provider = match client {
                Client::Bound => provider.with_channel_bindings(bindings.expect("a TLS connection").to_vec()),
                Client::Unbound => provider,
                Client::OtherChannel => provider.with_channel_bindings(other.clone()),
            };
            Ok(Box::new(provider) as Box<dyn SecurityProvider>)
        },
    )
}

async fn call(address: SocketAddr, ca: &[u8], auth: ProxyAuth) -> Result<Vec<u8>, ironmsrpc_tokio::Error> {
    let connector = TlsProxyConnector::new("127.0.0.1", address.port()).with_ca_certificate(ca.to_vec(), true);
    let mut options = ProxyOptions::new("127.0.0.1", "server.example.com", 593);
    options.auth = Some(auth);
    let transport = HttpTransport::connect_proxy(Arc::new(connector), &options).await?;
    let rpc = RpcClient::bind(transport, Binder::new(BindConfig::new(vec![ECHO]))?).await?;
    let answer = rpc.call(&ECHO, 0, None, b"!").await?;
    let _ = rpc.close().await;
    Ok(answer)
}

/// `TlsProxyConnector`'s key exchange is post-quantum on both channels when the proxy knows `X25519MLKEM768`,
/// classical otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn https_key_exchange_is_post_quantum_when_available() {
    for (provider, group) in [
        (
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::NamedGroup::X25519MLKEM768,
        ),
        (classical(), rustls::NamedGroup::secp256r1),
    ] {
        let (ca, certificate, tls) = test_pki_with(provider);
        let handshakes = Handshakes::default();
        let address =
            spawn_recording_https_proxy(tls, ChannelBinding::Required, &certificate, Arc::clone(&handshakes)).await;
        let auth = proxy_auth(AuthPackage::Ntlm, Client::Bound, &certificate);
        call(address, &ca, auth).await.expect("RPC over HTTPS");
        let handshakes = handshakes.lock().unwrap();
        // The IN and OUT channels.
        assert!(handshakes.len() >= 2, "{handshakes:?}");
        assert!(
            handshakes
                .iter()
                .all(|h| *h == (rustls::ProtocolVersion::TLSv1_3, group)),
            "{handshakes:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn channel_binding_policies() {
    let (ca, certificate, tls) = test_pki();
    let (_, other_certificate, _) = test_pki();
    for policy in [
        ChannelBinding::None,
        ChannelBinding::WhenSupported,
        ChannelBinding::Required,
    ] {
        let address = spawn_https_proxy(Arc::clone(&tls), policy, &certificate).await;
        for package in [AuthPackage::Ntlm, AuthPackage::Negotiate] {
            for client in [Client::Bound, Client::Unbound, Client::OtherChannel] {
                let result = call(address, &ca, proxy_auth(package, client, &other_certificate)).await;
                let admitted = match (policy, client) {
                    (_, Client::Bound) | (ChannelBinding::None, _) => true,
                    (ChannelBinding::WhenSupported, Client::Unbound) => true,
                    (ChannelBinding::WhenSupported | ChannelBinding::Required, Client::OtherChannel) => false,
                    (ChannelBinding::Required, Client::Unbound) => false,
                };
                match result {
                    Ok(answer) => {
                        assert!(admitted, "{policy:?} {package:?} {client:?}: admitted");
                        // The proxy authenticated the client, and the server sees no RPC authentication.
                        assert_eq!(answer, b"!", "{policy:?} {package:?} {client:?}");
                    }
                    Err(error) => assert!(!admitted, "{policy:?} {package:?} {client:?}: {error}"),
                }
            }
        }
    }
}

/// The binding of a certificate is the hash of its signature algorithm (RFC 5929 section 4.1).
#[test]
fn end_point_binding_uses_the_signature_hash() {
    use picky::hash::HashAlgorithm;

    let (_, certificate, _) = test_pki();
    let bindings = tls_server_end_point(&certificate);
    let prefix = b"tls-server-end-point:";
    let hash = HashAlgorithm::SHA2_384.digest(&certificate);
    assert_eq!(bindings.len(), 32 + prefix.len() + hash.len());
    assert_eq!(&bindings[..24], &[0; 24]);
    assert_eq!(bindings[24..28], ((prefix.len() + hash.len()) as u32).to_le_bytes());
    assert_eq!(bindings[28..32], 32u32.to_le_bytes());
    assert_eq!(&bindings[32..32 + prefix.len()], prefix);
    assert_eq!(&bindings[32 + prefix.len()..], &hash[..]);
}
