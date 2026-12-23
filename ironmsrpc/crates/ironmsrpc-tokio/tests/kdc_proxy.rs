//! Kerberos through a KDC proxy ([MS-KKDCP]), with an in-test proxy that forwards `KDC-PROXY-MESSAGE`s to a KDC
//! over TCP.
//!
//! The HTTPS round trip runs everywhere against a fake KDC, over TCP: [`KdcNetworkClient`] opens its connections
//! itself. The live test binds to a Windows server with Kerberos through the proxy, over HTTP and HTTPS; it needs
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`, and takes the KDC from
//! `IRONMSRPC_TEST_KDC` (`tcp://dc:88`, by default the server on port 88) and the SPN from `IRONMSRPC_TEST_SPN` (by
//! default `host/<server>`).
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

#![cfg(feature = "kdc-proxy")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::sspi::network_client::NetworkClient as _;
use ironmsrpc_connector::sspi::{NetworkProtocol, NetworkRequest};
use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::kdc_proxy::{KdcNetworkClient, KdcProxyOptions};
use ironmsrpc_tokio::{Error, RpcClient, epm, sspi_binder_with};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

// --- Minimal DER for KDC-PROXY-MESSAGE ::= SEQUENCE { kerb-message [0] OCTET STRING, ... } ---

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes = u32::try_from(len).unwrap().to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | u8::try_from(4 - skip).unwrap());
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Splits a DER element into its tag, content and the bytes after it.
fn parse_der(data: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = data[0];
    let (len, header) = if data[1] < 0x80 {
        (usize::from(data[1]), 2)
    } else {
        let n = usize::from(data[1] & 0x7F);
        let len = data[2..2 + n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, 2 + n)
    };
    (tag, &data[header..header + len], &data[header + len..])
}

/// The `kerb-message` of a `KDC-PROXY-MESSAGE`: a Kerberos message with its 4-byte TCP length prefix.
fn unwrap_proxy_message(message: &[u8]) -> Vec<u8> {
    let (tag, sequence, _) = parse_der(message);
    assert_eq!(tag, 0x30, "KDC-PROXY-MESSAGE is a SEQUENCE");
    let (tag, explicit, _) = parse_der(sequence);
    assert_eq!(tag, 0xA0, "kerb-message is [0]");
    let (tag, kerb_message, _) = parse_der(explicit);
    assert_eq!(tag, 0x04, "kerb-message is an OCTET STRING");
    kerb_message.to_vec()
}

fn wrap_proxy_message(kerb_message: &[u8]) -> Vec<u8> {
    der(0x30, &der(0xA0, &der(0x04, kerb_message)))
}

// --- The proxy ---

/// Where the proxy sends the Kerberos messages.
#[derive(Clone)]
enum Kdc {
    /// A KDC over TCP, `host:port`.
    Tcp(String),
    /// Answers every message with this one (length-prefixed).
    Fixed(Vec<u8>),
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

/// An MS-KKDCP proxy on 127.0.0.1, over TLS when given a server configuration. Returns its port and the number
/// of messages it forwarded.
async fn start_proxy(kdc: Kdc, tls: Option<Arc<rustls::ServerConfig>>) -> (u16, Arc<AtomicUsize>) {
    start_recording_proxy(kdc, tls, Handshakes::default()).await
}

/// [`start_proxy`] that records its TLS handshakes.
async fn start_recording_proxy(
    kdc: Kdc,
    tls: Option<Arc<rustls::ServerConfig>>,
    handshakes: Handshakes,
) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let forwarded = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&forwarded);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let (kdc, count, tls) = (kdc.clone(), Arc::clone(&count), tls.clone());
            let handshakes = Arc::clone(&handshakes);
            tokio::spawn(async move {
                match tls {
                    Some(config) => {
                        let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await else {
                            return;
                        };
                        record(&handshakes, stream.get_ref().1);
                        serve(&mut stream, &kdc, &count).await;
                    }
                    None => {
                        let mut tcp = tcp;
                        serve(&mut tcp, &kdc, &count).await;
                    }
                }
            });
        }
    });
    (port, forwarded)
}

/// Serves one HTTP POST: unwraps the message, asks the KDC, wraps its reply.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, kdc: &Kdc, count: &AtomicUsize) {
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    let body = loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0, "request cut short");
        request.extend_from_slice(&buf[..n]);
        let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
        assert!(head.starts_with("post /kdcproxy http/1.1"), "{head}");
        assert!(head.contains("content-type: application/kerberos"), "{head}");
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if request.len() >= end + 4 + len {
            break request[end + 4..end + 4 + len].to_vec();
        }
    };
    let message = unwrap_proxy_message(&body);
    let reply = match kdc {
        Kdc::Fixed(reply) => reply.clone(),
        Kdc::Tcp(address) => {
            let mut kdc = TcpStream::connect(address).await.unwrap();
            kdc.write_all(&message).await.unwrap();
            let mut len = [0u8; 4];
            kdc.read_exact(&mut len).await.unwrap();
            let mut reply = len.to_vec();
            reply.resize(4 + usize::try_from(u32::from_be_bytes(len)).unwrap(), 0);
            kdc.read_exact(&mut reply[4..]).await.unwrap();
            reply
        }
    };
    count.fetch_add(1, Ordering::SeqCst);
    let body = wrap_proxy_message(&reply);
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    stream.write_all(&response).await.unwrap();
    let _ = stream.shutdown().await;
}

/// A CA and a certificate for 127.0.0.1 it issued: the CA (DER) and the proxy's TLS configuration.
fn test_pki() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    test_pki_with(rustls::crypto::aws_lc_rs::default_provider())
}

fn test_pki_with(provider: rustls::crypto::CryptoProvider) -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let validity = || (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("KDC proxy test CA"), &ca_key)
        .ca(true)
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(DirectoryName::new_common_name("kdcproxy"), key.to_public_key().unwrap())
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_ip_address(vec![127, 0, 0, 1])))
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.to_der().unwrap())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_pkcs8().unwrap())),
        )
        .unwrap();
    (ca.to_der().unwrap(), Arc::new(config))
}

fn request(url: &str) -> NetworkRequest {
    let mut data = 5u32.to_be_bytes().to_vec();
    data.extend_from_slice(b"hello");
    NetworkRequest {
        protocol: if url.starts_with("https") {
            NetworkProtocol::Https
        } else {
            NetworkProtocol::Http
        },
        url: url.parse().unwrap(),
        // sspi-rs sends the KDC-PROXY-MESSAGE as the body.
        data: wrap_proxy_message(&data),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn https_round_trip_and_untrusted_proxy() {
    let mut reply = 5u32.to_be_bytes().to_vec();
    reply.extend_from_slice(b"world");
    let (ca, tls) = test_pki();
    let (port, forwarded) = start_proxy(Kdc::Fixed(reply.clone()), Some(tls)).await;
    let url = format!("https://127.0.0.1:{port}/KdcProxy");

    let trusting = KdcNetworkClient::new(KdcProxyOptions::default().with_ca_certificate(ca));
    let request = request(&url);
    let response = tokio::task::spawn_blocking(move || trusting.send(&request))
        .await
        .unwrap()
        .expect("KDC proxy over HTTPS");
    assert_eq!(unwrap_proxy_message(&response), reply);
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);

    // Without the CA, the proxy's certificate is not trusted.
    let untrusting = KdcNetworkClient::new(KdcProxyOptions::default());
    let request = self::request(&url);
    let error = tokio::task::spawn_blocking(move || untrusting.send(&request))
        .await
        .unwrap()
        .expect_err("untrusted proxy");
    assert!(error.to_string().contains("KDC proxy"), "{error}");
    assert_eq!(forwarded.load(Ordering::SeqCst), 1);
}

/// The key exchange with a KDC proxy is post-quantum when the proxy knows `X25519MLKEM768`, classical otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn https_key_exchange_is_post_quantum_when_available() {
    for (provider, group) in [
        (
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::NamedGroup::X25519MLKEM768,
        ),
        (classical(), rustls::NamedGroup::secp256r1),
    ] {
        let mut reply = 5u32.to_be_bytes().to_vec();
        reply.extend_from_slice(b"world");
        let (ca, tls) = test_pki_with(provider);
        let handshakes = Handshakes::default();
        let (port, _) = start_recording_proxy(Kdc::Fixed(reply.clone()), Some(tls), Arc::clone(&handshakes)).await;
        let client = KdcNetworkClient::new(KdcProxyOptions::default().with_ca_certificate(ca));
        let request = request(&format!("https://127.0.0.1:{port}/KdcProxy"));
        let response = tokio::task::spawn_blocking(move || client.send(&request))
            .await
            .unwrap()
            .expect("KDC proxy over HTTPS");
        assert_eq!(unwrap_proxy_message(&response), reply);
        assert_eq!(*handshakes.lock().unwrap(), [(rustls::ProtocolVersion::TLSv1_3, group)]);
    }
}

/// A Kerberos bind and a call to the endpoint mapper, the KDC reached through the proxy.
async fn bind_through(server: &str, credentials: &Credentials, spn: &str, network: KdcNetworkClient) {
    let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder_with(config, credentials, spn, Arc::new(network)).unwrap();
    let rpc = RpcClient::connect_tcp(server, epm::EPM_PORT, binder)
        .await
        .expect("Kerberos bind through the KDC proxy");
    // An authenticated call: whether the endpoint mapper lists itself does not matter.
    match epm::map_tcp_with(&rpc, epm::EPM).await {
        Ok(_) | Err(Error::EndpointNotFound) => {}
        Err(e) => panic!("ept_map: {e}"),
    }
    rpc.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn live_kerberos_through_a_kdc_proxy() {
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let kdc = env("IRONMSRPC_TEST_KDC").map_or_else(
        || format!("{server}:88"),
        |url| url.trim_start_matches("tcp://").to_owned(),
    );
    let kdc = if kdc.contains(':') { kdc } else { format!("{kdc}:88") };
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));

    for tls in [false, true] {
        let (ca, config) = test_pki();
        let (port, forwarded) = start_proxy(Kdc::Tcp(kdc.clone()), tls.then_some(config)).await;
        let scheme = if tls { "https" } else { "http" };
        let mut credentials = Credentials::new(user.clone(), password.clone())
            .with_kdc_url(format!("{scheme}://127.0.0.1:{port}/KdcProxy"));
        credentials.package = AuthPackage::Kerberos;
        let network = KdcNetworkClient::new(KdcProxyOptions::default().with_ca_certificate(ca));
        bind_through(&server, &credentials, &spn, network).await;
        // AS-REQ (with pre-authentication) and TGS-REQ at least.
        assert!(
            forwarded.load(Ordering::SeqCst) >= 2,
            "{scheme}: the KDC was not reached through the proxy"
        );
    }
}

/// A Kerberos bind with the KDC reached only through a real KDC proxy (the Windows KDC Proxy service):
/// `IRONMSRPC_TEST_KDC_PROXY` is its URL (`https://host/KdcProxy`), `IRONMSRPC_TEST_KDC_PROXY_CA` a file with the
/// root of its certificate (DER or PEM). The system's roots are left out, so the CA option is what makes it work.
#[tokio::test(flavor = "multi_thread")]
async fn live_kerberos_through_the_lab_kdc_proxy() {
    let (Some(server), Some(proxy), Some(ca)) = (
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_KDC_PROXY"),
        env("IRONMSRPC_TEST_KDC_PROXY_CA"),
    ) else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let ca = std::fs::read(&ca).expect("the KDC proxy's CA certificate");
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    let mut credentials = Credentials::new(user, password).with_kdc_url(proxy);
    credentials.package = AuthPackage::Kerberos;

    let options = KdcProxyOptions::default().with_exclude_system_roots(true);
    let network = KdcNetworkClient::new(options.clone().with_ca_certificate(ca));
    bind_through(&server, &credentials, &spn, network).await;

    // Without the CA, the proxy's certificate is not trusted and the bind fails.
    let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder_with(config, &credentials, &spn, Arc::new(KdcNetworkClient::new(options))).unwrap();
    assert!(RpcClient::connect_tcp(&server, epm::EPM_PORT, binder).await.is_err());
}

/// Packet integrity without sealing with Kerberos and with SPNEGO over Kerberos (RFC 4121 MIC tokens through
/// `MakeSignature` / `VerifySignature`), with and without header signing, against a real server: calls to the
/// endpoint mapper, signed both ways. The KDC is `IRONMSRPC_TEST_KDC` (`tcp://host:88`), or the server's port 88.
#[tokio::test(flavor = "multi_thread")]
async fn live_kerberos_packet_integrity() {
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let kdc = env("IRONMSRPC_TEST_KDC").unwrap_or_else(|| format!("tcp://{server}:88"));
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        for header_signing in [true, false] {
            let what = format!("{package:?}, header signing {header_signing}");
            let mut credentials = Credentials::new(user.clone(), password.clone()).with_kdc_url(kdc.clone());
            credentials.package = package;
            let mut config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_INTEGRITY);
            config.header_signing = header_signing;
            let network = KdcNetworkClient::new(KdcProxyOptions::default());
            let binder = sspi_binder_with(config, &credentials, &spn, Arc::new(network)).unwrap();
            let rpc = RpcClient::connect_tcp(&server, epm::EPM_PORT, binder)
                .await
                .unwrap_or_else(|e| panic!("{what}: bind: {e}"));
            assert_eq!(rpc.association().auth_level(), AuthLevel::PKT_INTEGRITY, "{what}");
            // Windows accepts header signing with Kerberos: the PDU header and sec_trailer are then in the MIC.
            assert_eq!(rpc.association().is_header_signed(), header_signing, "{what}");
            for _ in 0..20 {
                match epm::map_tcp_with(&rpc, epm::EPM).await {
                    Ok(_) | Err(Error::EndpointNotFound) => {}
                    Err(e) => panic!("{what}: ept_map: {e}"),
                }
            }
            rpc.close().await.unwrap();
        }
    }
}
