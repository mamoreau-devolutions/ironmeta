//! `gssapi-with-mic` through a KDC proxy (MS-KKDCP): an in-test forwarder takes the client's HTTP(S) POSTs of
//! `KDC-PROXY-MESSAGE`s, relays the Kerberos messages to the real KDC over TCP, and answers with the replies.
//!
//! A real KDC proxy (the Windows KDC Proxy Server service, for one) is tried too when
//! `IRONSSH_TEST_KDC_PROXY` gives its URL (`https://host/KdcProxy`); `IRONSSH_TEST_KDC_PROXY_CA` is then the
//! path of a CA certificate (DER or PEM) its certificate chains to, if the system does not trust it.
//!
//! Live: needs `IRONSSH_TEST_SERVER`, `RDP_USERNAME`, `RDP_PASSWORD`, `IRONSSH_TEST_KERBEROS_HOST`,
//! `IRONSSH_TEST_KERBEROS_REALM`, and `IRONSSH_TEST_KDC` (`tcp://kdc:88`, the KDC the forwarder reaches) for
//! the in-test forwarder or `IRONSSH_TEST_KDC_PROXY` for the real proxy; skipped otherwise.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironssh_tokio::{AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, KerberosSettings};
use picky_krb::messages::KdcProxyMessage;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

struct Lab {
    server: String,
    config: Config,
    account: String,
    kdc: Option<String>,
}

fn lab() -> Option<Lab> {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let server = var("IRONSSH_TEST_SERVER")?;
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let username = var("RDP_USERNAME")?;
    let account = username
        .rsplit_once('\\')
        .map_or_else(|| username.clone(), |(_, user)| user.to_owned());
    let realm = var("IRONSSH_TEST_KERBEROS_REALM")?;
    let kdc = var("IRONSSH_TEST_KDC").map(|kdc| kdc.strip_prefix("tcp://").unwrap_or(&kdc).to_owned());
    let mut config = Config::new(
        Credentials {
            username,
            password: None,
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
    config.kerberos = Some(KerberosSettings {
        principal: format!("{account}@{}", realm.to_uppercase()),
        password: var("RDP_PASSWORD")?.into(),
        service_host: var("IRONSSH_TEST_KERBEROS_HOST")?,
        kdc_url: None,
        client_computer_name: "ironssh-test".to_owned(),
        kdc_proxy_ca_certificate: None,
        kdc_proxy_exclude_system_roots: false,
    });
    Some(Lab {
        server,
        config,
        account,
        kdc,
    })
}

/// Reads one HTTP request; returns its body.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse().ok())?;
            if data.len() >= end + 4 + len {
                return Some(data[end + 4..end + 4 + len].to_vec());
            }
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// Relays one length-prefixed Kerberos message to the KDC over TCP; returns its length-prefixed reply.
async fn ask_kdc(kdc: &str, message: &[u8]) -> Option<Vec<u8>> {
    let mut tcp = TcpStream::connect(kdc).await.ok()?;
    tcp.write_all(message).await.ok()?;
    let mut len = [0u8; 4];
    tcp.read_exact(&mut len).await.ok()?;
    let mut reply = vec![0; usize::try_from(u32::from_be_bytes(len)).ok()?];
    tcp.read_exact(&mut reply).await.ok()?;
    Some([&len[..], &reply].concat())
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, kdc: &str, count: &AtomicUsize) {
    let Some(body) = read_request(&mut stream).await else {
        return;
    };
    let message = KdcProxyMessage::from_raw(&body).expect("a KDC-PROXY-MESSAGE");
    let Some(reply) = ask_kdc(kdc, &message.kerb_message.0.0).await else {
        let _ = stream
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    };
    count.fetch_add(1, Ordering::SeqCst);
    let reply = KdcProxyMessage::from_raw_kerb_message(&reply)
        .expect("wrap")
        .to_vec()
        .expect("encode");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    let _ = stream.write_all(&[head.as_bytes(), &reply].concat()).await;
    let _ = stream.shutdown().await;
}

/// Starts a forwarder (TLS when `tls` is given); returns its URL and the count of relayed messages.
async fn forwarder(kdc: String, tls: Option<tokio_rustls_server::Acceptor>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    let scheme = if tls.is_some() { "https" } else { "http" };
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (kdc, count, tls) = (kdc.clone(), Arc::clone(&counter), tls.clone());
            tokio::spawn(async move {
                match tls {
                    // A client that does not trust the certificate aborts the handshake.
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(tcp).await {
                            serve(stream, &kdc, &count).await;
                        }
                    }
                    None => serve(tcp, &kdc, &count).await,
                }
            });
        }
    });
    (format!("{scheme}://127.0.0.1:{port}/KdcProxy"), count)
}

/// Logs in with the KDC at `kdc_url`, trusting `ca` (alone with `exclude_system_roots`) for its TLS.
async fn login(lab: &Lab, kdc_url: String, ca: Option<Vec<u8>>, exclude_system_roots: bool) -> Result<String, String> {
    let mut config = lab.config.clone();
    if let Some(kerberos) = &mut config.kerberos {
        kerberos.kdc_url = Some(kdc_url);
        kerberos.kdc_proxy_ca_certificate = ca;
        kerberos.kdc_proxy_exclude_system_roots = exclude_system_roots;
    }
    let client = Client::connect(&lab.server, config).await.map_err(|e| e.to_string())?;
    let output = client.exec("whoami").await.map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&output.stdout).to_lowercase())
}

#[tokio::test(flavor = "multi_thread")]
async fn gssapi_through_an_http_kdc_proxy() {
    let Some((lab, kdc)) = lab().and_then(|lab| lab.kdc.clone().map(|kdc| (lab, kdc))) else {
        return;
    };
    let (url, count) = forwarder(kdc, None).await;
    let whoami = login(&lab, url, None, false)
        .await
        .expect("login through the KDC proxy");
    assert!(whoami.contains(&lab.account.to_lowercase()), "{whoami}");
    // An AS exchange (with pre-authentication) and a TGS exchange at least.
    assert!(count.load(Ordering::SeqCst) >= 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn gssapi_through_an_https_kdc_proxy() {
    let Some((lab, kdc)) = lab().and_then(|lab| lab.kdc.clone().map(|kdc| (lab, kdc))) else {
        return;
    };
    let (acceptor, ca) = tokio_rustls_server::test_acceptor();
    let (url, count) = forwarder(kdc, Some(acceptor)).await;
    let whoami = login(&lab, url.clone(), Some(ca), false)
        .await
        .expect("login through the HTTPS KDC proxy");
    assert!(whoami.contains(&lab.account.to_lowercase()), "{whoami}");
    assert!(count.load(Ordering::SeqCst) >= 2);

    // Without the test CA, the proxy's certificate is not trusted and gssapi-with-mic fails.
    let before = count.load(Ordering::SeqCst);
    let error = login(&lab, url, None, false).await.expect_err("untrusted proxy");
    assert!(
        error.contains("KDC proxy") || error.contains("authentication"),
        "{error}"
    );
    assert_eq!(count.load(Ordering::SeqCst), before);
}

/// Through a real KDC proxy, trusting only `IRONSSH_TEST_KDC_PROXY_CA` (`exclude_system_roots`, so a system
/// that trusts the proxy anyway does not hide a refusal): accepted with that CA, refused with no CA or
/// another one. Without `IRONSSH_TEST_KDC_PROXY_CA`, the system's roots must trust the proxy.
#[tokio::test(flavor = "multi_thread")]
async fn gssapi_through_a_real_kdc_proxy() {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(lab), Some(url)) = (lab(), var("IRONSSH_TEST_KDC_PROXY")) else {
        return;
    };
    let Some(ca) =
        var("IRONSSH_TEST_KDC_PROXY_CA").map(|path| std::fs::read(&path).expect("IRONSSH_TEST_KDC_PROXY_CA"))
    else {
        let whoami = login(&lab, url, None, false)
            .await
            .unwrap_or_else(|e| panic!("login through the KDC proxy: {e}"));
        assert!(whoami.contains(&lab.account.to_lowercase()), "{whoami}");
        return;
    };
    let whoami = login(&lab, url.clone(), Some(ca), true)
        .await
        .unwrap_or_else(|e| panic!("login through the KDC proxy: {e}"));
    assert!(whoami.contains(&lab.account.to_lowercase()), "{whoami}");

    let (_, other_ca) = tokio_rustls_server::test_acceptor();
    for (ca, what) in [(None, "no trusted CA"), (Some(other_ca), "another CA")] {
        let error = login(&lab, url.clone(), ca, true).await.expect_err(what);
        assert!(error.contains("KDC proxy"), "{what}: {error}");
    }
}

/// A TLS server with a certificate for 127.0.0.1 from a test CA.
mod tokio_rustls_server {
    use std::sync::Arc;

    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    pub(crate) type Acceptor = tokio_rustls::TlsAcceptor;

    /// The acceptor and the CA certificate (DER).
    pub(crate) fn test_acceptor() -> (Acceptor, Vec<u8>) {
        let validity = || {
            (
                UtcDate::ymd(2024, 1, 1).expect("date"),
                UtcDate::ymd(2044, 1, 1).expect("date"),
            )
        };
        let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
        let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).expect("key");
        let (from, to) = validity();
        let ca = CertificateBuilder::new()
            .validity(from, to)
            .self_signed(DirectoryName::new_common_name("ironssh KDC proxy test CA"), &ca_key)
            .ca(true)
            .signature_hash_type(ecdsa)
            .build()
            .expect("CA");
        let key = PrivateKey::generate_ec(EcCurve::NistP256).expect("key");
        let (from, to) = validity();
        let leaf = CertificateBuilder::new()
            .validity(from, to)
            .subject(
                DirectoryName::new_common_name("kdcproxy"),
                key.to_public_key().expect("public key"),
            )
            .issuer_cert(&ca, &ca_key)
            .subject_alt_name(GeneralNames::new(GeneralName::new_ip_address(vec![127, 0, 0, 1])))
            .signature_hash_type(ecdsa)
            .build()
            .expect("leaf");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.to_der().expect("DER"))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_pkcs8().expect("PKCS#8"))),
            )
            .expect("server config");
        (
            tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            ca.to_der().expect("DER"),
        )
    }
}
