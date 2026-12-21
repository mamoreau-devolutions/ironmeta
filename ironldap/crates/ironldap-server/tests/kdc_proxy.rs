//! Kerberos through a KDC proxy ([MS-KKDCP]): the test server's proxy in front of a fake KDC, and, live, the client
//! binding to an Active Directory domain controller with Kerberos while the proxy forwards to its KDC, over HTTP
//! and over HTTPS with a test CA.
//!
//! The live test is skipped unless `IRONLDAP_TEST_SERVER` (`host` or `host:port`), `IRONLDAP_TEST_USER`
//! (`DOMAIN\user`) and `IRONLDAP_TEST_PASSWORD` are set. The KDC is on port 88 of the same host.
//!
//! [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use ironldap_connector::{Credentials, SaslMechanism, SspiPackage};
use ironldap_server::KdcProxy;
use ironldap_tokio::{Auth, ClientConfig, KdcProxyOptions};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use picky_krb::messages::KdcProxyMessage;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// A test CA (DER), and a certificate chain for `localhost` with its PKCS#8 key.
fn certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let validity = || (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("IronLDAP KDC proxy test CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let ca = ca.to_der().unwrap();
    (ca.clone(), vec![leaf.to_der().unwrap(), ca], key.to_pkcs8().unwrap())
}

/// Starts `proxy` on a local port; returns the port.
async fn start(proxy: &KdcProxy) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = proxy.clone();
    tokio::spawn(async move { proxy.listen(listener).await });
    port
}

/// Posts `body` to the proxy; returns the status line and the body of the response.
async fn post(port: u16, body: &[u8]) -> (String, Vec<u8>) {
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST /KdcProxy HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(body).await.unwrap();
    let mut response = Vec::new();
    tcp.read_to_end(&mut response).await.unwrap();
    let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = String::from_utf8_lossy(&response[..end])
        .lines()
        .next()
        .unwrap()
        .to_owned();
    (status, response[end + 4..].to_vec())
}

/// The proxy unwraps the Kerberos message, sends it with its TCP framing to the KDC, and wraps the reply.
#[tokio::test]
async fn forwards_to_the_kdc() {
    let kdc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kdc_port = kdc.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = kdc.accept().await.unwrap();
            let mut len = [0u8; 4];
            tcp.read_exact(&mut len).await.unwrap();
            let mut request = vec![0u8; u32::from_be_bytes(len) as usize];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(request, b"ping");
            tcp.write_all(b"\0\0\0\x04pong").await.unwrap();
        }
    });
    let proxy = KdcProxy::new(format!("127.0.0.1:{kdc_port}"));
    let port = start(&proxy).await;

    let request = KdcProxyMessage::from_raw_kerb_message(b"\0\0\0\x04ping")
        .unwrap()
        .to_vec()
        .unwrap();
    let (status, body) = post(port, &request).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let reply = KdcProxyMessage::from_raw(&body).unwrap();
    assert_eq!(reply.kerb_message.0.0, b"\0\0\0\x04pong");
    assert_eq!(proxy.requests(), 1);

    // Not a KDC-PROXY-MESSAGE.
    let (status, _) = post(port, b"\x04\x01x").await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert_eq!(proxy.requests(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn kerberos_through_kdc_proxy() {
    let Some(server) = std::env::var("IRONLDAP_TEST_SERVER").ok().filter(|s| !s.is_empty()) else {
        return;
    };
    let (Ok(user), Ok(password)) = (
        std::env::var("IRONLDAP_TEST_USER"),
        std::env::var("IRONLDAP_TEST_PASSWORD"),
    ) else {
        return;
    };
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) => (host.to_owned(), port.parse().unwrap()),
        None => (server, 389),
    };
    let (_, account) = user.split_once('\\').expect("IRONLDAP_TEST_USER is DOMAIN\\user");
    let anonymous = common::connect(&ClientConfig::new(&host).with_port(port))
        .await
        .unwrap();
    let realm = anonymous.root_dse().await.unwrap().kerberos_realm().unwrap();
    anonymous.unbind().unwrap();

    let (ca, chain, key) = certificates();
    let http = KdcProxy::new(format!("{host}:88"));
    let http_port = start(&http).await;
    let https = KdcProxy::new(format!("{host}:88")).with_tls(chain, key).unwrap();
    let https_port = start(&https).await;

    let config = |kdc_url: String, ca_certificate: Option<Vec<u8>>, mechanism| {
        let credentials = Credentials::new(format!("{account}@{realm}"), &password)
            .with_package(SspiPackage::Kerberos)
            .with_kdc_url(kdc_url);
        let mut config = ClientConfig::new(&host)
            .with_port(port)
            .with_auth(Auth::Sasl(credentials));
        config.sasl_mechanism = mechanism;
        config.kdc_proxy = KdcProxyOptions {
            ca_certificate,
            ..KdcProxyOptions::default()
        };
        config
    };
    let bind = |config: ClientConfig| async move {
        let client = common::connect(&config).await?;
        let identity = client.who_am_i().await?;
        client.unbind()?;
        Ok::<_, ironldap_tokio::Error>(identity)
    };

    for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
        let before = http.requests();
        let identity = bind(config(
            format!("http://127.0.0.1:{http_port}/KdcProxy"),
            None,
            mechanism,
        ))
        .await
        .unwrap();
        assert!(
            identity.to_ascii_lowercase().contains(&account.to_ascii_lowercase()),
            "{identity}"
        );
        // An AS exchange (with its pre-authentication round) and a TGS exchange.
        assert!(http.requests() >= before + 2, "{}", http.requests());
    }

    let identity = bind(config(
        format!("https://localhost:{https_port}/KdcProxy"),
        Some(ca),
        SaslMechanism::GssSpnego,
    ))
    .await
    .unwrap();
    assert!(
        identity.to_ascii_lowercase().contains(&account.to_ascii_lowercase()),
        "{identity}"
    );
    assert!(https.requests() >= 2);

    // Without the test CA the proxy's certificate is not trusted, and nothing reaches the KDC.
    let before = https.requests();
    let error = bind(config(
        format!("https://localhost:{https_port}/KdcProxy"),
        None,
        SaslMechanism::GssSpnego,
    ))
    .await
    .unwrap_err();
    assert!(error.to_string().contains("KDC proxy"), "{error}");
    assert_eq!(https.requests(), before);
}
