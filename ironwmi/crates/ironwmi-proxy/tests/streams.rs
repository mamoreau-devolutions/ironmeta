//! Upstreams the caller supplies, as Devolutions Gateway does on `/jet/cleanpath`: the gateway accepts the client,
//! opens the connection to the target itself (it chose the target and audits it), and hands both to a
//! `ProxyHandler`, which authenticates over the gateway's connection with the target's credentials.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironwmi_proxy::{AllowAll, ProxyHandler, UpstreamStream};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmClient, WinRmConnector};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const NAMESPACE: &str = "root\\cimv2";

/// A name that does not resolve: the proxy must not dial it.
const UNREACHABLE: &str = "winrm.invalid";

fn repository() -> Repository {
    let mut repository = Repository::new();
    for (name, handle) in [("System", "4"), ("cmd.exe", "100")] {
        repository.add(
            NAMESPACE,
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text(name.into()))
                .with("Handle", Value::Text(handle.into())),
        );
    }
    repository
}

fn service() -> ServerConfig {
    ServerConfig::with_user("service", "server secret")
}

fn service_credentials() -> Credentials {
    Credentials::new("service".to_owned(), "server secret".to_owned())
}

fn handler(upstream: WinRmConnector) -> ProxyHandler {
    ProxyHandler::new(ServerConfig::with_user("alice", "proxy secret"), upstream, AllowAll)
}

async fn client(address: SocketAddr) -> WinRmClient {
    WinRmClient::connect_ntlm(
        &address.to_string(),
        Credentials::new("alice".to_owned(), "proxy secret".to_owned()),
        NAMESPACE,
    )
    .await
    .expect("authenticate to the proxy")
}

/// A listener for the client side, serving each connection with `serve`.
async fn gateway<F, Fut>(serve: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(serve(tcp));
        }
    });
    address
}

/// A connection to `server` that the test can cut, as a gateway's tunnel that goes down.
async fn cuttable(server: SocketAddr) -> (UpstreamStream, JoinHandle<()>) {
    let mut tcp = TcpStream::connect(server).await.unwrap();
    let (mut near, far) = tokio::io::duplex(64 * 1024);
    let bridge = tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut near, &mut tcp).await;
    });
    (UpstreamStream::plain(far), bridge)
}

/// Cuts a connection of [`cuttable`]. It is closed when this returns: a request sent before would fail without an answer.
async fn cut(bridge: JoinHandle<()>) {
    bridge.abort();
    let _ = bridge.await;
}

/// Plain HTTP over the gateway's TCP connection: the connector only names the server and holds its credentials.
#[tokio::test(flavor = "multi_thread")]
async fn plain_stream() {
    let server = WinRmServer::start(service(), repository()).await.unwrap();
    let target = server.address();
    let handler = handler(WinRmConnector::http(UNREACHABLE, service_credentials()));
    let address = gateway(move |tcp| {
        let handler = handler.clone();
        async move {
            let upstream = TcpStream::connect(target).await.unwrap();
            let _ = handler.serve_over(tcp, None, UpstreamStream::plain(upstream)).await;
        }
    })
    .await;
    let mut client = client(address).await;
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    let system = client.get("Win32_Process", &[("Handle", "4")]).await.unwrap();
    assert_eq!(system.text("Name"), Some("System"));
    client.close().await.unwrap();
}

/// A supplied connection that is lost is not replaced by one the proxy dials: the request fails.
#[tokio::test(flavor = "multi_thread")]
async fn lost_stream_without_dialer() {
    let server = WinRmServer::start(service(), repository()).await.unwrap();
    let target = server.address();
    let (cut_tx, cut_rx) = tokio::sync::mpsc::unbounded_channel::<JoinHandle<()>>();
    let handler = handler(WinRmConnector::http(UNREACHABLE, service_credentials()));
    let address = gateway(move |tcp| {
        let (handler, cut_tx) = (handler.clone(), cut_tx.clone());
        async move {
            let (upstream, bridge) = cuttable(target).await;
            cut_tx.send(bridge).unwrap();
            let _ = handler.serve_over(tcp, None, upstream).await;
        }
    })
    .await;
    let mut cut_rx = cut_rx;
    let mut client = client(address).await;
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    cut(cut_rx.recv().await.unwrap()).await;
    let error = client
        .query("SELECT * FROM Win32_Process")
        .await
        .expect_err("no connection to the server");
    assert!(error.to_string().contains("the server did not answer"), "{error}");
}

/// Every connection from the caller's dialer: the first, and the one replacing a lost connection.
#[tokio::test(flavor = "multi_thread")]
async fn dialer() {
    let server = WinRmServer::start(service(), repository()).await.unwrap();
    let target = server.address();
    let dials = Arc::new(AtomicUsize::new(0));
    let (cut_tx, mut cut_rx) = tokio::sync::mpsc::unbounded_channel::<JoinHandle<()>>();
    let handler = handler(WinRmConnector::http(UNREACHABLE, service_credentials()));
    let counter = Arc::clone(&dials);
    let address = gateway(move |tcp| {
        let (handler, dials, cut_tx) = (handler.clone(), Arc::clone(&counter), cut_tx.clone());
        async move {
            let dial = move || {
                let (dials, cut_tx) = (Arc::clone(&dials), cut_tx.clone());
                async move {
                    dials.fetch_add(1, Ordering::SeqCst);
                    let (upstream, bridge) = cuttable(target).await;
                    cut_tx.send(bridge).map_err(std::io::Error::other)?;
                    Ok(upstream)
                }
            };
            let _ = handler.serve_dialing(tcp, None, dial).await;
        }
    })
    .await;
    let mut client = client(address).await;
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "dialed at the first request, not before"
    );
    for _ in 0..3 {
        assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    cut(cut_rx.recv().await.unwrap()).await;
    // The proxy finds the connection closed before any reply, and dials again.
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    client.close().await.unwrap();
}

struct Pki {
    ca: Vec<u8>,
    leaf: Vec<u8>,
    key: Vec<u8>,
}

fn pki() -> Pki {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("IronWMI upstream test CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let leaf = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .subject(
            DirectoryName::new_common_name("winrm.test"),
            key.to_public_key().unwrap(),
        )
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("winrm.test").unwrap()))
        .issuer_cert(&ca, &ca_key)
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    Pki {
        ca: ca.to_der().unwrap(),
        leaf: leaf.to_der().unwrap(),
        key: key.to_pkcs8().unwrap(),
    }
}

fn tls_config(ca: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(ca.to_vec())).unwrap();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// HTTPS, with the TLS handshake run by the proxy over the gateway's TCP connection (an `https` connector and a
/// plain stream): the server name comes from the connector.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_runs_tls_over_plain_stream() {
    let pki = pki();
    let server = WinRmServer::start_tls(service(), repository(), vec![pki.leaf.clone()], pki.key.clone())
        .await
        .unwrap();
    let target = server.address();
    let upstream = WinRmConnector::https("winrm.test", service_credentials(), tls_config(&pki.ca));
    let handler = handler(upstream);
    let address = gateway(move |tcp| {
        let handler = handler.clone();
        async move {
            let upstream = TcpStream::connect(target).await.unwrap();
            let _ = handler.serve_over(tcp, None, UpstreamStream::plain(upstream)).await;
        }
    })
    .await;
    let mut client = client(address).await;
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    client.close().await.unwrap();
}

/// HTTPS, with the TLS handshake run by the gateway: the proxy binds the authentication to the certificate the
/// gateway reports, and sends HTTPS requests without message encryption.
#[tokio::test(flavor = "multi_thread")]
async fn gateway_runs_tls() {
    let pki = pki();
    let server = WinRmServer::start_tls(service(), repository(), vec![pki.leaf.clone()], pki.key.clone())
        .await
        .unwrap();
    let target = server.address();
    let tls = tls_config(&pki.ca);
    let handler = handler(WinRmConnector::http("winrm.test", service_credentials()));
    let address = gateway(move |tcp| {
        let (handler, tls) = (handler.clone(), Arc::clone(&tls));
        async move {
            let upstream = TcpStream::connect(target).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("winrm.test").unwrap();
            let upstream = tokio_rustls::TlsConnector::from(tls)
                .connect(name, upstream)
                .await
                .unwrap();
            let certificate = upstream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|der| der.as_ref().to_vec());
            assert!(certificate.is_some());
            let upstream = UpstreamStream::tls(upstream, certificate);
            assert!(upstream.is_tls());
            let _ = handler.serve_over(tcp, None, upstream).await;
        }
    })
    .await;
    let mut client = client(address).await;
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    client.close().await.unwrap();
}

/// The gateway's path to a Windows server: `serve_dialing` with a dialer that opens the connection (buffering
/// writes), the target's credentials held by the proxy, all within seconds. Live: needs `IRONWMI_WINRM_SERVER`, `IRONWMI_TEST_USER` and
/// `IRONWMI_TEST_PASSWORD`.
#[tokio::test(flavor = "multi_thread")]
async fn dialing_to_windows() {
    let (Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let mut credentials = Credentials::new(user, password);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let target = if server.contains(':') {
        server.clone()
    } else {
        format!("{server}:5985")
    };
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&dials);
    let address = gateway(move |tcp| {
        let connector = WinRmConnector::http(&server, credentials.clone());
        let target = target.clone();
        let dials = Arc::clone(&counted);
        async move {
            let dial = move || {
                dials.fetch_add(1, Ordering::SeqCst);
                let target = target.clone();
                async move {
                    // Writes buffered as a gateway's tunnel may: only flushed requests leave.
                    let tcp = TcpStream::connect(target).await?;
                    Ok(UpstreamStream::plain(tokio::io::BufWriter::with_capacity(1 << 20, tcp)))
                }
            };
            let _ = handler(connector).serve_dialing(tcp, None, dial).await;
        }
    })
    .await;
    let start = std::time::Instant::now();
    // As the gateway's client: the default package (Negotiate), over a stream it opened.
    let mut client = WinRmConnector::http(
        "gateway",
        Credentials::new("alice".to_owned(), "proxy secret".to_owned()),
    )
    .connect_over(
        UpstreamStream::plain(TcpStream::connect(address).await.unwrap()),
        NAMESPACE,
    )
    .await
    .expect("authenticate to the proxy");
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query through the proxy");
    assert!(os[0].text("Caption").unwrap().contains("Windows"));
    let winrm = client.get("Win32_Service", &[("Name", "WinRM")]).await.expect("get");
    assert_eq!(winrm.text("State"), Some("Running"));
    client.close().await.expect("close");
    let elapsed = start.elapsed();
    assert_eq!(dials.load(Ordering::SeqCst), 1, "one connection to the target");
    assert!(elapsed < std::time::Duration::from_secs(10), "{elapsed:?}");
}
