//! Robust connections: a client whose connection is lost gets the answer of its request all the same, and the request runs
//! once. Straight to the test server, and through the proxy, which does it on each side.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironwmi_proxy::{AllowAll, WinRmProxy};
use ironwmi_server::{CredSspService, Repository, RobustConnections, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, UpstreamStream, WinRmClient, WinRmConnector};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::DirectoryName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const NAMESPACE: &str = "root\\cimv2";
const PASSWORD: &str = "s3cret!";

/// How the client authenticates, and what protects the messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Ntlm,
    Digest,
    CredSsp,
    Https,
}

const WAYS: [Way; 4] = [Way::Ntlm, Way::Digest, Way::CredSsp, Way::Https];

struct Certificate {
    chain: Vec<Vec<u8>>,
    key: Vec<u8>,
}

fn certificate() -> Certificate {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    Certificate {
        chain: vec![certificate.to_der().unwrap()],
        key: key.to_pkcs8().unwrap(),
    }
}

/// A server that counts the calls of a method, or a proxy to it.
enum Host {
    Server(WinRmServer),
    Proxy(WinRmProxy),
}

impl Host {
    fn address(&self) -> SocketAddr {
        match self {
            Self::Server(server) => server.address(),
            Self::Proxy(proxy) => proxy.address(),
        }
    }
}

fn config(way: Way, is_robust: bool, certificate: &Certificate) -> ServerConfig {
    let mut config = ServerConfig::with_user("alice", PASSWORD);
    config.robust = is_robust.then(RobustConnections::new);
    match way {
        Way::Ntlm | Way::Https => {}
        Way::Digest => (config.allow_digest, config.allow_unencrypted) = (true, true),
        Way::CredSsp => {
            config.credssp = Some(CredSspService::new(certificate.chain.clone(), certificate.key.clone()).unwrap());
        }
    }
    config
}

async fn server(way: Way, is_robust: bool, calls: &Arc<AtomicUsize>) -> Host {
    let mut repository = Repository::new();
    let process = Instance::new("Win32_Process", "").with("Handle", Value::Text("4".into()));
    repository.add(NAMESPACE, process);
    let calls = Arc::clone(calls);
    let create = move |_: Option<&Instance>, _: &Instance| {
        let number = calls.fetch_add(1, Ordering::SeqCst) + 1;
        // More than one part of CredSSP.
        Ok(vec![
            ("ReturnValue".into(), Value::Text(number.to_string())),
            ("Text".into(), Value::Text("x".repeat(20_000))),
        ])
    };
    repository.on_method(NAMESPACE, "Win32_Process", "Create", Box::new(create));
    let certificate = certificate();
    let config = config(way, is_robust, &certificate);
    Host::Server(if way == Way::Https {
        WinRmServer::start_tls(config, repository, certificate.chain, certificate.key)
            .await
            .unwrap()
    } else {
        WinRmServer::start(config, repository).await.unwrap()
    })
}

async fn proxy(way: Way, upstream: WinRmConnector) -> Host {
    let certificate = certificate();
    let config = config(way, true, &certificate);
    Host::Proxy(if way == Way::Https {
        let address = "127.0.0.1:0".parse().unwrap();
        WinRmProxy::bind_tls(address, config, upstream, AllowAll, certificate.chain, certificate.key)
            .await
            .unwrap()
    } else {
        WinRmProxy::start(config, upstream, AllowAll).await.unwrap()
    })
}

/// A request that did not arrive yet, and the connection to the host that it is on.
type Held = (TcpStream, Vec<u8>);

/// The network between a client and a host: it loses the answer, and the connection, as many times as it is told. Or it loses
/// the connection before a request arrives, and [`Network::release`] brings that to the host later.
#[derive(Clone, Default)]
struct Network {
    losses: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    holds: Arc<AtomicBool>,
    held: Arc<Mutex<Option<Held>>>,
}

impl Network {
    async fn connect(self, address: SocketAddr) -> std::io::Result<UpstreamStream> {
        let mut server = TcpStream::connect(address).await?;
        self.connections.fetch_add(1, Ordering::SeqCst);
        let (near, mut far) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let (mut up, mut down) = (vec![0; 1 << 16], vec![0; 1 << 16]);
            let mut is_authenticated = false;
            loop {
                tokio::select! {
                    count = far.read(&mut up) => match count {
                        Ok(count @ 1..) if count > 1000 && self.holds.swap(false, Ordering::SeqCst) => {
                            let mut request = up[..count].to_vec();
                            let quiet = Duration::from_millis(200);
                            while let Ok(Ok(count @ 1..)) = tokio::time::timeout(quiet, far.read(&mut up)).await {
                                request.extend_from_slice(&up[..count]);
                            }
                            *self.held.lock().unwrap() = Some((server, request));
                            return;
                        }
                        Ok(count @ 1..) if server.write_all(&up[..count]).await.is_ok() => {
                            // Not the answers of the authentication.
                            is_authenticated |= count > 1000;
                        }
                        _ => return,
                    },
                    count = server.read(&mut down) => match count {
                        Ok(count @ 1..) => {
                            if is_authenticated && self.losses.load(Ordering::SeqCst) > 0 {
                                self.losses.fetch_sub(1, Ordering::SeqCst);
                                return;
                            }
                            if far.write_all(&down[..count]).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    },
                }
            }
        });
        Ok(UpstreamStream::plain(near))
    }

    /// The request that was on its way arrives, and the host answers it.
    async fn release(&self) {
        let (mut server, request) = self.held.lock().unwrap().take().expect("a request");
        server.write_all(&request).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(20), server.read(&mut [0; 1024])).await;
        assert!(answer.expect("no answer").is_ok_and(|count| count > 0));
    }
}

/// Trusts any certificate: these tests are not about it.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn connector(way: Way, host: &Host, network: &Network) -> WinRmConnector {
    let credentials = Credentials::new("alice".to_owned(), PASSWORD.to_owned());
    let connector = match way {
        Way::Ntlm => WinRmConnector::http("localhost", credentials),
        Way::Digest => WinRmConnector::http("localhost", credentials).with_digest(),
        Way::CredSsp => WinRmConnector::credssp("localhost", credentials).allow_ntlm_delegation(),
        Way::Https => {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
                .with_no_client_auth();
            WinRmConnector::https("localhost", credentials, Arc::new(tls))
        }
    };
    let (address, network) = (host.address(), network.clone());
    connector.with_dialer(move || network.clone().connect(address))
}

/// Calls the method, which tells how many times it ran.
async fn create(client: &mut WinRmClient) -> ironwmi_tokio::Result<String> {
    let input = [("CommandLine", Value::Text("x".into()))];
    let output = client.invoke("Win32_Process", &[], "Create", &input).await?;
    Ok(output.text("ReturnValue").unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_is_asked_for_again() {
    for way in WAYS {
        let calls = Arc::default();
        let network = Network::default();
        let server = server(way, true, &calls).await;
        let connector = connector(way, &server, &network).with_robust_connections();
        let mut client = connector.connect(NAMESPACE).await.unwrap();
        // The client learns that the server can do it.
        assert_eq!(create(&mut client).await.unwrap(), "1", "{way:?}");
        for (losses, number) in [(1, "2"), (0, "3"), (3, "4")] {
            network.losses.store(losses, Ordering::SeqCst);
            assert_eq!(create(&mut client).await.unwrap(), number, "{way:?}, {losses}");
        }
        assert_eq!(network.losses.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 4, "{way:?}");
        // The first one, one for each loss, and one after "2": the one that brought a repeated answer is not used again.
        assert_eq!(network.connections.load(Ordering::SeqCst), 6, "{way:?}");
        assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 1);
    }
}

// The connection is lost before the server read the request, which arrives after the client has the answer of its repetition,
// and another one.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_arrives_late_does_not_run_again() {
    for way in WAYS {
        let calls = Arc::default();
        let network = Network::default();
        let server = server(way, true, &calls).await;
        let connector = connector(way, &server, &network).with_robust_connections();
        let mut client = connector.connect(NAMESPACE).await.unwrap();
        assert_eq!(create(&mut client).await.unwrap(), "1", "{way:?}");
        network.holds.store(true, Ordering::SeqCst);
        assert_eq!(create(&mut client).await.unwrap(), "2", "{way:?}");
        assert_eq!(create(&mut client).await.unwrap(), "3", "{way:?}");
        network.release().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3, "{way:?}");
        assert_eq!(create(&mut client).await.unwrap(), "4", "{way:?}");
    }
}

// It could run twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_not_sent_again_otherwise() {
    for (is_robust, is_asked, is_first) in [(false, true, false), (true, false, false), (true, true, true)] {
        let calls = Arc::default();
        let network = Network::default();
        let server = server(Way::Ntlm, is_robust, &calls).await;
        let mut connector = connector(Way::Ntlm, &server, &network);
        if is_asked {
            connector = connector.with_robust_connections();
        }
        let mut client = connector.connect(NAMESPACE).await.unwrap();
        if !is_first {
            create(&mut client).await.unwrap();
        }
        let before = calls.load(Ordering::SeqCst);
        network.losses.store(1, Ordering::SeqCst);
        create(&mut client).await.unwrap_err();
        assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        // The next one has a new connection.
        create(&mut client).await.unwrap();
        assert_eq!(network.connections.load(Ordering::SeqCst), 2);
    }
}

// Another server than the one that said it can do this answers, one that has not seen the request.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_cannot_tell_does_not_run_the_request() {
    let (first_calls, second_calls) = (Arc::default(), Arc::default());
    let network = Network::default();
    let first = server(Way::Ntlm, true, &first_calls).await;
    let second = server(Way::Ntlm, false, &second_calls).await;
    let (first_address, second_address) = (first.address(), second.address());
    let dialed = AtomicUsize::new(0);
    let (dialer, credentials) = (
        network.clone(),
        Credentials::new("alice".to_owned(), PASSWORD.to_owned()),
    );
    let connector = WinRmConnector::http("localhost", credentials)
        .with_robust_connections()
        .with_dialer(move || {
            let is_first = dialed.fetch_add(1, Ordering::SeqCst) == 0;
            dialer
                .clone()
                .connect(if is_first { first_address } else { second_address })
        });
    let mut client = connector.connect(NAMESPACE).await.unwrap();
    create(&mut client).await.unwrap();
    network.losses.store(1, Ordering::SeqCst);
    let error = create(&mut client).await.unwrap_err();
    assert!(!matches!(error, ironwmi_tokio::Error::WsMan(_)), "{error}");
    assert_eq!(second_calls.load(Ordering::SeqCst), 0);
    create(&mut client).await.unwrap();
}

// Windows does not keep the answers of these.
#[tokio::test(flavor = "multi_thread")]
async fn a_subscription_is_not_asked_for_again() {
    let calls = Arc::default();
    let network = Network::default();
    let server = server(Way::Ntlm, true, &calls).await;
    let connector = connector(Way::Ntlm, &server, &network).with_robust_connections();
    let mut client = connector.connect(NAMESPACE).await.unwrap();
    create(&mut client).await.unwrap();
    network.losses.store(1, Ordering::SeqCst);
    let query = "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'";
    client.subscribe(query).await.unwrap_err();
}

#[tokio::test(flavor = "multi_thread")]
async fn through_the_proxy() {
    for way in WAYS {
        let calls = Arc::default();
        let (outside, inside) = (Network::default(), Network::default());
        let server = server(Way::Ntlm, true, &calls).await;
        let proxy = proxy(way, connector(Way::Ntlm, &server, &inside).with_robust_connections()).await;
        let connector = connector(way, &proxy, &outside).with_robust_connections();
        let mut client = connector.connect(NAMESPACE).await.unwrap();
        assert_eq!(create(&mut client).await.unwrap(), "1", "{way:?}");
        for (out, inner, number) in [(1, 0, "2"), (0, 1, "3"), (2, 2, "4")] {
            outside.losses.store(out, Ordering::SeqCst);
            inside.losses.store(inner, Ordering::SeqCst);
            assert_eq!(create(&mut client).await.unwrap(), number, "{way:?}, {out}, {inner}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4, "{way:?}");
    }
}
