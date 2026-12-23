//! WinRmClient over HTTPS against ironwmi-server, with a test CA: NTLM bound to the certificate (channel
//! bindings checked by the server), unencrypted messages inside TLS.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::sync::Arc;

use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmClient};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

/// A test CA (DER), and a `localhost` certificate chain with its PKCS #8 key, signed with ECDSA and `hash`
/// (SHA-256 or SHA-384).
fn certificates(hash: HashAlgorithm) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    // The CA signs the server certificate: P-384 for SHA-384.
    let curve = if hash == HashAlgorithm::SHA2_384 {
        EcCurve::NistP384
    } else {
        EcCurve::NistP256
    };
    let ca_key = PrivateKey::generate_ec(curve).unwrap();
    let ca = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("IronWMI test CA"), &ca_key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(hash))
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let server = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .issuer_cert(&ca, &ca_key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(hash))
        .build()
        .unwrap();
    let ca = ca.to_der().unwrap();
    (ca.clone(), vec![server.to_der().unwrap(), ca], key.to_pkcs8().unwrap())
}

fn client_config(ca: &[u8]) -> Arc<rustls::ClientConfig> {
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

#[tokio::test(flavor = "multi_thread")]
async fn https_with_channel_bindings() {
    // SHA-256 and SHA-384 signatures: the binding hash follows the signature algorithm.
    for hash in [HashAlgorithm::SHA2_256, HashAlgorithm::SHA2_384] {
        let (ca, chain, key) = certificates(hash);
        let mut repository = Repository::new();
        repository.add(
            "root\\cimv2",
            Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("ironwmi TLS OS".into())),
        );
        let server = WinRmServer::start_tls(ServerConfig::with_user("alice", "s3cret!"), repository, chain, key)
            .await
            .unwrap();
        let host = format!("localhost:{}", server.address().port());
        let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned());
        let mut client = WinRmClient::connect_https(&host, credentials, "root\\cimv2", client_config(&ca))
            .await
            .unwrap_or_else(|e| panic!("connect over HTTPS ({hash:?}): {e}"));
        let os = client.query("SELECT * FROM Win32_OperatingSystem").await.unwrap();
        assert_eq!(os[0].text("Caption"), Some("ironwmi TLS OS"));
        client.close().await.unwrap();

        // A client that does not trust the CA does not connect.
        let (other_ca, ..) = certificates(HashAlgorithm::SHA2_256);
        let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned());
        assert!(
            WinRmClient::connect_https(&host, credentials, "root\\cimv2", client_config(&other_ca))
                .await
                .is_err()
        );
    }
}

/// TLS run outside the client, as Devolutions Gateway runs it on `/jet/fwd/tls`: the client never sees the
/// certificate and binds its authentication with the `tls-server-end-point` hash it is given. A server
/// requiring a channel binding (WinRM `CbtHardeningLevel` Strict) refuses NTLM without one, or with a wrong one.
#[tokio::test(flavor = "multi_thread")]
async fn channel_binding_without_the_certificate() {
    use ironwmi_server::compat::TokioIo;
    use ironwmi_winrm::{AuthPackage, NoKdc, Target};

    let (ca, chain, key) = certificates(HashAlgorithm::SHA2_256);
    // For a certificate signed with SHA-256, the end-point hash is its SHA-256 thumbprint.
    let thumbprint = HashAlgorithm::SHA2_256.digest(&chain[0]);
    let mut repository = Repository::new();
    repository.add(
        "root\\cimv2",
        Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("ironwmi CBT OS".into())),
    );
    let config = ServerConfig::with_user("alice", "s3cret!").requiring_channel_binding();
    let server = WinRmServer::start_tls(config, repository, chain, key).await.unwrap();
    let host = format!("localhost:{}", server.address().port());
    let connector = tokio_rustls::TlsConnector::from(client_config(&ca));
    let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned()).with_package(AuthPackage::Ntlm);
    let connect = async |server: &WinRmServer, target: Target| {
        let tcp = tokio::net::TcpStream::connect(server.address()).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(name, tcp).await.unwrap();
        ironwmi_winrm::WinRmClient::connect(TokioIo(tls), &target, &credentials, "root\\cimv2", &mut NoKdc).await
    };

    let error = Box::pin(connect(&server, Target::https(&host)))
        .await
        .expect_err("refused without a binding");
    assert!(error.to_string().contains("401"), "{error}");
    assert!(
        Box::pin(connect(&server, Target::https(&host).with_end_point_hash(vec![0; 32])))
            .await
            .is_err(),
        "refused with a wrong binding"
    );
    let mut client = Box::pin(connect(&server, Target::https(&host).with_end_point_hash(thumbprint)))
        .await
        .expect("accepted with the thumbprint as the binding");
    let os = client.query("SELECT * FROM Win32_OperatingSystem").await.unwrap();
    assert_eq!(os[0].text("Caption"), Some("ironwmi CBT OS"));
    client.close().await.unwrap();

    // The same unbound client, accepted by a server that does not require a binding.
    let (_, chain, key) = certificates(HashAlgorithm::SHA2_256);
    let lenient = WinRmServer::start_tls(
        ServerConfig::with_user("alice", "s3cret!"),
        Repository::new(),
        chain,
        key,
    )
    .await
    .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth(),
    ));
    let tcp = tokio::net::TcpStream::connect(lenient.address()).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let target = Target::https(&format!("localhost:{}", lenient.address().port()));
    Box::pin(ironwmi_winrm::WinRmClient::connect(
        TokioIo(tls),
        &target,
        &credentials,
        "root\\cimv2",
        &mut NoKdc,
    ))
    .await
    .expect("accepted without a binding when none is required")
    .close()
    .await
    .unwrap();
}

/// Accepts any server certificate (the lenient server's CA is not kept).
#[derive(Debug)]
struct AnyCertificate;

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
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client that opens the TLS port and never starts the handshake used to hold the connection forever: the
/// idle timeout covers the handshake too.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_client_is_dropped_before_the_handshake() {
    use tokio::io::AsyncReadExt as _;

    let (_ca, chain, key) = certificates(HashAlgorithm::SHA2_256);
    let mut config = ServerConfig::with_user("alice", "s3cret!");
    config.idle_timeout = Some(std::time::Duration::from_millis(300));
    let server = WinRmServer::start_tls(config, Repository::new(), chain, key)
        .await
        .unwrap();
    let mut tcp = tokio::net::TcpStream::connect(server.address()).await.unwrap();
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut byte))
        .await
        .expect("the server closes the connection");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
}

/// The server's HTTPS (also the proxy's client leg, `WinRmProxy::bind_tls`) negotiates TLS 1.3 with the hybrid
/// post-quantum X25519MLKEM768 key exchange when the client offers it, and falls back to a classical group with a
/// client that does not.
#[tokio::test(flavor = "multi_thread")]
async fn post_quantum_key_exchange_by_default() {
    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

    let (ca, chain, key) = certificates(HashAlgorithm::SHA2_256);
    let mut repository = Repository::new();
    repository.add(
        "root\\cimv2",
        Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("ironwmi TLS OS".into())),
    );
    let server = WinRmServer::start_tls(ServerConfig::with_user("alice", "s3cret!"), repository, chain, key)
        .await
        .unwrap();
    let address = server.address();
    let handshake = |config: Arc<rustls::ClientConfig>| async move {
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .unwrap();
        let (_, connection) = tls.get_ref();
        (
            connection.protocol_version(),
            connection.negotiated_key_exchange_group().map(|g| g.name()),
        )
    };
    assert_eq!(
        handshake(client_config(&ca)).await,
        (Some(rustls::ProtocolVersion::TLSv1_3), Some(NamedGroup::X25519MLKEM768))
    );

    // A classical-only client gets X25519, and WinRM works over it.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(ca.clone())).unwrap();
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519];
    let classical = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    assert_eq!(handshake(Arc::clone(&classical)).await.1, Some(NamedGroup::X25519));
    let host = format!("localhost:{}", server.address().port());
    let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned());
    let mut client = WinRmClient::connect_https(&host, credentials, "root\\cimv2", classical)
        .await
        .unwrap();
    let os = client.query("SELECT * FROM Win32_OperatingSystem").await.unwrap();
    assert_eq!(os[0].text("Caption"), Some("ironwmi TLS OS"));
}

/// What makes the server close a connection by itself.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ending {
    /// The last request that it takes on a connection.
    LastRequest,
    /// Something that is not HTTP.
    Refusal,
    /// A request that does not come to its end in time.
    TimeLimit,
}

/// Answers with as much as its own number of octets.
struct Big(usize);

impl ironwmi_server::Service for Big {
    fn session(&self, _user: &str) -> Box<dyn ironwmi_server::Session> {
        Box::new(Big(self.0))
    }
}

impl ironwmi_server::Session for Big {
    fn respond<'a>(&'a mut self, _envelope: &'a str) -> ironwmi_server::BoxFuture<'a, String> {
        Box::pin(async { "x".repeat(self.0) })
    }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for S {}

/// A socket that is closed with something left to read, or that gets something afterwards, resets the connection, and what
/// the client did not read yet is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_is_behind_gets_the_last_answer() {
    use core::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const ANSWER: usize = 900_000;

    let (ca, chain, key) = certificates(HashAlgorithm::SHA2_256);
    let tls_client = tokio_rustls::TlsConnector::from(client_config(&ca));
    for (tls, ending) in [false, true]
        .into_iter()
        .flat_map(|tls| [Ending::LastRequest, Ending::Refusal, Ending::TimeLimit].map(|ending| (tls, ending)))
    {
        let mut config = ServerConfig::with_user("alice", "s3cret!");
        config.allow_basic = true;
        config.allow_unencrypted = true;
        config.requests_per_connection = (ending == Ending::LastRequest).then_some(1);
        if ending == Ending::TimeLimit {
            config.idle_timeout = Some(Duration::from_secs(1));
        }
        let address = ([127, 0, 0, 1], 0).into();
        let service = Arc::new(Big(ANSWER));
        let server = if tls {
            WinRmServer::bind_service_tls(address, config, service, chain.clone(), key.clone()).await
        } else {
            WinRmServer::bind_service(address, config, service).await
        }
        .unwrap();

        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let tcp = socket.connect(server.address()).await.unwrap();
        let stream: Box<dyn Stream> = if tls {
            Box::new(tls_client.connect("localhost".try_into().unwrap(), tcp).await.unwrap())
        } else {
            Box::new(tcp)
        };
        let (mut reader, mut writer) = tokio::io::split(stream);
        // Goes on sending, whatever the server does.
        let sending = tokio::spawn(async move {
            // alice:s3cret!
            let request =
                "POST /wsman HTTP/1.1\r\nAuthorization: Basic YWxpY2U6czNjcmV0IQ==\r\nContent-Length: 1\r\n\r\nx";
            writer.write_all(request.as_bytes()).await.unwrap();
            if ending == Ending::Refusal {
                writer.write_all(b"HELLO\r\n\r\n").await.unwrap();
            }
            while writer.write_all(&[b'x'; 100]).await.is_ok() && writer.flush().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let (mut buffer, mut answer) = (vec![0; 16 * 1024], Vec::new());
        let end = loop {
            match reader.read(&mut buffer).await {
                Ok(0) => break Ok(()),
                Ok(count) => answer.extend_from_slice(&buffer[..count]),
                Err(error) => break Err(error),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        sending.abort();
        let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body = &answer[head..];
        let next = body.windows(9).position(|w| w == b"HTTP/1.1 ");
        assert_eq!(next.unwrap_or(body.len()), ANSWER, "TLS {tls}, {ending:?}: {end:?}");
        // The refusal is the last thing that comes.
        let refused = next.is_some_and(|next| body[next..].starts_with(b"HTTP/1.1 400 "));
        assert_eq!(refused, ending == Ending::Refusal, "TLS {tls}, {ending:?}");
        // With TLS, the end is announced too.
        end.unwrap_or_else(|error| panic!("TLS {tls}, {ending:?}: {error}"));
    }
}
