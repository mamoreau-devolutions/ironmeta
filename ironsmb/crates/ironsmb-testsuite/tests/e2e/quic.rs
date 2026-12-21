//! SMB over QUIC ([MS-SMB2] 2.1): SMB 3.1.1 on a QUIC stream, the server authenticated by its certificate.

use ironsmb_server::{Dialect, Server, ServerConfig, ServerHandle, Share, User};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, QuicOptions};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tempfile::TempDir;

use crate::common::{PASSWORD, SHARE, USER, credentials, init_tracing, pattern};

/// A self-signed certificate for `name` and its PKCS #8 key, both DER.
fn certificate(name: &str) -> (Vec<u8>, Vec<u8>) {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).expect("key");
    let certificate = CertificateBuilder::new()
        .validity(
            UtcDate::ymd(2020, 1, 1).expect("date"),
            UtcDate::ymd(2100, 1, 1).expect("date"),
        )
        .self_signed(DirectoryName::new_common_name(name), &key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name(name).expect("DNS name")))
        .build()
        .expect("certificate");
    (
        certificate.to_der().expect("certificate DER"),
        key.to_pkcs8().expect("key DER"),
    )
}

/// A server listening on TCP and QUIC, with its certificate (for `localhost`).
async fn server() -> (ServerHandle, Vec<u8>, TempDir) {
    server_with(|config| config).await
}

async fn server_with(configure: impl FnOnce(ServerConfig) -> ServerConfig) -> (ServerHandle, Vec<u8>, TempDir) {
    init_tracing();
    let dir = tempfile::tempdir().expect("temporary directory");
    let config = configure(
        ServerConfig::default()
            .with_user(User::new(USER, PASSWORD))
            .with_share(Share::new(SHARE, dir.path())),
    );
    let (certificate, key) = certificate("localhost");
    let server = Server::bind("127.0.0.1:0", config)
        .await
        .expect("bind")
        .with_quic("127.0.0.1:0".parse().expect("address"), vec![certificate.clone()], key)
        .expect("QUIC endpoint");
    (server.spawn(), certificate, dir)
}

fn trusting(certificate: &[u8]) -> QuicOptions {
    QuicOptions::default()
        .with_ca_certificate(certificate.to_vec())
        .with_exclude_system_roots(true)
}

#[tokio::test]
async fn files_over_quic() {
    let (server, certificate, dir) = server().await;
    let addr = server.quic_addr().expect("QUIC address");
    for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
        let config = ClientConfig {
            encryption,
            ..crate::common::patient(ClientConfig::default())
        };
        let client = Client::connect_quic(addr, "localhost", config, &trusting(&certificate))
            .await
            .expect("connect over QUIC");
        assert_eq!(client.connection_info().dialect, Dialect::SMB_3_1_1);
        let session = client.authenticate(&credentials()).await.expect("authenticate");
        let tree = session.tree_connect(SHARE).await.expect("tree connect");
        let data = pattern(3 << 20, 5);
        let name = format!("quic-{encryption:?}.bin");
        tree.write_file(&name, &data).await.expect("write");
        assert!(tree.read_file(&name).await.expect("read") == data);
        assert!(std::fs::read(dir.path().join(&name)).expect("local read") == data);
        session.logoff().await.expect("logoff");
    }
}

#[tokio::test]
async fn quic_checks_the_server_certificate() {
    let (handle, served, _dir) = server().await;
    let addr = handle.quic_addr().expect("QUIC address");
    // Another certificate is not the server's.
    let (other, _) = certificate("localhost");
    let error = Client::connect_quic(
        addr,
        "localhost",
        crate::common::patient(ClientConfig::default()),
        &trusting(&other),
    )
    .await
    .expect_err("an untrusted certificate");
    assert!(error.to_string().to_lowercase().contains("certificate"), "{error}");
    // Nor is a name the certificate does not carry.
    let error = Client::connect_quic(
        addr,
        "elsewhere",
        crate::common::patient(ClientConfig::default()),
        &trusting(&served),
    )
    .await
    .expect_err("a name not in the certificate");
    assert!(error.to_string().to_lowercase().contains("certificate"), "{error}");
}

#[tokio::test]
async fn quic_needs_smb_3_1_1() {
    let (server, certificate, _dir) = server().await;
    let addr = server.quic_addr().expect("QUIC address");
    let config =
        crate::common::patient(ClientConfig::default()).with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_3_0_2);
    let error = Client::connect_quic(addr, "localhost", config, &trusting(&certificate))
        .await
        .expect_err("SMB 3.0.2 over QUIC");
    assert!(error.to_string().contains("3.1.1"), "{error}");
}

/// SMB2_TRANSPORT_CAPABILITIES ([MS-SMB2] 2.2.3.1.5): over QUIC, a server that accepts the client's offer leaves
/// sessions and shares unencrypted, even those configured to be; one that does not, or a client that does not
/// offer, keeps SMB encryption.
#[tokio::test]
async fn quic_security_replaces_smb_encryption() {
    for accepting in [true, false] {
        let (server, certificate, dir) = server_with(|mut config| {
            config.encrypt_sessions = true;
            config.disable_encryption_over_secure_transport = accepting;
            config.with_share(Share::new("secret", std::env::temp_dir()).encrypted())
        })
        .await;
        let addr = server.quic_addr().expect("QUIC address");
        for offering in [true, false] {
            let options = trusting(&certificate).with_accept_transport_security(offering);
            let client = Client::connect_quic(
                addr,
                "localhost",
                crate::common::patient(ClientConfig::default()),
                &options,
            )
            .await
            .expect("connect over QUIC");
            let skipped = accepting && offering;
            assert_eq!(
                client.connection_info().accept_transport_security,
                skipped,
                "accepting {accepting}, offering {offering}"
            );
            let session = client.authenticate(&credentials()).await.expect("authenticate");
            assert_eq!(
                session.is_encrypted(),
                !skipped,
                "accepting {accepting}, offering {offering}"
            );
            let tree = session.tree_connect(SHARE).await.expect("tree connect");
            let name = format!("transport-{accepting}-{offering}.bin");
            tree.write_file(&name, b"over QUIC").await.expect("write");
            assert_eq!(std::fs::read(dir.path().join(&name)).expect("local read"), b"over QUIC");
            let secret = session.tree_connect("secret").await.expect("tree connect");
            assert_eq!(
                secret.is_encrypted(),
                !skipped,
                "accepting {accepting}, offering {offering}"
            );
            session.logoff().await.expect("logoff");
        }
        // Not offered over TCP, whatever the server accepts.
        let client = Client::connect(
            server.local_addr(),
            "localhost",
            crate::common::patient(ClientConfig::default()),
        )
        .await
        .expect("connect over TCP");
        assert!(!client.connection_info().accept_transport_security);
        let session = client.authenticate(&credentials()).await.expect("authenticate");
        assert!(session.is_encrypted());
    }
}

/// Client access control: a server that asks for a client certificate lets in only the clients whose certificate
/// chains to its roots.
#[tokio::test]
async fn client_certificates() {
    init_tracing();
    let dir = tempfile::tempdir().expect("temporary directory");
    let config = ServerConfig::default()
        .with_user(User::new(USER, PASSWORD))
        .with_share(Share::new(SHARE, dir.path()));
    let (server_certificate, key) = certificate("localhost");
    let (client_certificate, client_key) = certificate("client");
    let (stranger, stranger_key) = certificate("stranger");
    let server = Server::bind("127.0.0.1:0", config)
        .await
        .expect("bind")
        .with_quic_client_auth(
            "127.0.0.1:0".parse().expect("address"),
            vec![server_certificate.clone()],
            key,
            vec![client_certificate.clone()],
        )
        .expect("QUIC endpoint")
        .spawn();
    let addr = server.quic_addr().expect("QUIC address");

    let connect = |options: QuicOptions| async move {
        let client = Client::connect_quic(
            addr,
            "localhost",
            crate::common::patient(ClientConfig::default()),
            &options,
        )
        .await?;
        let session = client.authenticate(&credentials()).await?;
        session.tree_connect(SHARE).await
    };
    let refused = connect(trusting(&server_certificate)).await;
    assert!(refused.is_err(), "no client certificate");
    let refused = connect(trusting(&server_certificate).with_client_certificate(vec![stranger], stranger_key)).await;
    assert!(refused.is_err(), "a certificate the server does not trust");

    let tree = connect(trusting(&server_certificate).with_client_certificate(vec![client_certificate], client_key))
        .await
        .expect("a trusted client certificate");
    let data = pattern(100_000, 8);
    tree.write_file("authenticated.bin", &data).await.expect("write");
    assert!(tree.read_file("authenticated.bin").await.expect("read") == data);
}

/// A client connected over QUIC connects again over QUIC, with the same options: by itself to reclaim a durable
/// handle whose connection was lost ([MS-SMB2] 3.2.4.4), or when asked.
#[tokio::test]
async fn reconnects_over_quic() {
    use ironsmb_tokio::OpenOptions;
    use ironsmb_tokio::pdu::oplock::LeaseState;

    let (server, certificate, _dir) = server_with(|mut config| {
        config.disable_encryption_over_secure_transport = true;
        config
    })
    .await;
    let addr = server.quic_addr().expect("QUIC address");
    let options = trusting(&certificate).with_accept_transport_security(true);
    let client = Client::connect_quic(
        addr,
        "localhost",
        crate::common::patient(ClientConfig::default()),
        &options,
    )
    .await
    .expect("connect over QUIC");
    assert!(client.can_reconnect());
    let again = client.reconnect().await.expect("reconnect");
    assert_eq!(again.connection_info().dialect, Dialect::SMB_3_1_1);
    assert!(again.connection_info().accept_transport_security, "the same options");

    let tree = client
        .authenticate(&credentials())
        .await
        .expect("authenticate")
        .tree_connect(SHARE)
        .await
        .expect("tree connect");
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .lease(LeaseState::RWH)
        .durable(true);
    let file = tree.open("durable.bin", &options).await.expect("open");
    file.write_all_at(0, b"before").await.expect("write");
    let old_id = file.file_id();

    server.close_connections();
    file.write_all_at(6, b" and after").await.expect("write after the loss");
    assert_eq!(file.read_to_end().await.expect("read"), b"before and after");
    assert_ne!(file.file_id(), old_id, "reclaimed on a new connection");
    assert!(
        file.tree()
            .session()
            .client()
            .connection_info()
            .accept_transport_security
    );
    file.close().await.expect("close");
}
