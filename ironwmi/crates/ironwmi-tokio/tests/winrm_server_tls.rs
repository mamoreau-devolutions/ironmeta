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
