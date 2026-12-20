//! The `ironldap` client against the server over LDAPS and StartTLS, with a test CA.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironldap_connector::{Credentials, SspiPackage};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, TlsMode};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";

/// A CA certificate, and the server's chain and PKCS#8 key, for `localhost`.
fn certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let signature = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let (from, to) = (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(from.clone(), to.clone())
        .self_signed(DirectoryName::new_common_name("IronLDAP test CA"), &ca_key)
        .signature_hash_type(signature)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let server = CertificateBuilder::new()
        .validity(from, to)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .signature_hash_type(signature)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .build()
        .unwrap();
    (
        ca.to_der().unwrap(),
        vec![server.to_der().unwrap(), ca.to_der().unwrap()],
        key.to_pkcs8().unwrap(),
    )
}

/// Starts the server with TLS; returns the CA certificate and the plain and LDAPS ports.
async fn start() -> (Vec<u8>, u16, u16) {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    let (ca, chain, key) = certificates();
    let server = Server::new(directory, ServerConfig::default())
        .with_tls(chain, key)
        .unwrap();
    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ldaps = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ports = (plain.local_addr().unwrap().port(), ldaps.local_addr().unwrap().port());
    let other = server.clone();
    tokio::spawn(async move { server.listen(plain).await });
    tokio::spawn(async move { other.listen_ldaps(ldaps).await });
    (ca, ports.0, ports.1)
}

fn config(ca: &[u8], port: u16, tls: TlsMode, auth: Auth) -> ClientConfig {
    let mut config = ClientConfig::new("127.0.0.1")
        .with_port(port)
        .with_tls(tls)
        .with_auth(auth);
    config.tls_options.server_name = Some(String::from("localhost"));
    config.tls_options.ca_certificate = Some(ca.to_vec());
    config
}

fn simple() -> Auth {
    Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    }
}

fn ntlm() -> Auth {
    Auth::Sasl(Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm))
}

#[tokio::test]
async fn tls() {
    let (ca, plain, ldaps) = start().await;
    for (port, mode) in [(plain, TlsMode::StartTls), (ldaps, TlsMode::Ldaps)] {
        for auth in [simple(), ntlm()] {
            let client = Client::connect(&config(&ca, port, mode, auth)).await.unwrap();
            assert!(client.is_tls());
            assert!(!client.has_sasl_layer(), "TLS protects the connection");
            assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"), "{mode:?}");
            client.unbind().unwrap();
        }
    }

    // The server's certificate must chain to a trusted CA.
    let (other_ca, _, _) = certificates();
    let error = Client::connect(&config(&other_ca, ldaps, TlsMode::Ldaps, simple())).await;
    assert!(error.is_err());
}
