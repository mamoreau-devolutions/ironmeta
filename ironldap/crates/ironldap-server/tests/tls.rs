//! The `ironldap` client against the server over LDAPS and StartTLS, with a test CA: simple, NTLM and SASL
//! `EXTERNAL` binds.

#![expect(clippy::unwrap_used, reason = "test code")]

#[path = "common/memory.rs"]
mod memory;

use ironldap_connector::{Credentials, SspiPackage};
use ironldap_pdu::{BindRequest, ProtocolOp, ResultCode};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientCertificate, ClientConfig, TlsMode};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::Cert;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";

/// Certificates issued by a test CA, with their PKCS#8 keys.
struct Pki {
    ca: Vec<u8>,
    server_chain: Vec<Vec<u8>>,
    server_key: Vec<u8>,
    client: Vec<u8>,
    client_key: Vec<u8>,
}

/// A certificate for `name` issued by `ca`, and its key.
fn issue(ca: &Cert, ca_key: &PrivateKey, name: &str, dns_name: Option<&str>) -> (Vec<u8>, Vec<u8>) {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let builder = CertificateBuilder::new();
    builder
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .subject(DirectoryName::new_common_name(name), key.to_public_key().unwrap())
        .issuer_cert(ca, ca_key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256));
    if let Some(dns_name) = dns_name {
        builder.subject_alt_name(GeneralNames::new(GeneralName::new_dns_name(dns_name).unwrap()));
    }
    (builder.build().unwrap().to_der().unwrap(), key.to_pkcs8().unwrap())
}

/// A CA, a server certificate for `localhost`, and a client certificate.
fn certificates() -> Pki {
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("IronLDAP test CA"), &ca_key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .ca(true)
        .build()
        .unwrap();
    let (server, server_key) = issue(&ca, &ca_key, "localhost", Some("localhost"));
    let (client, client_key) = issue(&ca, &ca_key, "Admin", None);
    let ca = ca.to_der().unwrap();
    Pki {
        server_chain: vec![server, ca.clone()],
        ca,
        server_key,
        client,
        client_key,
    }
}

/// Starts the server with TLS; returns the certificates and the plain and LDAPS ports.
async fn start() -> (Pki, u16, u16) {
    let pki = certificates();
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec![b"user".to_vec()]),
                ("sAMAccountName", vec![b"admin".to_vec()]),
                ("userPassword", vec![PASSWORD.as_bytes().to_vec()]),
                ("userCertificate", vec![pki.client.clone()]),
            ],
        );
    let server = Server::new(directory, ServerConfig::default())
        .with_tls(pki.server_chain.clone(), pki.server_key.clone(), Some(pki.ca.clone()))
        .unwrap();
    let (plain, ldaps) = memory::serve(server);
    (pki, plain, ldaps)
}

fn config(ca: &[u8], port: u16, tls: TlsMode, auth: Auth) -> ClientConfig {
    let mut config = memory::client_config(port).with_tls(tls).with_auth(auth);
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

fn external(authorization_id: Option<&str>) -> Auth {
    Auth::External {
        authorization_id: authorization_id.map(String::from),
    }
}

#[tokio::test]
async fn tls() {
    let (pki, plain, ldaps) = start().await;
    for (port, mode) in [(plain, TlsMode::StartTls), (ldaps, TlsMode::Ldaps)] {
        let sicily = Auth::Sicily(Credentials::new("EXAMPLE\\admin", PASSWORD));
        for auth in [simple(), ntlm(), sicily] {
            let client = Client::connect(&config(&pki.ca, port, mode, auth)).await.unwrap();
            assert!(client.is_tls());
            assert!(!client.has_sasl_layer(), "TLS protects the connection");
            assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"), "{mode:?}");
            client.unbind().unwrap();
        }
    }

    // The server's certificate must chain to a trusted CA.
    let other = certificates();
    let error = Client::connect(&config(&other.ca, ldaps, TlsMode::Ldaps, simple())).await;
    assert!(error.is_err());
}

/// The application decides on the certificate: it can trust one that is not valid, or refuse one that is.
#[tokio::test]
async fn certificate_check() {
    use std::sync::{Arc, Mutex};

    use ironldap_tokio::{CertificateCheck, PresentedCertificate};

    let (pki, plain, ldaps) = start().await;
    let other = certificates();
    for (port, mode) in [(plain, TlsMode::StartTls), (ldaps, TlsMode::Ldaps)] {
        for (ca, is_valid) in [(Some(&pki.ca), true), (Some(&other.ca), false), (None, false)] {
            for accepts in [true, false] {
                let mut config = config(&pki.ca, port, mode, simple());
                config.tls_options.ca_certificate = ca.cloned();
                config.tls_options.exclude_system_roots = true;
                // The check goes first.
                config.tls_options.trust_server_certificate = true;
                let seen = Arc::new(Mutex::new(Vec::<PresentedCertificate>::new()));
                let shared = Arc::clone(&seen);
                config.tls_options.certificate_check = Some(CertificateCheck::new(move |presented| {
                    shared.lock().unwrap().push(presented.clone());
                    accepts
                }));
                let result = Client::connect(&config).await;
                assert_eq!(result.is_ok(), accepts, "{mode:?}, {is_valid}");
                let seen = seen.lock().unwrap();
                let presented = seen.last().unwrap();
                assert_eq!(presented.chain, pki.server_chain);
                assert_eq!(presented.error.is_none(), is_valid, "{:?}", presented.error);
            }
        }
    }
}

/// SASL `EXTERNAL` with a client certificate, over StartTLS and LDAPS.
#[tokio::test]
async fn external_bind() {
    let (pki, plain, ldaps) = start().await;
    let with_certificate = |port, mode, auth| {
        let mut config = config(&pki.ca, port, mode, auth);
        config.tls_options.client_certificate = Some(ClientCertificate {
            certificates: pki.client.clone(),
            private_key: pki.client_key.clone(),
        });
        config
    };
    for (port, mode) in [(plain, TlsMode::StartTls), (ldaps, TlsMode::Ldaps)] {
        let client = Client::connect(&with_certificate(port, mode, external(None)))
            .await
            .unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"), "{mode:?}");
        client.unbind().unwrap();
    }

    let authorized = format!("dn:{ADMIN}");
    let client = Client::connect(&with_certificate(ldaps, TlsMode::Ldaps, external(Some(&authorized))))
        .await
        .unwrap();
    client.unbind().unwrap();
    let error = Client::connect(&with_certificate(ldaps, TlsMode::Ldaps, external(Some("dn:CN=Other"))))
        .await
        .unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
        "{error}"
    );

    // Without a certificate (the client refuses this itself, so the bind goes out as a plain request).
    let client = Client::connect(&config(&pki.ca, ldaps, TlsMode::Ldaps, Auth::Anonymous))
        .await
        .unwrap();
    let bind = ProtocolOp::BindRequest(BindRequest::sasl("EXTERNAL", None));
    let response = client.request(bind, Vec::new()).await.unwrap();
    let ProtocolOp::BindResponse(response) = response.protocol_op else {
        panic!("expected a bind response");
    };
    assert_eq!(response.result.result_code, ResultCode::INAPPROPRIATE_AUTHENTICATION);
    client.unbind().unwrap();
}

/// Two referral hosts mapped to one address: the certificate must be good for each, not only for the first.
#[tokio::test]
async fn referral_connections_are_checked_by_name() {
    use std::sync::Arc;

    use ironldap_pdu::LdapUrl;
    use ironldap_tokio::ReferralFollower;

    let (pki, _, ldaps) = start().await;
    let mut template = config(&pki.ca, ldaps, TlsMode::Ldaps, simple());
    template.tls_options.server_name = None;
    let follower = ReferralFollower::new(template)
        .with_address_map(Arc::new(move |_: &str, _| (String::from("127.0.0.1"), ldaps)));
    let url = |host: &str| LdapUrl::parse(&format!("ldaps://{host}/{BASE}")).unwrap();
    follower.connect(&url("localhost")).await.unwrap();
    assert!(follower.connect(&url("other.example.com")).await.is_err());
}
