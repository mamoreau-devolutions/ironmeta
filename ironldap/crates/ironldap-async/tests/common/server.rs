//! The test server's directory, shared by the tests and the stand-in example.

use ironldap_server::Directory;

pub(crate) const BASE: &str = "DC=example,DC=com";
pub(crate) const ADMIN: &str = "CN=Admin,CN=Users,DC=example,DC=com";
pub(crate) const PASSWORD: &str = "P@ssw0rd";
/// The number of `CN=User{i}` entries.
pub(crate) const USERS: usize = 9;

/// The admin (`EXAMPLE\admin` for NTLM) and the users, under `CN=Users`.
pub(crate) fn directory() -> Directory {
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(format!("CN=Users,{BASE}"), [("objectClass", vec!["container"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec!["user"]),
                ("cn", vec!["Admin"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    for i in 0..USERS {
        directory = directory.with_entry(
            format!("CN=User{i},CN=Users,{BASE}"),
            [
                ("objectClass", vec!["user".to_owned()]),
                ("cn", vec![format!("User{i}")]),
            ],
        );
    }
    directory
}

/// A test CA and a certificate for `localhost` it issued: the CA (DER), the chain (leaf first, DER) and the
/// leaf's private key (PKCS#8 DER).
pub(crate) fn certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

    let validity = || (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("IronLDAP gateway test CA"), &ca_key)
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
