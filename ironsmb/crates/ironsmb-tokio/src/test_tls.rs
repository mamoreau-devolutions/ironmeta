//! TLS servers for the tests, and the key exchange groups their handshakes negotiate.

use std::sync::{Arc, Mutex, PoisonError};

use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, aws_lc_rs,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{Error, NamedGroup, ProtocolVersion};

/// A self-signed certificate for `localhost` and its PKCS #8 key, both DER.
pub(crate) fn certificate() -> (Vec<u8>, Vec<u8>) {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let name = GeneralName::new_dns_name("localhost").unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2100, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .subject_alt_name(GeneralNames::new(name))
        .build()
        .unwrap();
    (certificate.to_der().unwrap(), key.to_pkcs8().unwrap())
}

/// The default provider with one key exchange group only.
pub(crate) fn only(group: &'static dyn SupportedKxGroup) -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![group],
        ..aws_lc_rs::default_provider()
    }
}

/// A TLS 1.3 server, and its certificate.
pub(crate) fn server(provider: CryptoProvider) -> (rustls::ServerConfig, Vec<u8>) {
    let (certificate, key) = certificate();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    (config, certificate)
}

/// The groups whose key exchange was completed: what handshakes negotiated, whatever was configured. quinn does not
/// tell it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Negotiated(Arc<Mutex<Vec<NamedGroup>>>);

impl Negotiated {
    fn push(&self, group: NamedGroup) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push(group);
    }

    /// The groups negotiated since the last call.
    pub(crate) fn take(&self) -> Vec<NamedGroup> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// `provider`, with the same groups in the same order, recording those negotiated.
pub(crate) fn recording(mut provider: CryptoProvider) -> (CryptoProvider, Negotiated) {
    let negotiated = Negotiated::default();
    for group in &mut provider.kx_groups {
        let recorded = Recorded {
            group: *group,
            negotiated: negotiated.clone(),
        };
        *group = Box::leak(Box::new(recorded));
    }
    (provider, negotiated)
}

#[derive(Debug)]
struct Recorded {
    group: &'static dyn SupportedKxGroup,
    negotiated: Negotiated,
}

impl SupportedKxGroup for Recorded {
    /// The client's side: the server has yet to choose.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(Started {
            exchange: self.group.start()?,
            negotiated: self.negotiated.clone(),
        }))
    }

    /// The server's side: this is the group it chose.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let completed = self.group.start_and_complete(peer_pub_key)?;
        self.negotiated.push(completed.group);
        Ok(completed)
    }

    fn name(&self) -> NamedGroup {
        self.group.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.group.usable_for_version(version)
    }
}

struct Started {
    exchange: Box<dyn ActiveKeyExchange>,
    negotiated: Negotiated,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.exchange.group();
        let secret = self.exchange.complete(peer_pub_key)?;
        self.negotiated.push(group);
        Ok(secret)
    }

    /// The classical part of a hybrid group, offered as a share of its own.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.exchange.hybrid_component()
    }

    fn complete_hybrid_component(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let component = self.exchange.hybrid_component().map(|(group, _)| group);
        let secret = self.exchange.complete_hybrid_component(peer_pub_key)?;
        if let Some(group) = component {
            self.negotiated.push(group);
        }
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.exchange.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.exchange.group()
    }
}
