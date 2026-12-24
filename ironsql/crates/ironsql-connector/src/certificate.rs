//! Certificate pinning: the SHA-256 thumbprint of a server certificate, and the public key its handshake
//! signatures are checked with.
//!
//! A pin replaces chain and host name validation: the server is trusted when its certificate is the pinned one and
//! it proves it holds that certificate's private key (the TLS handshake signature, checked against the key of the
//! certificate). The key is read with a minimal DER walk, which also takes the X.509 v1 certificates SQL Server
//! generates for itself.

use core::fmt;
use core::pin::Pin;
use std::sync::Arc;

use picky::hash::HashAlgorithm;

/// A server certificate that did not pass validation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UntrustedCertificate {
    /// The name the certificate should be for.
    pub server_name: String,
    /// What the server sent, in DER: its certificate, then those of its issuers, if any.
    pub chain: Vec<Vec<u8>>,
    /// What is wrong with it, in words.
    pub reason: String,
}

impl UntrustedCertificate {
    pub fn new(server_name: String, chain: Vec<Vec<u8>>, reason: String) -> Self {
        Self {
            server_name,
            chain,
            reason,
        }
    }
}

type Answer = Pin<Box<dyn Future<Output = bool> + Send>>;

/// The application's answer about a server certificate that did not pass validation, such as its user's: true connects.
///
/// The server has proved that it holds the certificate's key when the question comes, and nothing was sent to it yet. An
/// application that remembers a yes had better remember the [`sha256`] of the certificate, and for this server only.
#[derive(Clone)]
pub struct CertificateValidation(Arc<dyn Fn(UntrustedCertificate) -> Answer + Send + Sync>);

impl CertificateValidation {
    pub fn new<F, Fut>(ask: F) -> Self
    where
        F: Fn(UntrustedCertificate) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        Self(Arc::new(move |certificate| Box::pin(ask(certificate))))
    }

    pub async fn ask(&self, certificate: UntrustedCertificate) -> bool {
        (self.0)(certificate).await
    }
}

impl fmt::Debug for CertificateValidation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertificateValidation")
    }
}

/// The `tls-server-end-point` channel binding data of a server certificate (RFC 5929 section 4.1): its hash with
/// the hash algorithm of its signature, SHA-256 when that is MD5 or SHA-1 or cannot be determined.
pub fn tls_server_end_point(der: &[u8]) -> Vec<u8> {
    use picky::hash::HashAlgorithm;
    use picky::signature::SignatureAlgorithm;

    let signature = picky::x509::Cert::from_der(der)
        .ok()
        .and_then(|cert| SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm()).ok());
    let hash = match signature.map(|signature| signature.hash_algorithm()) {
        None | Some(HashAlgorithm::MD5 | HashAlgorithm::SHA1) => HashAlgorithm::SHA2_256,
        Some(hash) => hash,
    };
    hash.digest(der)
}

/// The SHA-256 hash of a DER certificate, the thumbprint a pin compares.
pub fn sha256(der: &[u8]) -> [u8; 32] {
    let digest = HashAlgorithm::SHA2_256.digest(der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Parses a SHA-256 thumbprint written in hexadecimal, with optional `:`, `-` or space separators (as tools
/// print them).
pub fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !matches!(b, b':' | b'-' | b' '))
        .map(|b| char::from(b).to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(digits.chunks(2)) {
        *byte = (pair[0] << 4) | pair[1];
    }
    Some(out)
}

/// A DER element: its tag, its contents, the whole element, and what follows it.
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Splits a DER element off `input`.
fn tlv(input: &[u8]) -> Option<Tlv<'_>> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        (bytes.iter().fold(0usize, |len, &b| (len << 8) | usize::from(b)), rest)
    };
    if rest.len() < len {
        return None;
    }
    let (contents, rest) = rest.split_at(len);
    let header = input.len() - rest.len() - len;
    Some((tag, contents, &input[..header + len], rest))
}

/// The DER `SubjectPublicKeyInfo` of a DER certificate.
pub fn subject_public_key_info(der: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    let (tag, certificate, _, _) = tlv(der)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, tbs, _, _) = tlv(certificate)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut rest = tbs;
    // [0] version, absent in v1 certificates.
    if rest.first() == Some(&0xA0) {
        rest = tlv(rest)?.3;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        rest = tlv(rest)?.3;
    }
    let (tag, _, spki, _) = tlv(rest)?;
    (tag == SEQUENCE).then_some(spki)
}

/// A rustls certificate verifier that accepts a pinned certificate only, from a server that holds its key (feature
/// `rustls`), shared by the drivers' TLS backends.
#[cfg(feature = "rustls")]
mod rustls_pin {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    /// Accepts the pinned certificate only, from a server that holds its key.
    #[derive(Debug)]
    pub struct PinnedVerifier {
        pin: [u8; 32],
        provider: Arc<CryptoProvider>,
    }

    impl PinnedVerifier {
        /// Accepts the certificate whose SHA-256 is `pin`, with handshake signatures checked by `provider`'s
        /// algorithms.
        pub fn new(pin: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
            Self { pin, provider }
        }

        fn verify(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
            tls13: bool,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let invalid = || rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding);
            let spki = super::subject_public_key_info(cert).ok_or_else(invalid)?;
            let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from(spki);
            let key = webpki::RawPublicKeyEntity::try_from(&spki).map_err(|_| invalid())?;
            let algorithms = self
                .provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .find(|(scheme, _)| *scheme == dss.scheme)
                .map(|(_, algorithms)| *algorithms)
                .ok_or(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?;
            let algorithms = if tls13 { &algorithms[..1] } else { algorithms };
            if algorithms
                .iter()
                .any(|algorithm| key.verify_signature(*algorithm, message, dss.signature()).is_ok())
            {
                Ok(HandshakeSignatureValid::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ))
            }
        }
    }

    impl ServerCertVerifier for PinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if super::sha256(end_entity) == self.pin {
                Ok(ServerCertVerified::assertion())
            } else {
                tracing::debug!("the server certificate is not the pinned one");
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify(message, cert, dss, false)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.verify(message, cert, dss, true)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }
}

#[cfg(feature = "rustls")]
pub use rustls_pin::PinnedVerifier;

#[cfg(test)]
mod tests {
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;

    use super::*;

    #[test]
    fn public_key_of_a_certificate() {
        let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let der = CertificateBuilder::new()
            .validity(UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2034, 1, 1).unwrap())
            .self_signed(DirectoryName::new_common_name("ironsql"), &key)
            .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
            .build()
            .unwrap()
            .to_der()
            .unwrap();
        let spki = key.to_public_key().unwrap().to_der().unwrap();
        assert_eq!(subject_public_key_info(&der), Some(spki.as_slice()));
        assert_eq!(subject_public_key_info(&der[..der.len() - 1]), None);
        assert_eq!(subject_public_key_info(&[0x30, 0x00]), None);
    }

    #[test]
    fn version_1_certificates() {
        // tbsCertificate without [0] version: serial, signature, issuer, validity, subject, SPKI.
        let element = |tag: u8, contents: &[u8]| {
            let mut out = vec![tag, u8::try_from(contents.len()).unwrap()];
            out.extend_from_slice(contents);
            out
        };
        let spki = element(0x30, &[0x30, 0x00, 0x03, 0x01, 0x00]);
        let mut tbs = element(0x02, &[1]);
        for _ in 0..4 {
            tbs.extend(element(0x30, &[]));
        }
        tbs.extend_from_slice(&spki);
        let certificate = element(
            0x30,
            &[element(0x30, &tbs), element(0x30, &[]), element(0x03, &[0])].concat(),
        );
        assert_eq!(subject_public_key_info(&certificate), Some(spki.as_slice()));
    }

    #[test]
    fn thumbprints() {
        let hex = "00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff";
        let expected: Vec<u8> = (0..32)
            .map(|i| {
                [
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
                ][i % 16]
            })
            .collect();
        assert_eq!(parse_sha256(hex).unwrap().to_vec(), expected);
        let colons: String = hex
            .as_bytes()
            .chunks(2)
            .map(|c| core::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_sha256(&colons), parse_sha256(hex));
        assert_eq!(parse_sha256(hex.get(2..).unwrap()), None);
        assert_eq!(parse_sha256(&hex.replace('0', "g")), None);
        assert_eq!(sha256(b"abc")[..4], [0xBA, 0x78, 0x16, 0xBF]);
    }
}
