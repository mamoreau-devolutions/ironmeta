//! TLS with rustls and the aws-lc-rs provider.

use std::io;
use std::sync::Arc;

use picky::hash::HashAlgorithm;
use picky::signature::SignatureAlgorithm;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{CertificateCheck, ClientCertificate, PresentedCertificate, TlsOptions};

pub(crate) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    tcp: S,
    host: &str,
    options: &TlsOptions,
) -> io::Result<tokio_rustls::client::TlsStream<S>> {
    let config = client_config(options)?;
    let name = options.server_name.as_deref().unwrap_or(host).to_owned();
    let server_name = ServerName::try_from(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
}

pub(crate) fn peer_certificate<S>(stream: &tokio_rustls::client::TlsStream<S>) -> Option<Vec<u8>> {
    let (_, connection) = stream.get_ref();
    connection.peer_certificates()?.first().map(|c| c.as_ref().to_vec())
}

/// A rustls server configuration for a proxy's own TLS (LDAPS and StartTLS from its clients): `certificates` is
/// the chain, the proxy's certificate first (each item PEM, or one DER certificate), and `private_key` its key
/// (PEM, or PKCS#8 DER).
pub fn server_tls_config(certificates: &[Vec<u8>], private_key: &[u8]) -> io::Result<Arc<rustls::ServerConfig>> {
    build_server_config(certificates, private_key, None)
}

/// As [`server_tls_config`], and the proxy asks its clients for a certificate issued by `client_ca` (PEM or DER),
/// for SASL `EXTERNAL` binds; clients without one are still served.
pub fn server_tls_config_with_client_ca(
    certificates: &[Vec<u8>],
    private_key: &[u8],
    client_ca: &[u8],
) -> io::Result<Arc<rustls::ServerConfig>> {
    build_server_config(certificates, private_key, Some(client_ca))
}

fn build_server_config(
    certificates: &[Vec<u8>],
    private_key: &[u8],
    client_ca: Option<&[u8]>,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let mut chain = Vec::new();
    for certificate in certificates {
        chain.extend(parse_certificates(certificate)?);
    }
    let key = if is_pem(private_key) {
        PrivateKeyDer::from_pem_slice(private_key).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    } else {
        PrivateKeyDer::Pkcs8(private_key.to_vec().into())
    };
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?;
    let builder = match client_ca {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            for certificate in parse_certificates(ca)? {
                roots
                    .add(certificate)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .allow_unauthenticated()
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(chain, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Arc::new(config))
}

fn client_config(options: &TlsOptions) -> io::Result<ClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?;
    if options.trust_server_certificate && options.certificate_check.is_none() {
        let builder = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier(provider)));
        return with_client_auth(builder, options.client_certificate.as_ref());
    }
    let mut roots = RootCertStore::empty();
    if !options.exclude_system_roots {
        let native = rustls_native_certs::load_native_certs();
        for error in &native.errors {
            tracing::debug!(%error, "failed to load a native root certificate");
        }
        roots.add_parsable_certificates(native.certs);
    }
    if let Some(ca) = &options.ca_certificate {
        for cert in parse_certificates(ca)? {
            roots
                .add(cert)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
    }
    if let Some(check) = &options.certificate_check {
        // Without any root, nothing is valid.
        let validation = if roots.is_empty() {
            None
        } else {
            let validation =
                rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(io::Error::other)?;
            Some(validation)
        };
        let verifier = CheckingVerifier {
            validation,
            check: check.clone(),
            signatures: NoVerifier(provider),
        };
        let builder = builder.dangerous().with_custom_certificate_verifier(Arc::new(verifier));
        return with_client_auth(builder, options.client_certificate.as_ref());
    }
    with_client_auth(
        builder.with_root_certificates(roots),
        options.client_certificate.as_ref(),
    )
}

fn with_client_auth(
    builder: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>,
    certificate: Option<&ClientCertificate>,
) -> io::Result<ClientConfig> {
    let Some(certificate) = certificate else {
        return Ok(builder.with_no_client_auth());
    };
    let chain = parse_certificates(&certificate.certificates)?;
    let key = if is_pem(&certificate.private_key) {
        PrivateKeyDer::from_pem_slice(&certificate.private_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    } else {
        PrivateKeyDer::Pkcs8(certificate.private_key.clone().into())
    };
    builder
        .with_client_auth_cert(chain, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Whether `data` is PEM. Such files often start with comments, or the attributes `openssl pkcs12` writes.
fn is_pem(data: &[u8]) -> bool {
    data.windows(10).any(|w| w == b"-----BEGIN")
}

fn parse_certificates(data: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    if is_pem(data) {
        let certificates = CertificateDer::pem_slice_iter(data)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if certificates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no certificate in the PEM file",
            ));
        }
        Ok(certificates)
    } else {
        Ok(vec![CertificateDer::from(data.to_vec())])
    }
}

/// Accepts any certificate ([`TlsOptions::trust_server_certificate`]).
#[derive(Debug)]
struct NoVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Validates the certificate, then lets the application decide ([`TlsOptions::certificate_check`]).
#[derive(Debug)]
struct CheckingVerifier {
    validation: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    check: CertificateCheck,
    signatures: NoVerifier,
}

impl ServerCertVerifier for CheckingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let error = match &self.validation {
            Some(validation) => validation
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .err(),
            None => Some(rustls::CertificateError::UnknownIssuer.into()),
        };
        let presented = PresentedCertificate {
            chain: core::iter::once(end_entity)
                .chain(intermediates)
                .map(|certificate| certificate.as_ref().to_vec())
                .collect(),
            error: error.as_ref().map(ToString::to_string),
        };
        if self.check.accepts(&presented) {
            return Ok(ServerCertVerified::assertion());
        }
        Err(error.unwrap_or_else(|| rustls::CertificateError::ApplicationVerificationFailure.into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_verify_schemes()
    }
}

/// Hashes a certificate for `tls-server-end-point` ([RFC 5929] 4.1): with the hash of its signature algorithm,
/// and SHA-256 when that is MD5 or SHA-1, or when the algorithm names no
/// hash (ML-DSA, for which the RFC defines none) or cannot be determined.
///
/// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
pub fn certificate_hash(der: &[u8]) -> Vec<u8> {
    let signature = picky::x509::Cert::from_der(der)
        .ok()
        .and_then(|cert| SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm()).ok());
    let hash = match signature.map(|signature| signature.hash_algorithm()) {
        None | Some(HashAlgorithm::MD5 | HashAlgorithm::SHA1) => HashAlgorithm::SHA2_256,
        Some(hash) => hash,
    };
    hash.digest(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_after_other_text() {
        let pem = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
        let der = [0x30, 3, 2, 1, 1];
        for text in [
            "",
            "# The CA of example.com\n",
            "Bag Attributes\n    friendlyName: ca\n",
        ] {
            let certificates = parse_certificates(format!("{text}{pem}").as_bytes()).unwrap();
            assert_eq!(certificates, [CertificateDer::from(der.to_vec())], "{text}");
        }
        assert_eq!(parse_certificates(&der).unwrap().len(), 1);
        // A key given for a certificate: an error, not an empty list, which would trust or present nothing.
        let key = "-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n-----END PRIVATE KEY-----\n";
        assert!(parse_certificates(key.as_bytes()).is_err());
    }
}
