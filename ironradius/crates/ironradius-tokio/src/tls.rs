//! TLS with rustls and the aws-lc-rs provider.

use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::config::TlsOptions;

fn invalid(error: impl Into<Box<dyn core::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// For [`Listener::serve_tls`](crate::Listener::serve_tls): `certificates` is the chain, the server's own first, and
/// `private_key` its key (each PEM or DER). With `client_ca`, a client needs a certificate of this issuer, as RFC 6614 wants
/// it. Without it, only the address of a client says who it is.
pub fn server_tls_config(
    certificates: &[Vec<u8>],
    private_key: &[u8],
    client_ca: Option<&[u8]>,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let mut chain = Vec::new();
    for certificate in certificates {
        chain.extend(parse_certificates(certificate)?);
    }
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?;
    let builder = match client_ca {
        Some(ca) => {
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca)?), provider)
                .build()
                .map_err(invalid)?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(chain, parse_key(private_key)?)
        .map_err(invalid)?;
    Ok(Arc::new(config))
}

pub(crate) fn client_config(options: &TlsOptions) -> io::Result<Arc<ClientConfig>> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?;
    let builder = if options.trust_server_certificate {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier(provider)))
    } else {
        let mut trusted = match &options.ca_certificate {
            Some(ca) => roots(ca)?,
            None => RootCertStore::empty(),
        };
        if !options.exclude_system_roots {
            let native = rustls_native_certs::load_native_certs();
            for error in &native.errors {
                tracing::debug!(%error, "failed to load a native root certificate");
            }
            trusted.add_parsable_certificates(native.certs);
        }
        builder.with_root_certificates(trusted)
    };
    let config = match &options.client_certificate {
        Some(certificate) => builder
            .with_client_auth_cert(
                parse_certificates(&certificate.certificates)?,
                parse_key(&certificate.private_key)?,
            )
            .map_err(invalid)?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

fn roots(ca: &[u8]) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in parse_certificates(ca)? {
        roots.add(certificate).map_err(invalid)?;
    }
    Ok(roots)
}

/// Such files often start with comments.
fn is_pem(data: &[u8]) -> bool {
    data.windows(10).any(|window| window == b"-----BEGIN")
}

fn parse_key(data: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    if is_pem(data) {
        PrivateKeyDer::from_pem_slice(data).map_err(invalid)
    } else {
        Ok(PrivateKeyDer::Pkcs8(data.to_vec().into()))
    }
}

fn parse_certificates(data: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    if !is_pem(data) {
        return Ok(vec![CertificateDer::from(data.to_vec())]);
    }
    let certificates = CertificateDer::pem_slice_iter(data)
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    if certificates.is_empty() {
        return Err(invalid("no certificate in the PEM file"));
    }
    Ok(certificates)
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
