//! TLS for LDAPS and StartTLS with rustls, on a crypto provider the caller chooses: `rustls-rustcrypto` (pure Rust)
//! in a browser, where ring is not allowed and aws-lc-rs does not build.

use std::io;
use std::sync::Arc;

use futures_util::io::{AsyncRead, AsyncWrite};
use picky::hash::HashAlgorithm;
use picky::signature::SignatureAlgorithm;
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};

/// A TLS session over a `futures` stream.
pub type TlsStream<S> = futures_rustls::client::TlsStream<S>;

/// TLS client settings. The server certificate is always checked: a browser has no system store, so give the
/// roots (the domain's CA) here.
#[derive(Debug, Clone)]
pub struct TlsOptions {
    provider: Arc<CryptoProvider>,
    roots: Vec<CertificateDer<'static>>,
}

impl TlsOptions {
    pub fn new(provider: Arc<CryptoProvider>) -> Self {
        Self {
            provider,
            roots: Vec::new(),
        }
    }

    /// Adds trusted root certificates: DER, or PEM with one or more certificates.
    pub fn with_roots(mut self, certificates: &[u8]) -> io::Result<Self> {
        // PEM files often start with comments, or the attributes `openssl pkcs12` writes.
        if certificates.windows(10).any(|w| w == b"-----BEGIN") {
            for certificate in CertificateDer::pem_slice_iter(certificates) {
                self.roots
                    .push(certificate.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?);
            }
        } else {
            self.roots.push(CertificateDer::from(certificates.to_vec()));
        }
        Ok(self)
    }

    fn config(&self) -> io::Result<ClientConfig> {
        let mut roots = RootCertStore::empty();
        for root in &self.roots {
            roots
                .add(root.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        if roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no trusted root certificate: give the server's CA",
            ));
        }
        Ok(ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth())
    }
}

/// A failed [`Client::start_tls`](crate::Client::start_tls): the error, and the stream to close.
pub struct StartTlsError<S> {
    pub error: crate::Error,
    pub stream: S,
}

impl<S> core::fmt::Debug for StartTlsError<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StartTlsError")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<S> core::fmt::Display for StartTlsError<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "StartTLS failed: {}", self.error)
    }
}

impl<S> core::error::Error for StartTlsError<S> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl<S> From<StartTlsError<S>> for crate::Error {
    fn from(failure: StartTlsError<S>) -> Self {
        failure.error
    }
}

/// As [`connect`], giving the stream back on failure.
pub(crate) async fn connect_fallible<S>(
    stream: S,
    server_name: &str,
    options: &TlsOptions,
) -> Result<TlsStream<S>, (io::Error, S)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = match ServerName::try_from(server_name.to_owned()) {
        Ok(name) => name,
        Err(e) => return Err((io::Error::new(io::ErrorKind::InvalidInput, e), stream)),
    };
    let config = match options.config() {
        Ok(config) => config,
        Err(e) => return Err((e, stream)),
    };
    futures_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .into_fallible()
        .await
}

/// Runs the TLS handshake over `stream` for `server_name` (the name the certificate must carry): for LDAPS, or after
/// StartTLS (see [`Client::start_tls`](crate::Client::start_tls)).
pub async fn connect<S>(stream: S, server_name: &str, options: &TlsOptions) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name =
        ServerName::try_from(server_name.to_owned()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    futures_rustls::TlsConnector::from(Arc::new(options.config()?))
        .connect(name, stream)
        .await
}

/// The `tls-server-end-point` hash of the server certificate of `stream` ([`certificate_hash`]), for the channel
/// bindings of a SASL bind (`SaslOptions::tls`).
pub fn peer_certificate_hash<S>(stream: &TlsStream<S>) -> Option<Vec<u8>> {
    let (_, connection) = stream.get_ref();
    connection
        .peer_certificates()?
        .first()
        .map(|certificate| certificate_hash(certificate.as_ref()))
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
