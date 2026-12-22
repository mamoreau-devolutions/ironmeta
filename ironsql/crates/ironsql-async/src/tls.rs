//! TLS for the connection, from a [`TlsConnector`] the caller provides.

use std::io;

use ironsql_connector::network::LocalBoxFuture;

use crate::framed::PreloginFramed;
use crate::transport::{BoxStream, Stream};

/// TLS settings of a connection.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Name to validate the server certificate against (SNI).
    pub server_name: String,
    /// Skip certificate validation. Insecure: for development only.
    pub trust_server_certificate: bool,
    /// Trusted certificates (PEM or DER): a private CA or the server's own certificate.
    pub ca_certificate: Option<Vec<u8>>,
    /// Accept only the server certificate with this SHA-256 thumbprint, instead of validating a chain and host
    /// name; the handshake signature is still checked against that certificate's key.
    pub pinned_sha256: Option<[u8; 32]>,
    /// Offer the `tds/8.0` ALPN protocol (strict encryption).
    pub alpn_tds8: bool,
    /// The TDS 7.x handshake runs inside PRELOGIN packets (and is limited to TLS 1.2, as SQL Server keeps wrapping
    /// TLS 1.3 post-handshake messages).
    pub prelogin_wrapped: bool,
}

/// An established TLS session.
pub trait TlsStream: Stream {
    /// The server certificate (DER).
    fn peer_certificate(&self) -> Option<Vec<u8>>;

    /// Takes the transport back out, to continue without TLS (login-only encryption).
    fn into_plain(self: Box<Self>) -> io::Result<BoxStream>;
}

/// Runs TLS handshakes. [`RustlsConnector`] (feature `rustls`) uses rustls on a crypto provider of the caller's
/// choice, which may be pure Rust for WebAssembly.
///
/// SQL Server reads one TDS packet per TLS record and drops a connection that splits one. The client writes one
/// packet at a time, of 16,384 bytes at most, and flushes it: the stream returned must send each write as one
/// record. A backend that cuts smaller ones (rustls with `max_fragment_size` set, or .NET's `SslStream` on Android) does
/// not work, and the client cannot detect it.
pub trait TlsConnector {
    /// Runs the handshake over `stream`, which frames it in PRELOGIN packets when `options.prelogin_wrapped`. The
    /// connector must stop the framing once the handshake is over ([`PreloginFramed::stop_wrapping`]).
    fn connect<'a>(
        &'a self,
        stream: PreloginFramed<BoxStream>,
        options: &'a TlsOptions,
    ) -> LocalBoxFuture<'a, io::Result<Box<dyn TlsStream>>>;
}

#[cfg(feature = "rustls")]
pub use self::rustls_backend::RustlsConnector;

#[cfg(feature = "rustls")]
mod rustls_backend {
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use futures_util::io::{AsyncRead, AsyncWrite};
    use ironsql_connector::network::LocalBoxFuture;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

    use super::{TlsConnector, TlsOptions, TlsStream};
    use crate::framed::PreloginFramed;
    use crate::transport::BoxStream;

    /// TLS with rustls on the given crypto provider: `rustls-rustcrypto` (pure Rust) in a browser, or any other.
    ///
    /// The order of the provider's `kx_groups` matters in TDS 8.0: the first flight has a key share of the first
    /// post-quantum group and of the first classical one, and a server that has neither costs a second round trip.
    /// `aws-lc-rs` has P-384 before X25519: move X25519 up for a server that has only that one. `rustls-rustcrypto`
    /// starts with X25519 and has no post-quantum group (`ironsql-web` adds one).
    ///
    /// Certificates are checked against [`TlsOptions::ca_certificate`] and the `roots` given here (a browser has
    /// no system store to read), unless [`TlsOptions::trust_server_certificate`] is set.
    #[derive(Debug, Clone)]
    pub struct RustlsConnector {
        provider: Arc<CryptoProvider>,
        roots: Vec<CertificateDer<'static>>,
    }

    impl RustlsConnector {
        pub fn new(provider: Arc<CryptoProvider>) -> Self {
            Self {
                provider,
                roots: Vec::new(),
            }
        }

        /// Adds trusted root certificates (DER).
        pub fn with_roots(mut self, roots: impl IntoIterator<Item = Vec<u8>>) -> Self {
            self.roots.extend(roots.into_iter().map(CertificateDer::from));
            self
        }

        fn config(&self, options: &TlsOptions) -> io::Result<ClientConfig> {
            let versions: &[&rustls::SupportedProtocolVersion] = if options.prelogin_wrapped {
                &[&rustls::version::TLS12]
            } else {
                &[&rustls::version::TLS13, &rustls::version::TLS12]
            };
            let builder = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
                .with_protocol_versions(versions)
                .map_err(io::Error::other)?;
            let mut config = if let Some(pin) = options.pinned_sha256 {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(ironsql_connector::certificate::PinnedVerifier::new(
                        pin,
                        Arc::clone(&self.provider),
                    )))
                    .with_no_client_auth()
            } else if options.trust_server_certificate {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerifier(Arc::clone(&self.provider))))
                    .with_no_client_auth()
            } else {
                let mut roots = RootCertStore::empty();
                roots.add_parsable_certificates(self.roots.iter().cloned());
                if let Some(ca) = &options.ca_certificate {
                    for certificate in parse_certificates(ca)? {
                        roots
                            .add(certificate)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    }
                }
                if roots.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "no trusted root certificate: give the server's CA, or trust the server certificate",
                    ));
                }
                builder.with_root_certificates(roots).with_no_client_auth()
            };
            if options.alpn_tds8 {
                config.alpn_protocols = vec![ironsql_pdu::TDS8_ALPN.to_vec()];
            }
            // A smaller size would split TDS packets over several TLS records.
            config.max_fragment_size = None;
            config.resumption = rustls::client::Resumption::disabled();
            Ok(config)
        }
    }

    impl TlsConnector for RustlsConnector {
        fn connect<'a>(
            &'a self,
            stream: PreloginFramed<BoxStream>,
            options: &'a TlsOptions,
        ) -> LocalBoxFuture<'a, io::Result<Box<dyn TlsStream>>> {
            Box::pin(async move {
                let config = self.config(options)?;
                let server_name = ServerName::try_from(options.server_name.clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let mut tls = futures_rustls::TlsConnector::from(Arc::new(config))
                    .connect(server_name, stream)
                    .await?;
                tls.get_mut().0.stop_wrapping();
                Ok(Box::new(RustlsStream(tls)) as Box<dyn TlsStream>)
            })
        }
    }

    struct RustlsStream(futures_rustls::client::TlsStream<PreloginFramed<BoxStream>>);

    impl TlsStream for RustlsStream {
        fn peer_certificate(&self) -> Option<Vec<u8>> {
            let (_, connection) = self.0.get_ref();
            connection.peer_certificates()?.first().map(|c| c.as_ref().to_vec())
        }

        fn into_plain(mut self: Box<Self>) -> io::Result<BoxStream> {
            self.0.get_mut().0.take_inner().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the transport was already taken out of TLS",
                )
            })
        }
    }

    impl AsyncRead for RustlsStream {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RustlsStream {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_close(cx)
        }
    }

    fn parse_certificates(data: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
        if data.starts_with(b"-----BEGIN") {
            CertificateDer::pem_slice_iter(data)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        } else {
            Ok(vec![CertificateDer::from(data.to_vec())])
        }
    }

    /// Accepts any certificate (`TrustServerCertificate=true`), as the Tokio client does: signatures prove nothing
    /// without a trusted certificate, and webpki cannot parse the X.509 v1 certificates SQL Server generates.
    #[derive(Debug)]
    struct NoVerifier(Arc<CryptoProvider>);

    impl ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}
