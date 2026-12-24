#![doc = include_str!("../README.md")]

#[cfg(not(any(feature = "rustls", feature = "native-tls")))]
compile_error!("enable the `rustls` or the `native-tls` feature");

// With both features, rustls is the backend: the native-tls crates are linked but unused.
#[cfg(all(feature = "native-tls", feature = "rustls"))]
use {native_tls as _, tokio_native_tls as _};

mod framed;
#[cfg(feature = "server")]
pub mod server;

use std::io;

use ironsql_connector::certificate::CertificateValidation;
use picky::hash::HashAlgorithm;
use picky::signature::SignatureAlgorithm;
use tokio::io::{AsyncRead, AsyncWrite};

pub use self::framed::PreloginFramed;

/// ALPN protocol identifier of TDS 8.0.
pub const TDS8_ALPN: &[u8] = ironsql_pdu::TDS8_ALPN;

/// TLS settings for a connection.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Name to validate the server certificate against (SNI).
    pub server_name: String,
    /// Skip certificate validation. Insecure: for development only.
    pub trust_server_certificate: bool,
    /// Extra trusted certificate (PEM or DER), such as a self-signed server certificate or a private CA.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trust only `ca_certificate`, not the system's root certificates (a private PKI, or a pinned CA).
    pub exclude_system_roots: bool,
    /// Offer the `tds/8.0` ALPN protocol (strict encryption).
    pub alpn_tds8: bool,
    /// Accept only the server certificate with this SHA-256 thumbprint, instead of validating a chain and host
    /// name; the handshake signature is still checked against that certificate's key.
    pub pinned_sha256: Option<[u8; 32]>,
    /// Asked about a certificate that does not pass validation. The `native-tls` backend does not tell what is wrong with
    /// a certificate, and refuses it without asking.
    pub certificate_validation: Option<CertificateValidation>,
}

#[cfg(feature = "rustls")]
mod backend {
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};

    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, NamedGroup, RootCertStore, SignatureScheme};
    use tokio::io::{AsyncRead, AsyncWrite};

    use ironsql_connector::certificate::{CertificateValidation, PinnedVerifier, UntrustedCertificate};

    use crate::{PreloginFramed, TDS8_ALPN, TlsOptions};

    pub type TlsStream<S> = tokio_rustls::client::TlsStream<PreloginFramed<S>>;

    pub(crate) async fn connect<S>(framed: PreloginFramed<S>, options: &TlsOptions) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut config = client_config(options, framed.is_wrapping())?;
        let server_name = ServerName::try_from(options.server_name.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let Some(validation) = question(options) else {
            return tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(server_name, framed)
                .await;
        };

        let verifier = Arc::new(AskingVerifier::new(options)?);
        config
            .dangerous()
            .set_certificate_verifier(Arc::<AskingVerifier>::clone(&verifier));
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(server_name, framed)
            .await?;
        // Nothing was sent since the handshake.
        let refused = verifier.refused.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(certificate) = refused {
            let reason = certificate.reason.clone();
            if !validation.ask(certificate).await {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
            }
        }
        Ok(stream)
    }

    /// Whom to ask about the certificate, unless the settings decide.
    fn question(options: &TlsOptions) -> Option<&CertificateValidation> {
        options
            .certificate_validation
            .as_ref()
            .filter(|_| options.pinned_sha256.is_none() && !options.trust_server_certificate)
    }

    pub(crate) fn framed_mut<S>(stream: &mut TlsStream<S>) -> &mut PreloginFramed<S> {
        stream.get_mut().0
    }

    pub(crate) fn peer_certificate<S>(stream: &TlsStream<S>) -> Option<Vec<u8>> {
        let (_, connection) = stream.get_ref();
        connection.peer_certificates()?.first().map(|c| c.as_ref().to_vec())
    }

    /// aws-lc-rs with X25519 right after X25519MLKEM768, and rustls's other groups after them. The first flight has a
    /// share of the first post-quantum group and of the first classical one. rustls's own order has P-384 there, which
    /// costs a second round trip with a server that has only X25519, as SQL Server may; X25519's share is a part of the
    /// hybrid's.
    pub(crate) fn provider() -> Arc<CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups.sort_by_key(|group| match group.name() {
            NamedGroup::X25519MLKEM768 => 0,
            NamedGroup::X25519 => 1,
            _ => 2,
        });
        Arc::new(provider)
    }

    pub(crate) fn client_config(options: &TlsOptions, prelogin_wrapped: bool) -> io::Result<ClientConfig> {
        let provider = provider();
        // TLS 1.3 is only used with TDS 8.0: in TDS 7.x the server keeps wrapping post-handshake messages
        // (session tickets) in PRELOGIN packets, so the PRELOGIN-wrapped handshake is limited to TLS 1.2.
        let versions: &[&rustls::SupportedProtocolVersion] = if prelogin_wrapped {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(versions)
            .map_err(io::Error::other)?;

        let mut config = if let Some(pin) = options.pinned_sha256 {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(pin, provider)))
                .with_no_client_auth()
        } else if options.trust_server_certificate {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier(provider)))
                .with_no_client_auth()
        } else {
            // With a question, `connect` has a verifier of its own.
            let roots = match question(options) {
                Some(_) => RootCertStore::empty(),
                None => root_certificates(options)?,
            };
            builder.with_root_certificates(roots).with_no_client_auth()
        };

        if options.alpn_tds8 {
            config.alpn_protocols = vec![TDS8_ALPN.to_vec()];
        }
        // A smaller size would split TDS packets, and SQL Server reads one packet per TLS record.
        config.max_fragment_size = None;
        // SQL Server does not support session resumption across connections in a useful way.
        config.resumption = rustls::client::Resumption::disabled();
        Ok(config)
    }

    fn root_certificates(options: &TlsOptions) -> io::Result<RootCertStore> {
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
        Ok(roots)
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

    /// Validates the certificate, and notes one that does not pass for the question that follows the handshake. The server
    /// must hold its key either way.
    #[derive(Debug)]
    struct AskingVerifier {
        /// `None` when no root certificate is trusted.
        validating: Option<Arc<WebPkiServerVerifier>>,
        /// Checks the signatures with the key alone: webpki does not read all the certificates that a user may accept.
        signatures: PinnedVerifier,
        refused: Mutex<Option<UntrustedCertificate>>,
    }

    impl AskingVerifier {
        fn new(options: &TlsOptions) -> io::Result<Self> {
            let provider = provider();
            let roots = root_certificates(options)?;
            let validating = if roots.is_empty() {
                None
            } else {
                let builder = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
                Some(builder.build().map_err(io::Error::other)?)
            };
            Ok(Self {
                validating,
                signatures: PinnedVerifier::new([0; 32], provider),
                refused: Mutex::default(),
            })
        }
    }

    impl ServerCertVerifier for AskingVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let validated = match &self.validating {
                Some(validating) => {
                    validating.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                }
                None => Err(CertificateError::UnknownIssuer.into()),
            };
            let error = match validated {
                Err(error @ rustls::Error::InvalidCertificate(_)) => error,
                other => return other,
            };
            let chain = core::iter::once(end_entity).chain(intermediates);
            *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(UntrustedCertificate::new(
                server_name.to_str().into_owned(),
                chain.map(|certificate| certificate.to_vec()).collect(),
                error.to_string(),
            ));
            Ok(ServerCertVerified::assertion())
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

    /// Accepts any certificate (`TrustServerCertificate=true`).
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

        // Signatures are not checked either: they prove nothing without a trusted certificate, and webpki
        // cannot parse the X.509 v1 certificates SQL Server generates for itself.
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

// The rustls build only compiles it for the tests, which check both.
#[cfg(all(feature = "native-tls", any(test, not(feature = "rustls"))))]
#[cfg_attr(feature = "rustls", expect(unreachable_pub, reason = "only exported without rustls"))]
mod native_backend {
    use std::io;

    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_native_tls::native_tls;

    use crate::{PreloginFramed, TlsOptions};

    pub type TlsStream<S> = tokio_native_tls::TlsStream<PreloginFramed<S>>;

    pub(crate) async fn connect<S>(framed: PreloginFramed<S>, options: &TlsOptions) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut builder = native_tls::TlsConnector::builder();
        // The default since native-tls 0.2.18, and a requirement here: with TLS 1.0 and a CBC cipher, OpenSSL sends an
        // empty record before each one, and SQL Server reads one TDS packet per record.
        builder.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
        // Without a maximum, TLS 1.3 is negotiated where the system has it. The groups cannot be set through native-tls:
        // the system's own settings decide on a post-quantum one.
        if framed.is_wrapping() {
            // TLS 1.3 is only used with TDS 8.0 (see the rustls backend).
            builder.max_protocol_version(Some(native_tls::Protocol::Tlsv12));
        }
        // A pin is checked after the handshake, which proved the server holds the certificate's key.
        if options.trust_server_certificate || options.pinned_sha256.is_some() {
            builder
                .danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(true);
        }
        if options.exclude_system_roots {
            builder.disable_built_in_roots(true);
        }
        if let Some(ca) = &options.ca_certificate {
            let cert = if ca.starts_with(b"-----BEGIN") {
                native_tls::Certificate::from_pem(ca)
            } else {
                native_tls::Certificate::from_der(ca)
            }
            .map_err(io::Error::other)?;
            builder.add_root_certificate(cert);
        }
        if options.alpn_tds8 {
            builder.request_alpns(&["tds/8.0"]);
        }
        tracing::debug!(server_name = %options.server_name, "starting native TLS handshake");
        let connector = tokio_native_tls::TlsConnector::from(builder.build().map_err(io::Error::other)?);
        let stream = connector
            .connect(&options.server_name, framed)
            .await
            .map_err(io::Error::other)?;
        if let Some(pin) = options.pinned_sha256 {
            let matches =
                peer_certificate(&stream).is_some_and(|der| ironsql_connector::certificate::sha256(&der) == pin);
            if !matches {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the server certificate is not the pinned one",
                ));
            }
        }
        Ok(stream)
    }

    pub(crate) fn framed_mut<S>(stream: &mut TlsStream<S>) -> &mut PreloginFramed<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.get_mut().get_mut().get_mut()
    }

    pub(crate) fn peer_certificate<S>(stream: &TlsStream<S>) -> Option<Vec<u8>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.get_ref().peer_certificate().ok().flatten()?.to_der().ok()
    }
}

#[cfg(all(feature = "native-tls", not(feature = "rustls")))]
use native_backend as backend;

pub use backend::TlsStream;

/// Runs the TLS handshake over `stream`.
///
/// A write of up to 16,384 bytes on the returned stream, flushed before the next, is one TLS record with either
/// backend: SQL Server reads one TDS packet per record.
///
/// With `prelogin_wrapped` (TDS 7.x), the handshake is carried in PRELOGIN packets; afterwards TLS records flow
/// directly on the transport. Without it (TDS 8.0 strict), TLS starts on the raw transport.
pub async fn connect<S>(stream: S, options: &TlsOptions, prelogin_wrapped: bool) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let framed = PreloginFramed::new(stream, prelogin_wrapped);
    let mut tls = backend::connect(framed, options).await?;
    backend::framed_mut(&mut tls).stop_wrapping();
    Ok(tls)
}

/// Takes the transport back out of a TLS stream, to continue without encryption (login-only encryption).
pub fn into_plain<S>(mut stream: TlsStream<S>) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    backend::framed_mut(&mut stream).take_inner().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "the transport was already taken out of the TLS stream",
        )
    })
}

/// DER encoding of the server certificate.
pub fn peer_certificate<S>(stream: &TlsStream<S>) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    backend::peer_certificate(stream)
}

/// The `tls-server-end-point` channel binding value (RFC 5929) for the server certificate.
pub fn server_end_point<S>(stream: &TlsStream<S>) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    peer_certificate(stream).map(|der| certificate_hash(&der))
}

/// Hashes a certificate for `tls-server-end-point`: with the hash of its signature algorithm, and SHA-256
/// when that is MD5 or SHA-1 or cannot be determined (RFC 5929 section 4.1).
pub fn certificate_hash(der: &[u8]) -> Vec<u8> {
    end_point_hash(der).digest(der)
}

fn end_point_hash(der: &[u8]) -> HashAlgorithm {
    let signature = picky::x509::Cert::from_der(der)
        .ok()
        .and_then(|cert| SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm()).ok());
    match signature.map(|signature| signature.hash_algorithm()) {
        None | Some(HashAlgorithm::MD5 | HashAlgorithm::SHA1) => HashAlgorithm::SHA2_256,
        Some(hash) => hash,
    }
}

#[cfg(test)]
mod tests {
    use picky::key::{EcCurve, EdAlgorithm, PrivateKey};
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;

    use super::*;

    /// Each write is one TLS record up to 16,384 bytes, with both backends and TLS versions, while the peer reads
    /// slowly: `$backend` writes packets of every size around the limits.
    #[cfg(feature = "server")]
    macro_rules! one_record_per_write {
        ($backend:ident, $name:ident) => {
            #[tokio::test]
            async fn $name() {
                use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

                let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
                let der = certificate(&key, SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256));
                let config = server::ServerTlsConfig::new(vec![der], key.to_pkcs8().unwrap()).unwrap();
                let options = TlsOptions {
                    server_name: String::from("localhost"),
                    trust_server_certificate: true,
                    ..TlsOptions::default()
                };
                let sizes = [8, 2047, 2048, 2049, 4096, 16_192, 16_368, 16_383, 16_384];
                for prelogin_wrapped in [true, false] {
                    // Smaller than a record: every write waits for the reader.
                    let (client, server) = tokio::io::duplex(1000);
                    let write = async {
                        let framed = PreloginFramed::new(client, prelogin_wrapped);
                        let mut tls = $backend::connect(framed, &options).await.unwrap();
                        $backend::framed_mut(&mut tls).stop_wrapping();
                        for size in sizes {
                            tls.write_all(&vec![0x5A; size]).await.unwrap();
                            tls.flush().await.unwrap();
                        }
                        // One byte more does not fit.
                        tls.write_all(&[0x5A; 16_385]).await.unwrap();
                        tls.flush().await.unwrap();
                        tls
                    };
                    let read = async {
                        let mut tls = server::accept(server, &config, prelogin_wrapped).await.unwrap();
                        for size in sizes.into_iter().chain([16_384, 1]) {
                            // rustls gives one record at a time.
                            let record = tls.fill_buf().await.unwrap().len();
                            assert_eq!(record, size, "prelogin_wrapped={prelogin_wrapped}");
                            tls.consume(record);
                        }
                        tls
                    };
                    tokio::join!(write, read);
                }
            }
        };
    }
    #[cfg(feature = "server")]
    one_record_per_write!(backend, rustls_writes_one_record_at_a_time);
    #[cfg(all(feature = "server", feature = "native-tls"))]
    one_record_per_write!(native_backend, native_tls_writes_one_record_at_a_time);

    /// What `$backend` negotiates with the project's server, as the server sees it: TLS 1.3 only in TDS 8.0, and the
    /// post-quantum X25519MLKEM768 whenever the client offers it.
    #[cfg(feature = "server")]
    macro_rules! negotiates {
        ($backend:ident, $name:ident, $expected:expr) => {
            #[tokio::test]
            async fn $name() {
                use rustls::{NamedGroup, ProtocolVersion};

                let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
                let der = certificate(&key, SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256));
                let config = server::ServerTlsConfig::new(vec![der], key.to_pkcs8().unwrap()).unwrap();
                let options = |alpn_tds8| TlsOptions {
                    server_name: String::from("localhost"),
                    trust_server_certificate: true,
                    alpn_tds8,
                    ..TlsOptions::default()
                };

                // TDS 7.x: TLS 1.2, which has no post-quantum key exchange.
                let (client, server) = tokio::io::duplex(64 * 1024);
                let options_7 = options(false);
                let (client, server) = tokio::join!(
                    $backend::connect(PreloginFramed::new(client, true), &options_7),
                    server::accept(server, &config, true)
                );
                let (_client, server) = (client.unwrap(), server.unwrap());
                let connection = server.get_ref().1;
                assert_eq!(connection.protocol_version(), Some(ProtocolVersion::TLSv1_2));
                let group = connection.negotiated_key_exchange_group().unwrap().name();
                assert_ne!(group, NamedGroup::X25519MLKEM768);

                // TDS 8.0.
                let (client, server) = tokio::io::duplex(64 * 1024);
                let options_8 = options(true);
                let accept = async {
                    let hello = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), server)
                        .await
                        .unwrap();
                    let offered = hello.client_hello().named_groups().unwrap_or_default().to_vec();
                    (hello.into_stream(config.strict()).await.unwrap(), offered)
                };
                let connect = $backend::connect(PreloginFramed::new(client, false), &options_8);
                let (client, (server, offered)) = tokio::join!(connect, accept);
                let _client = client.unwrap();
                let connection = server.get_ref().1;
                let version = connection.protocol_version().unwrap();
                let group = connection.negotiated_key_exchange_group().unwrap().name();
                eprintln!("TDS 8.0: {version:?}, {group:?}, offered {offered:?}");
                assert_eq!(connection.alpn_protocol(), Some(TDS8_ALPN));
                let expected: (ProtocolVersion, Option<NamedGroup>) = $expected;
                assert_eq!(version, expected.0);
                match expected.1 {
                    Some(expected) => assert_eq!(group, expected),
                    // Up to the system: the hybrid whenever it lists it, as the server prefers it.
                    None => assert_eq!(
                        group == NamedGroup::X25519MLKEM768,
                        offered.contains(&NamedGroup::X25519MLKEM768),
                        "{group:?} of {offered:?}"
                    ),
                }
            }
        };
    }
    #[cfg(feature = "server")]
    negotiates!(
        backend,
        rustls_negotiates_post_quantum_in_tds8,
        (ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768))
    );
    // Secure Transport, native-tls's backend on Apple systems, has no TLS 1.3.
    #[cfg(all(feature = "server", feature = "native-tls"))]
    negotiates!(
        native_backend,
        native_tls_negotiates_tls13_in_tds8,
        if cfg!(target_vendor = "apple") {
            (ProtocolVersion::TLSv1_2, None)
        } else {
            (ProtocolVersion::TLSv1_3, None)
        }
    );

    /// The client's order of groups: every one of rustls's defaults is still offered.
    #[cfg(feature = "rustls")]
    #[test]
    fn offers_every_default_group() {
        use rustls::NamedGroup;

        let names = |provider: &rustls::crypto::CryptoProvider| -> Vec<_> {
            provider.kx_groups.iter().map(|group| group.name()).collect()
        };
        let ours = names(&backend::provider());
        assert_eq!(ours[..2], [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
        let defaults = names(&rustls::crypto::aws_lc_rs::default_provider());
        assert_eq!(ours.len(), defaults.len());
        assert!(defaults.iter().all(|group| ours.contains(group)), "{ours:?}");
    }

    /// A pinned certificate is accepted only with a handshake signature made with its key.
    #[cfg(feature = "rustls")]
    #[test]
    fn pinned_certificate_needs_its_key() {
        use rustls::DigitallySignedStruct;
        use rustls::client::danger::ServerCertVerifier as _;
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

        let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let der = certificate(&key, SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256));
        let verifier = ironsql_connector::certificate::PinnedVerifier::new(
            ironsql_connector::certificate::sha256(&der),
            backend::provider(),
        );
        let cert = CertificateDer::from(der);
        let name = ServerName::try_from("anything.example.com").unwrap();
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        let other_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let other = CertificateDer::from(certificate(
            &other_key,
            SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256),
        ));
        assert!(
            verifier
                .verify_server_cert(&other, &[], &name, &[], UnixTime::now())
                .is_err()
        );

        let message = b"handshake transcript";
        let signature = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256)
            .sign(message, &key)
            .unwrap();
        let signed = |signature: Vec<u8>| {
            // DigitallySignedStruct has no public constructor: decode it from its wire form.
            let mut wire = vec![0x04, 0x03];
            wire.extend_from_slice(&u16::try_from(signature.len()).unwrap().to_be_bytes());
            wire.extend_from_slice(&signature);
            <DigitallySignedStruct as rustls::internal::msgs::codec::Codec>::read_bytes(&wire).unwrap()
        };
        assert!(
            verifier
                .verify_tls13_signature(message, &cert, &signed(signature.clone()))
                .is_ok()
        );
        let forged = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256)
            .sign(message, &PrivateKey::generate_ec(EcCurve::NistP256).unwrap())
            .unwrap();
        assert!(
            verifier
                .verify_tls13_signature(message, &cert, &signed(forged))
                .is_err()
        );
        assert!(
            verifier
                .verify_tls12_signature(b"another", &cert, &signed(signature))
                .is_err()
        );
    }

    fn certificate(key: &PrivateKey, signature: SignatureAlgorithm) -> Vec<u8> {
        CertificateBuilder::new()
            .validity(UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2034, 1, 1).unwrap())
            .self_signed(DirectoryName::new_common_name("ironsql"), key)
            .signature_hash_type(signature)
            .build()
            .unwrap()
            .to_der()
            .unwrap()
    }

    #[test]
    fn end_point_hash_follows_the_signature() {
        use HashAlgorithm::{MD5, SHA1, SHA2_256, SHA2_384, SHA2_512};
        use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15};

        let p256 = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let p384 = PrivateKey::generate_ec(EcCurve::NistP384).unwrap();
        let rsa = PrivateKey::generate_rsa(1024).unwrap();
        for (key, signature, expected) in [
            (&p256, Ecdsa(SHA2_256), SHA2_256),
            (&p384, Ecdsa(SHA2_384), SHA2_384),
            (&rsa, RsaPkcs1v15(SHA2_512), SHA2_512),
            // MD5 and SHA-1 are replaced with SHA-256.
            (&rsa, RsaPkcs1v15(SHA1), SHA2_256),
            (&rsa, RsaPkcs1v15(MD5), SHA2_256),
        ] {
            let der = certificate(key, signature);
            assert_eq!(end_point_hash(&der), expected, "{signature:?}");
            assert_eq!(certificate_hash(&der), expected.digest(&der));
        }

        let ed25519 = PrivateKey::generate_ed(EdAlgorithm::Ed25519, true).unwrap();
        let der = certificate(&ed25519, SignatureAlgorithm::Ed25519);
        assert_eq!(certificate_hash(&der).len(), 64);
    }

    #[test]
    fn end_point_hash_of_garbage_is_sha256() {
        assert_eq!(end_point_hash(&[0x30, 0x00]), HashAlgorithm::SHA2_256);
        assert_eq!(certificate_hash(&[]).len(), 32);
    }
}
