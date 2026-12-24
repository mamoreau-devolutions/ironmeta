//! The security context of a WinRM HTTP connection: NTLM, Kerberos or SPNEGO through sspi-rs or the SSPI of
//! Windows ([`SspiBackend`](ironmsrpc_connector::SspiBackend)), and the sealing of messages for WinRM message encryption ([MS-WSMV] 2.2.9.1).
//!
//! sspi-rs reaches the KDC through network requests: [`HttpSecurity::step`] makes them with a blocking
//! [`NetworkClient`] (a native client on a thread of its own), [`HttpSecurity::step_async`] with a
//! [`KdcSender`], whose requests are futures (`fetch` in a browser).

use std::future::Future;

use ironmsrpc_connector::sspi::credssp::SspiContext;
use ironmsrpc_connector::sspi::generator::{GeneratorState, NetworkRequest};
use ironmsrpc_connector::sspi::network_client::NetworkClient;
use ironmsrpc_connector::sspi::ntlm::NtlmConfig;
use ironmsrpc_connector::sspi::{
    self, AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, CredentialsBuffers, DataRepresentation,
    EncryptionFlags, Kerberos, KerberosConfig, Negotiate, NegotiateConfig, Ntlm, SecurityBuffer, SecurityBufferRef,
    SecurityStatus, Sspi as _, SspiImpl as _, Username,
};
use ironmsrpc_connector::{AuthPackage, Credentials, SspiBackend};
use ironwmi_pdu::hresult;
use ironwmi_wsman::encryption::Protocol;

use crate::error::{Error, HttpError, Result};

fn sspi_error(e: sspi::Error) -> Error {
    Error::Http(HttpError::security("SSPI", &e))
}

#[cfg(windows)]
#[expect(clippy::needless_pass_by_value, reason = "for map_err")]
fn system_error(e: system_sspi::Error) -> Error {
    Error::Http(HttpError::system_security(&e))
}

/// Sends sspi-rs's KDC requests asynchronously: KDC proxy POSTs (`http(s)://` KDC URLs), or anything the
/// environment offers.
pub trait KdcSender {
    /// The response to `request`.
    fn send(&mut self, request: &NetworkRequest) -> impl Future<Output = Result<Vec<u8>>>;
}

/// No KDC: for NTLM, or Negotiate falling back to NTLM. A Kerberos request fails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoKdc;

impl KdcSender for NoKdc {
    async fn send(&mut self, request: &NetworkRequest) -> Result<Vec<u8>> {
        // Not the path: that of a gateway's KDC proxy has a token.
        let host = request.url.host_str().unwrap_or_default();
        Err(Error::Http(format!("no KDC client for {host}").into()))
    }
}

/// A blocking [`NetworkClient`] used as a [`KdcSender`] (it blocks the task: for native clients only).
pub struct Blocking<'a>(pub &'a dyn NetworkClient);

impl core::fmt::Debug for Blocking<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Blocking")
    }
}

impl KdcSender for Blocking<'_> {
    async fn send(&mut self, request: &NetworkRequest) -> Result<Vec<u8>> {
        self.0.send(request).map_err(sspi_error)
    }
}

enum Engine {
    Portable {
        context: Box<SspiContext>,
        credentials: Option<CredentialsBuffers>,
    },
    #[cfg(windows)]
    System(Box<system_sspi::Context>),
}

/// The client side of the HTTP authentication of a WinRM connection.
pub struct HttpSecurity {
    engine: Engine,
    target: String,
    complete: bool,
    /// A `SEC_CHANNEL_BINDINGS` structure, sent with every step over TLS.
    channel_bindings: Option<Vec<u8>>,
    scheme: &'static str,
    protocol: Protocol,
}

impl core::fmt::Debug for HttpSecurity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpSecurity")
            .field("target", &self.target)
            .field("scheme", &self.scheme)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl HttpSecurity {
    /// A client context for the SPN `target` (`HTTP/server.example.com`), with the package and the security library of
    /// `credentials`. The current user is that of the calling thread, unless
    /// [`with_current_logon`](Credentials::with_current_logon) said before who that is.
    ///
    /// With the library of Windows it may block, as may every step: the logins of an account wait for each other.
    pub fn new(credentials: &Credentials, target: String) -> Result<Self> {
        let backend = credentials.checked_backend();
        let backend =
            backend.map_err(|e| Error::Http(HttpError::with_hresult(e.to_string(), hresult::INVALID_ARGUMENT)))?;
        #[cfg(windows)]
        if backend == SspiBackend::System {
            return Self::system(credentials, target);
        }
        debug_assert_eq!(backend, SspiBackend::Portable, "only Windows has another one");
        let username = match credentials.username.split_once('\\') {
            Some((domain, user)) => Username::new_down_level_logon_name(user, domain),
            None => Username::new(&credentials.username, credentials.domain.as_deref()),
        }
        .map_err(|e| Error::Http(format!("invalid user name: {e}").into()))?;
        let identity = AuthIdentity {
            username,
            password: credentials.password.clone().into(),
        };
        let client = credentials.client_name.clone();
        let kerberos_config = || match &credentials.kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, client.clone()),
            None => KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), client.clone()),
        };
        let (mut context, scheme, protocol) = match credentials.package {
            AuthPackage::Ntlm => (
                SspiContext::Ntlm(Ntlm::with_config(NtlmConfig::new(client.clone()))),
                "Negotiate",
                Protocol::Spnego,
            ),
            AuthPackage::Kerberos => (
                SspiContext::Kerberos(Kerberos::new_client_from_config(kerberos_config()).map_err(sspi_error)?),
                "Kerberos",
                Protocol::Kerberos,
            ),
            AuthPackage::Negotiate => {
                let config: Box<dyn sspi::negotiate::ProtocolConfig> = match &credentials.kdc_url {
                    Some(_) => Box::new(kerberos_config()),
                    None => Box::new(NtlmConfig::new(client.clone())),
                };
                let config = NegotiateConfig::new(config, Some(String::from("kerberos,ntlm")), client.clone());
                (
                    SspiContext::Negotiate(Negotiate::new_client(config).map_err(sspi_error)?),
                    "Negotiate",
                    Protocol::Spnego,
                )
            }
        };
        let handle = context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut context)
            .map_err(sspi_error)?
            .credentials_handle;
        Ok(Self {
            engine: Engine::Portable {
                context: Box::new(context),
                credentials: handle,
            },
            target,
            complete: false,
            channel_bindings: None,
            scheme,
            protocol,
        })
    }

    #[cfg(windows)]
    fn system(credentials: &Credentials, target: String) -> Result<Self> {
        use system_sspi::{Context, CurrentUser, Identity, KdcProxy, Options, Package, Protection};

        let user;
        let identity = if !credentials.username.is_empty() {
            Identity::account(
                &credentials.username,
                credentials.domain.as_deref(),
                &credentials.password,
            )
        } else if let Some(logon) = &credentials.logon {
            let current = logon
                .run(CurrentUser::new)
                .map_err(|e| Error::Http(HttpError::with_hresult(e.to_string(), hresult::ACCESS_DENIED)))?;
            user = current.map_err(system_error)?;
            Identity::User(&user)
        } else {
            Identity::CurrentUser
        };
        let (package, scheme, protocol) = match credentials.package {
            AuthPackage::Ntlm => (Package::Ntlm, "Negotiate", Protocol::Spnego),
            AuthPackage::Kerberos => (Package::Kerberos, "Kerberos", Protocol::Kerberos),
            AuthPackage::Negotiate => (Package::Negotiate, "Negotiate", Protocol::Spnego),
        };
        let kdc_proxy = credentials.kdc_url.as_deref().map(KdcProxy::from_url).transpose();
        let options = Options::new(Protection::IntegrityAndPrivacy).with_kdc_proxy(kdc_proxy.map_err(system_error)?);
        let context = Context::new(identity, package, &target, options).map_err(system_error)?;
        Ok(Self {
            engine: Engine::System(Box::new(context)),
            target,
            complete: false,
            channel_bindings: None,
            scheme,
            protocol,
        })
    }

    /// Binds the authentication to the TLS connection with the `tls-server-end-point` data ([RFC 5929] 4)
    /// of the server certificate `certificate` (DER).
    ///
    /// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
    pub fn bind_to_certificate(&mut self, certificate: &[u8]) {
        self.bind_to_end_point_hash(&certificate_hash(certificate));
    }

    /// Binds the authentication to the TLS connection with a precomputed `tls-server-end-point` hash: the
    /// hash of the server certificate with the hash function of its signature algorithm, SHA-256 for MD5 and
    /// SHA-1 ([RFC 5929] 4.1). For a certificate signed with SHA-256, SHA-1 or MD5 it is the certificate's
    /// SHA-256 thumbprint; a certificate signed with SHA-384 or SHA-512 needs that hash instead.
    ///
    /// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
    pub fn bind_to_end_point_hash(&mut self, hash: &[u8]) {
        let mut data = b"tls-server-end-point:".to_vec();
        data.extend_from_slice(hash);
        let mut bindings = Vec::with_capacity(32 + data.len());
        // Initiator and acceptor address types, lengths and offsets: all zero.
        bindings.extend_from_slice(&[0; 24]);
        bindings.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        bindings.extend_from_slice(&32u32.to_le_bytes());
        bindings.extend_from_slice(&data);
        self.channel_bindings = Some(bindings);
    }

    /// The `WWW-Authenticate` / `Authorization` scheme: `Negotiate` or `Kerberos`.
    pub fn scheme(&self) -> &'static str {
        self.scheme
    }

    /// The protocol of encrypted bodies.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Whether the exchange has completed.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// One step of the exchange, with a blocking client for the KDC; returns the token for the server
    /// (possibly empty).
    pub fn step(&mut self, server_token: Option<&[u8]>, network: &dyn NetworkClient) -> Result<Vec<u8>> {
        use futures_util::FutureExt as _;

        self.step_async(server_token, &mut Blocking(network))
            .now_or_never()
            .ok_or_else(|| Error::Http("a blocking KDC request did not complete".to_owned().into()))?
    }

    /// One step of the exchange, with KDC requests sent by `kdc` (which may await).
    ///
    /// The library of Windows does not use `kdc`: it talks to the KDC or its proxy itself, and blocks the thread until it answers. Where
    /// that matters, run the step on a thread that may wait.
    pub async fn step_async(&mut self, server_token: Option<&[u8]>, kdc: &mut impl KdcSender) -> Result<Vec<u8>> {
        let mut input = self.input(server_token);
        let (context, credentials) = match &mut self.engine {
            Engine::Portable { context, credentials } => (context, credentials),
            // It asks the KDC, or its proxy, by itself.
            #[cfg(windows)]
            Engine::System(context) => {
                if server_token.is_none() {
                    context.set_channel_bindings(self.channel_bindings.clone());
                }
                let step = context.step(server_token).map_err(system_error)?;
                self.complete = step.complete;
                return Ok(step.token);
            }
        };
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let mut builder = context
                .initialize_security_context()
                .with_credentials_handle(credentials)
                .with_context_requirements(requirements())
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.target)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = context
                .initialize_security_context_impl(&mut builder)
                .map_err(sspi_error)?;
            let mut state = generator.start();
            loop {
                match state {
                    GeneratorState::Suspended(request) => {
                        let response = kdc
                            .send(&request)
                            .await
                            .map_err(|e| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, e.to_string()));
                        state = generator.resume(response);
                    }
                    GeneratorState::Completed(result) => break result.map_err(sspi_error)?.status,
                }
            }
        };
        self.finish(status, output)
    }

    fn input(&self, server_token: Option<&[u8]>) -> Vec<SecurityBuffer> {
        let mut input = Vec::with_capacity(2);
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        if let Some(bindings) = &self.channel_bindings {
            input.push(SecurityBuffer::new(bindings.clone(), BufferType::ChannelBindings));
        }
        input
    }

    fn finish(&mut self, status: SecurityStatus, output: [SecurityBuffer; 1]) -> Result<Vec<u8>> {
        self.complete = match status {
            SecurityStatus::Ok | SecurityStatus::CompleteNeeded => true,
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => false,
            other => return Err(Error::Http(format!("unexpected SSPI status {other:?}").into())),
        };
        let [output] = output;
        Ok(output.buffer)
    }

    /// Seals `data` in place and returns the security trailer.
    pub fn seal(&mut self, data: &mut [u8]) -> Result<Vec<u8>> {
        let context = match &mut self.engine {
            Engine::Portable { context, .. } => context,
            #[cfg(windows)]
            Engine::System(context) => {
                use system_sspi::Buffer;

                let mut trailer = vec![0; context.sizes().map_err(system_error)?.security_trailer];
                let lengths = context
                    .encrypt(&mut [Buffer::Token(&mut trailer), Buffer::Data(data)])
                    .map_err(system_error)?;
                trailer.truncate(lengths.token);
                return Ok(trailer);
            }
        };
        let size = context.query_context_sizes().map_err(sspi_error)?.security_trailer;
        let mut trailer = vec![0; usize::try_from(size).map_err(|_| Error::Http("trailer size".to_owned().into()))?];
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut trailer),
            SecurityBufferRef::data_buf(data),
        ];
        context
            .encrypt_message(EncryptionFlags::empty(), &mut buffers)
            .map_err(sspi_error)?;
        Ok(trailer)
    }

    /// Unseals `sealed` in place, with its security trailer.
    pub fn unseal(&mut self, trailer: &mut [u8], sealed: &mut [u8]) -> Result<()> {
        let context = match &mut self.engine {
            Engine::Portable { context, .. } => context,
            #[cfg(windows)]
            Engine::System(context) => {
                use system_sspi::Buffer;

                return context
                    .decrypt(&mut [Buffer::Token(trailer), Buffer::Data(sealed)])
                    .map_err(system_error);
            }
        };
        let mut buffers = [
            SecurityBufferRef::token_buf(trailer),
            SecurityBufferRef::data_buf(sealed),
        ];
        context.decrypt_message(&mut buffers).map_err(sspi_error)?;
        Ok(())
    }
}

fn requirements() -> ClientRequestFlags {
    ClientRequestFlags::MUTUAL_AUTH
        | ClientRequestFlags::INTEGRITY
        | ClientRequestFlags::CONFIDENTIALITY
        | ClientRequestFlags::SEQUENCE_DETECT
        | ClientRequestFlags::REPLAY_DETECT
}

/// The hash of the certificate `der` for `tls-server-end-point` ([RFC 5929] 4.1): with the hash function of
/// its signature algorithm (for RSASSA-PSS, the one of its parameters), SHA-256 when that is MD5 or SHA-1. An
/// algorithm without a SHA-2 hash (Ed25519, SHA-3) or a certificate that does not parse gets SHA-256, which is
/// what Windows binds to for them.
///
/// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929#section-4.1
pub fn certificate_hash(der: &[u8]) -> Vec<u8> {
    use picky_asn1_x509::AlgorithmIdentifierParameters;
    use sha2::Digest as _;

    enum Hash {
        Sha224,
        Sha256,
        Sha384,
        Sha512,
    }
    let hash = picky::x509::Cert::from_der(der)
        .ok()
        .map_or(Hash::Sha256, |certificate| {
            let algorithm = certificate.signature_algorithm();
            if let AlgorithmIdentifierParameters::RsassaPss(parameters) = algorithm.parameters() {
                return match parameters.hash_algorithm {
                    picky_asn1_x509::HashAlgorithm::SHA224 => Hash::Sha224,
                    picky_asn1_x509::HashAlgorithm::SHA384 => Hash::Sha384,
                    picky_asn1_x509::HashAlgorithm::SHA512 => Hash::Sha512,
                    _ => Hash::Sha256,
                };
            }
            let oid: String = algorithm.oid().into();
            match oid.as_str() {
                // sha224WithRSAEncryption, ecdsa-with-SHA224.
                "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => Hash::Sha224,
                // sha384WithRSAEncryption, ecdsa-with-SHA384.
                "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => Hash::Sha384,
                // sha512WithRSAEncryption, ecdsa-with-SHA512.
                "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => Hash::Sha512,
                _ => Hash::Sha256,
            }
        });
    match hash {
        Hash::Sha224 => sha2::Sha224::digest(der).to_vec(),
        Hash::Sha256 => sha2::Sha256::digest(der).to_vec(),
        Hash::Sha384 => sha2::Sha384::digest(der).to_vec(),
        Hash::Sha512 => sha2::Sha512::digest(der).to_vec(),
    }
}

#[cfg(test)]
mod certificate_hash_tests {
    #![allow(clippy::unwrap_used)]

    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;
    use sha2::Digest as _;

    use super::certificate_hash;

    fn certificate(key: &PrivateKey, algorithm: SignatureAlgorithm) -> Vec<u8> {
        CertificateBuilder::new()
            .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
            .self_signed(DirectoryName::new_common_name("server"), key)
            .signature_hash_type(algorithm)
            .build()
            .unwrap()
            .to_der()
            .unwrap()
    }

    // RFC 5929 4.1: the hash function of the signature algorithm.
    #[test]
    fn the_hash_follows_the_signature_algorithm() {
        let rsa = PrivateKey::generate_rsa(2048).unwrap();
        for (hash, expected) in [
            (HashAlgorithm::SHA2_256, 32),
            (HashAlgorithm::SHA2_384, 48),
            (HashAlgorithm::SHA2_512, 64),
        ] {
            let der = certificate(&rsa, SignatureAlgorithm::RsaPkcs1v15(hash));
            assert_eq!(certificate_hash(&der).len(), expected, "{hash:?}");
        }
        let ec = PrivateKey::generate_ec(EcCurve::NistP384).unwrap();
        let der = certificate(&ec, SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_384));
        assert_eq!(certificate_hash(&der), sha2::Sha384::digest(&der).to_vec());
    }

    // The OID of a SHA-384 algorithm elsewhere in the certificate (here in a name) does not count.
    #[test]
    fn only_the_signature_algorithm_counts() {
        let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let name = DirectoryName::new_common_name("\u{6}\u{8}*\u{86}H\u{ce}=\u{4}\u{3}\u{3}");
        let der = CertificateBuilder::new()
            .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
            .self_signed(name, &key)
            .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
            .build()
            .unwrap()
            .to_der()
            .unwrap();
        assert_eq!(certificate_hash(&der), sha2::Sha256::digest(&der).to_vec());
    }

    // No SHA-2 hash in the algorithm, or no certificate: SHA-256.
    #[test]
    fn other_algorithms_get_sha256() {
        let key = PrivateKey::generate_ed(picky::key::EdAlgorithm::Ed25519, false).unwrap();
        let der = certificate(&key, SignatureAlgorithm::Ed25519);
        assert_eq!(certificate_hash(&der), sha2::Sha256::digest(&der).to_vec());
        assert_eq!(certificate_hash(b"not a certificate").len(), 32);
    }
}
