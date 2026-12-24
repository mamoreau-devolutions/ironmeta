//! CredSSP for WinRM ([MS-CSSP], [MS-WSMV] 2.2.9.1.2): a TLS 1.2 session tunneled through the `CredSSP`
//! HTTP authentication headers, the CredSSP exchange (SPNEGO, then the delegated credentials) inside it, and
//! then message encryption with that TLS session.
//!
//! The server certificate is not checked against a CA: CredSSP binds the TLS session to the authenticated
//! server through the public key echoed in `pubKeyAuth`, as for RDP. Only Kerberos also proves the name of that server,
//! so that a server gets the credentials after NTLM only when the application allows it.
//!
//! TLS 1.2 only: Windows' CredSSP does not negotiate TLS 1.3, and the WinRM framing of sealed messages counts the
//! 16-octet tag of a TLS 1.2 record as their signature. So CredSSP has no post-quantum key exchange; HTTPS does.

use std::io::{Read as _, Write as _};
use std::sync::Arc;

use ironmsrpc_tokio::connector::Credentials;
use ironmsrpc_tokio::connector::sspi::credssp::{
    ClientMode, ClientState, CredSspClient, CredSspMode, NtlmDelegation, TsRequest,
};
use ironmsrpc_tokio::connector::sspi::network_client::NetworkClient;
use ironmsrpc_tokio::connector::sspi::ntlm::NtlmConfig;
use ironmsrpc_tokio::connector::sspi::{self, AuthIdentity, KerberosConfig, NegotiateConfig, Username};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConnection, DigitallySignedStruct, SignatureScheme};

use ironwmi_wsman::encryption;

use ironwmi_pdu::hresult;
use ironwmi_winrm::HttpError;

use crate::error::{Error, Result};

fn tls_error(e: impl core::fmt::Display) -> Error {
    Error::Http(format!("CredSSP TLS: {e}").into())
}

/// Accepts the server certificate: CredSSP checks the server's public key itself.
#[derive(Debug)]
struct PublicKeyBoundByCredSsp(Arc<CryptoProvider>);

impl ServerCertVerifier for PublicKeyBoundByCredSsp {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> core::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        // WinRM's CredSSP certificate has a 1024-bit RSA key, which only PKCS #1 v1.5 verifies here.
        use aws_lc_rs::signature;
        let parameters = match dss.scheme {
            SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            _ => return verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms),
        };
        let key = subject_public_key(cert.as_ref())
            .ok_or(rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        signature::UnparsedPublicKey::new(parameters, key)
            .verify(message, dss.signature())
            .map(|()| HandshakeSignatureValid::assertion())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> core::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // PKCS #1 rather than PSS for RSA, which the server picks from this list (TLS 1.2).
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
        ]
    }
}

/// The TLS session of a CredSSP connection, driven through memory buffers.
pub(crate) struct CredSspSession {
    tls: ClientConnection,
}

/// The size of the part of a sealed message counted as its "signature" in the encrypted body: the AEAD tag
/// of a TLS 1.2 record (AES-GCM and ChaCha20-Poly1305).
pub(crate) const TRAILER_LEN: usize = 16;

impl CredSspSession {
    pub(crate) fn new(server: &str) -> Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PublicKeyBoundByCredSsp(provider)))
            .with_no_client_auth();
        let name = ServerName::try_from(server.to_owned()).map_err(tls_error)?;
        Ok(Self {
            tls: ClientConnection::new(Arc::new(config), name).map_err(tls_error)?,
        })
    }

    pub(crate) fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    /// The TLS records waiting to be sent.
    pub(crate) fn outgoing(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out).map_err(tls_error)?;
        }
        Ok(out)
    }

    /// Feeds TLS records from the server and returns the application data they carried.
    pub(crate) fn incoming(&mut self, mut records: &[u8]) -> Result<Vec<u8>> {
        let mut plain = Vec::new();
        while !records.is_empty() {
            self.tls.read_tls(&mut records).map_err(tls_error)?;
            self.tls.process_new_packets().map_err(tls_error)?;
            match self.tls.reader().read_to_end(&mut plain) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(tls_error(e)),
            }
        }
        Ok(plain)
    }

    /// Decrypts the body of a response: its parts, each with the records of a piece of the envelope.
    pub(crate) fn open(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        let mut envelope = Vec::new();
        for part in encryption::decode_all(body).map_err(Error::WsMan)? {
            let mut records = part.signature.to_vec();
            records.extend_from_slice(part.sealed);
            let plain = self.incoming(&records)?;
            // The length is not protected, unlike the records.
            if plain.len() != part.plain_length {
                return Err(Error::Http(
                    "a CredSSP part does not have the length that it says".to_owned().into(),
                ));
            }
            envelope.extend_from_slice(&plain);
        }
        Ok(envelope)
    }

    /// Seals `plain` into TLS records.
    pub(crate) fn wrap(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        self.tls.writer().write_all(plain).map_err(tls_error)?;
        self.outgoing()
    }

    /// The public key of the server certificate (the content of `subjectPublicKey`), for `pubKeyAuth`.
    pub(crate) fn server_public_key(&self) -> Result<Vec<u8>> {
        let certificate = self
            .tls
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| tls_error("no server certificate"))?;
        subject_public_key(certificate.as_ref()).ok_or_else(|| tls_error("cannot read the server public key"))
    }
}

/// A DER element: (tag, content, rest).
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// `Certificate.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey`, without the unused-bits octet.
fn subject_public_key(certificate: &[u8]) -> Option<Vec<u8>> {
    let (_, certificate, _) = der(certificate)?;
    let (_, tbs, _) = der(certificate)?;
    let mut rest = tbs;
    let (tag, _, after) = der(rest)?;
    if tag == 0xA0 {
        rest = after; // version
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        rest = der(rest)?.2;
    }
    let (_, spki, _) = der(rest)?;
    let (_, _, spki) = der(spki)?; // algorithm
    let (tag, bits, _) = der(spki)?;
    (tag == 0x03).then(|| bits.get(1..).map(<[u8]>::to_vec))?
}

/// The CredSSP exchange over the TLS session.
pub(crate) struct CredSspExchange {
    client: CredSspClient,
    network: Arc<dyn NetworkClient + Send + Sync>,
}

impl CredSspExchange {
    pub(crate) fn new(
        credentials: &Credentials,
        spn: String,
        public_key: Vec<u8>,
        ntlm_delegation: NtlmDelegation,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> Result<Self> {
        let sspi_error = |e: sspi::Error| Error::Http(HttpError::security("CredSSP", &e));
        let username = match credentials.username.split_once('\\') {
            Some((domain, user)) => Username::new_down_level_logon_name(user, domain),
            None => Username::new(&credentials.username, credentials.domain.as_deref()),
        }
        .map_err(|e| Error::Http(format!("invalid user name: {e}").into()))?;
        let identity = AuthIdentity {
            username,
            password: credentials.password.clone().into(),
        };
        let client_name = credentials.client_name.clone();
        let protocol: Box<dyn sspi::negotiate::ProtocolConfig> = match &credentials.kdc_url {
            Some(url) => Box::new(KerberosConfig::new_with_kdc_url(url, client_name.clone())),
            None => Box::new(NtlmConfig::new(client_name.clone())),
        };
        let negotiate = NegotiateConfig::new(protocol, Some(String::from("kerberos,ntlm")), client_name);
        let client = CredSspClient::new(
            public_key,
            sspi::Credentials::AuthIdentity(identity),
            CredSspMode::WithCredentials,
            ClientMode::Negotiate(negotiate),
            spn,
        )
        .map_err(sspi_error)?
        .with_ntlm_delegation(ntlm_delegation);
        Ok(Self { client, network })
    }

    /// Processes the server's `TSRequest` (an empty one to start); returns the encoded `TSRequest` to send
    /// and whether it is the last one.
    pub(crate) fn step(&mut self, server: Option<&[u8]>) -> Result<(Vec<u8>, bool)> {
        let request = match server {
            Some(bytes) => TsRequest::from_buffer(bytes).map_err(|e| Error::Http(format!("CredSSP: {e}").into()))?,
            None => TsRequest::default(),
        };
        let state = self
            .client
            .process(request)
            .resolve_with_client(self.network.as_ref())
            .map_err(|e| match e.error_type {
                sspi::ErrorKind::PolicyNtlmOnly => Error::Http(HttpError::with_hresult(
                    "CredSSP: the server authenticated with NTLM, which does not prove its name, and NTLM is not allowed",
                    hresult::ACCESS_DENIED,
                )),
                _ => Error::Http(format!("CredSSP: {e}").into()),
            })?;
        let (reply, last) = match state {
            ClientState::ReplyNeeded(reply) => (reply, false),
            ClientState::FinalMessage(reply) => (reply, true),
        };
        let mut encoded = Vec::new();
        reply
            .encode_ts_request(&mut encoded)
            .map_err(|e| Error::Http(format!("CredSSP: {e}").into()))?;
        Ok((encoded, last))
    }
}
