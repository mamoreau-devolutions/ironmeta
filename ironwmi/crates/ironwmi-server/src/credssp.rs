//! CredSSP clients ([MS-CSSP], [MS-WSMV] 2.2.9.1.2): a TLS 1.2 session tunneled through the `CredSSP`
//! HTTP authentication headers, the CredSSP exchange inside it, and then messages sealed with that TLS session
//! (`application/HTTP-CredSSP-session-encrypted`). Inside it, an NTLM client (raw, as Windows sends it, or in
//! SPNEGO) is authenticated by the credentials it delegates, which must be those of one of the accounts; with a
//! [`KerberosService`](crate::KerberosService), a client whose SPNEGO token offers Kerberos is authenticated by
//! its ticket, and its principal must name one of the accounts (its delegated credentials, those of its own
//! account, are not checked).
//!
//! [MS-CSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/
//! [MS-WSMV]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/
//!
//! TLS 1.2 only: Windows' CredSSP does not negotiate TLS 1.3, and the WinRM framing of sealed messages counts the
//! 16-octet tag of a TLS 1.2 record as their signature. So CredSSP has no post-quantum key exchange; HTTPS does.

use std::io::{self, Read as _, Write as _};
use std::sync::Arc;

use ironwmi_wsman::encryption::{self, Protocol};
use secrecy::ExposeSecret as _;
use sspi::credssp::{CredSspServer, CredentialsProxy, ServerMode, ServerState, TsRequest};
use sspi::ntlm::NtlmConfig;
use sspi::{AuthIdentity, NegotiateConfig, Username, UsernameParts};

use crate::{AuthMethod, ClientIdentity, ServerConfig};

/// The part of a sealed message counted as its "signature" in the encrypted body, as WinRM frames it: the
/// first 16 octets of the TLS records.
const TRAILER_LEN: usize = 16;
/// The largest envelope part sealed at once.
const PART: usize = 16 * 1024;

/// The certificate of the TLS session CredSSP runs in. Clients do not check it against a CA: CredSSP binds
/// the session to the server through its public key (`pubKeyAuth`), which the server proves it knows by
/// completing the TLS handshake. Windows uses a self-signed certificate.
#[derive(Clone)]
pub struct CredSspService {
    tls: Arc<rustls::ServerConfig>,
    public_key: Vec<u8>,
}

impl core::fmt::Debug for CredSspService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CredSspService").finish_non_exhaustive()
    }
}

impl CredSspService {
    /// The TLS 1.2 session of the certificate `chain` (DER, the server's first) and its PKCS #8 `key`.
    pub fn new(chain: Vec<Vec<u8>>, key: Vec<u8>) -> io::Result<Self> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let invalid = |e: &dyn core::fmt::Display| io::Error::new(io::ErrorKind::InvalidInput, e.to_string());
        let public_key = chain
            .first()
            .and_then(|der| subject_public_key(der))
            .ok_or_else(|| invalid(&"cannot read the certificate's public key"))?;
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        // AES-GCM, whose records carry their sequence number (see `Sealing`).
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.retain(|suite| {
            matches!(
                suite.suite(),
                rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                    | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            )
        });
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| invalid(&e))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| invalid(&e))?;
        let mut tls = tls;
        tls.enable_secret_extraction = true;
        Ok(Self {
            tls: Arc::new(tls),
            public_key,
        })
    }
}

/// The accounts NTLM inside CredSSP checks the client against.
struct Accounts(Vec<AuthIdentity>);

/// Whether the first token of a CredSSP client is a raw NTLM message: Windows sends NTLM without SPNEGO inside
/// CredSSP when it cannot use Kerberos (as RDP clients do).
const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";

impl CredentialsProxy for Accounts {
    type AuthenticationData = AuthIdentity;

    fn auth_data_by_user(&mut self, username: &Username) -> io::Result<AuthIdentity> {
        self.0
            .iter()
            .find(|i| {
                i.username.account_name().eq_ignore_ascii_case(username.account_name())
                    && domain(&i.username).map(str::to_ascii_lowercase) == domain(username).map(str::to_ascii_lowercase)
            })
            .map(|i| AuthIdentity {
                // NTLM computes the response with the user name and domain as the client wrote them.
                username: username.clone(),
                password: i.password.clone(),
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown user"))
    }

    fn auth_data(&mut self) -> io::Result<Vec<AuthIdentity>> {
        Ok(self.0.clone())
    }
}

pub(crate) enum CredSspStep {
    /// The exchange continues: answer 401 with these TLS records.
    Continue(Vec<u8>),
    /// The client delegated the credentials of this account: answer 200, with these records if any.
    Done(ClientIdentity, Vec<u8>),
}

/// The CredSSP context of a connection.
pub(crate) struct CredSspAcceptor {
    /// The TLS session until the client is authenticated.
    tls: Option<rustls::ServerConnection>,
    /// The keys of the TLS session, then.
    sealing: Option<Sealing>,
    /// Made from the first `TSRequest`: raw NTLM or SPNEGO, as the client chose.
    server: Option<CredSspServer<Accounts>>,
    public_key: Vec<u8>,
    identities: Vec<AuthIdentity>,
    computer_name: String,
    kerberos: Option<crate::KerberosService>,
}

fn error(e: impl core::fmt::Display) -> String {
    format!("CredSSP: {e}")
}

impl CredSspAcceptor {
    pub(crate) fn new(service: &CredSspService, config: &ServerConfig) -> Result<Self, String> {
        let tls = rustls::ServerConnection::new(Arc::clone(&service.tls)).map_err(error)?;
        let identities = crate::auth::identities(&config.domain, &config.users).map_err(error)?;
        Ok(Self {
            tls: Some(tls),
            sealing: None,
            server: None,
            public_key: service.public_key.clone(),
            identities,
            computer_name: config.computer_name.clone(),
            kerberos: config.kerberos.clone(),
        })
    }

    fn server(&mut self, request: &TsRequest) -> Result<&mut CredSspServer<Accounts>, String> {
        if self.server.is_none() {
            let token = request.nego_tokens.as_deref().unwrap_or_default();
            let raw_ntlm = token.starts_with(NTLM_SIGNATURE);
            let kerberos = self
                .kerberos
                .as_ref()
                .filter(|_| !raw_ntlm && crate::auth::offers_kerberos(token));
            let ntlm = NtlmConfig::new(self.computer_name.clone());
            let accounts = Accounts(self.identities.clone());
            if let Some(service) = kerberos {
                let config = crate::auth::server_config(service, &self.computer_name).map_err(error)?;
                let mode = ServerMode::Negotiate(NegotiateConfig::new(
                    Box::new(config),
                    Some("kerberos,!ntlm".to_owned()),
                    self.computer_name.clone(),
                ));
                let server = CredSspServer::new(self.public_key.clone(), accounts, mode).map_err(error)?;
                self.server = Some(server.authorizing_kerberos_externally());
                return self.server.as_mut().ok_or_else(|| error("no server"));
            }
            let mode = if raw_ntlm {
                ServerMode::Ntlm(ntlm)
            } else {
                ServerMode::Negotiate(NegotiateConfig::new(
                    Box::new(ntlm),
                    Some("ntlm,!kerberos".to_owned()),
                    self.computer_name.clone(),
                ))
            };
            self.server = Some(CredSspServer::new(self.public_key.clone(), accounts, mode).map_err(error)?);
        }
        self.server.as_mut().ok_or_else(|| error("no server"))
    }

    fn tls(&mut self) -> Result<&mut rustls::ServerConnection, String> {
        self.tls.as_mut().ok_or_else(|| error("the exchange is over"))
    }

    /// Takes the TLS records of an `Authorization: CredSSP` header.
    pub(crate) fn step(&mut self, records: &[u8], config: &ServerConfig) -> Result<CredSspStep, String> {
        let plain = self.incoming(records)?;
        if self.tls()?.is_handshaking() || plain.is_empty() {
            return Ok(CredSspStep::Continue(self.outgoing()?));
        }
        let request = TsRequest::from_buffer(&plain).map_err(error)?;
        let kdc_client = self.kerberos.as_ref().and_then(|service| service.kdc_client.clone());
        let mut process = self.server(&request)?.process(request);
        let state = match kdc_client {
            Some(client) => process.resolve_with_client(client.as_ref()),
            None => process.resolve_to_result(),
        };
        drop(process);
        match state {
            Ok(ServerState::ReplyNeeded(reply)) => {
                let mut encoded = Vec::new();
                reply.encode_ts_request(&mut encoded).map_err(error)?;
                Ok(CredSspStep::Continue(self.wrap(&encoded)?))
            }
            Ok(ServerState::Finished(delegated)) => {
                let principal = self
                    .server
                    .as_ref()
                    .and_then(|server| server.client_principal())
                    .cloned();
                let identity = match principal {
                    Some(principal) => {
                        let realm = principal.realm();
                        let user = crate::auth::authorize_principal(
                            &config.users,
                            &config.domain,
                            self.kerberos.as_ref().and_then(crate::KerberosService::realm),
                            principal.components(),
                            realm,
                        )
                        .map_err(error)?;
                        ClientIdentity {
                            user,
                            domain: Some(realm.to_owned()),
                            method: AuthMethod::CredSspKerberos,
                        }
                    }
                    None => verify_delegated(config, &delegated)
                        .ok_or_else(|| error("the delegated credentials are not those of an account"))?,
                };
                let records = self.outgoing()?;
                let tls = self.tls.take().ok_or_else(|| error("the exchange is over"))?;
                self.sealing = Some(Sealing::new(tls.dangerous_extract_secrets().map_err(error)?)?);
                Ok(CredSspStep::Done(identity, records))
            }
            Err(e) => Err(error(e.error)),
        }
    }

    fn outgoing(&mut self) -> Result<Vec<u8>, String> {
        let tls = self.tls()?;
        let mut out = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut out).map_err(error)?;
        }
        Ok(out)
    }

    fn incoming(&mut self, mut records: &[u8]) -> Result<Vec<u8>, String> {
        let tls = self.tls()?;
        let mut plain = Vec::new();
        while !records.is_empty() {
            tls.read_tls(&mut records).map_err(error)?;
            tls.process_new_packets().map_err(error)?;
            match tls.reader().read_to_end(&mut plain) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(error(e)),
            }
        }
        Ok(plain)
    }

    fn wrap(&mut self, plain: &[u8]) -> Result<Vec<u8>, String> {
        self.tls()?.writer().write_all(plain).map_err(error)?;
        self.outgoing()
    }

    fn sealing(&mut self) -> Result<&mut Sealing, String> {
        self.sealing
            .as_mut()
            .ok_or_else(|| error("the client is not authenticated"))
    }

    /// The envelope of an encrypted request body (one part or several).
    pub(crate) fn unseal(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut envelope = Vec::new();
        for part in encryption::decode_all(body).map_err(error)? {
            let mut records = part.signature.to_vec();
            records.extend_from_slice(part.sealed);
            let plain = self.sealing()?.open(&records)?;
            // The length is not protected, unlike the records.
            if plain.len() != part.plain_length {
                return Err("a CredSSP part does not have the length that it says".to_owned());
            }
            envelope.extend_from_slice(&plain);
        }
        Ok(envelope)
    }

    /// The encrypted body of `plain` and its `Content-Type`, in parts of at most 16 KiB.
    pub(crate) fn seal(&mut self, plain: &[u8]) -> Result<(Vec<u8>, String), String> {
        let closing = b"--Encrypted Boundary--\r\n";
        let chunks: Vec<&[u8]> = plain.chunks(PART).collect();
        let mut body = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let wrapped = self.sealing()?.seal(chunk)?;
            let (signature, sealed) = wrapped.split_at(TRAILER_LEN.min(wrapped.len()));
            let mut part = encryption::encode(Protocol::CredSsp, chunk.len(), signature, sealed);
            if i + 1 < chunks.len() {
                part.truncate(part.len().saturating_sub(closing.len()));
            }
            body.extend_from_slice(&part);
        }
        let content_type = if chunks.len() > 1 {
            Protocol::CredSsp
                .content_type()
                .replace("multipart/encrypted", "multipart/x-multi-encrypted")
        } else {
            Protocol::CredSsp.content_type()
        };
        Ok((body, content_type))
    }
}

/// The record protection of the TLS session once the client is authenticated (TLS 1.2 with AES-GCM), done
/// here rather than by rustls: a Windows client skips a sequence number before its first message (its record
/// nonces, which SChannel makes the sequence numbers, go 0 to 3 for the handshake and the CredSSP exchange, then
/// 5), which Windows servers accept. A record is opened with the next sequence number, else with the one its
/// explicit nonce gives (as SChannel numbers them); the count then goes on from the one that opened it.
struct Sealing {
    rx: aws_lc_rs::aead::LessSafeKey,
    rx_salt: [u8; 4],
    rx_sequence: u64,
    tx: aws_lc_rs::aead::LessSafeKey,
    tx_salt: [u8; 4],
    tx_sequence: u64,
}

/// The record header: application data, TLS 1.2.
const APPLICATION_DATA: [u8; 3] = [23, 3, 3];
/// The explicit nonce and the tag of an AES-GCM record.
const EXPLICIT_NONCE: usize = 8;
const TAG: usize = 16;

impl Sealing {
    fn new(secrets: rustls::ExtractedSecrets) -> Result<Self, String> {
        let (tx, tx_salt) = Self::key(secrets.tx.1)?;
        let (rx, rx_salt) = Self::key(secrets.rx.1)?;
        Ok(Self {
            rx,
            rx_salt,
            rx_sequence: secrets.rx.0,
            tx,
            tx_salt,
            tx_sequence: secrets.tx.0,
        })
    }

    fn key(secrets: rustls::ConnectionTrafficSecrets) -> Result<(aws_lc_rs::aead::LessSafeKey, [u8; 4]), String> {
        use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, LessSafeKey, UnboundKey};
        use rustls::ConnectionTrafficSecrets;
        let (algorithm, key, iv) = match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (&AES_128_GCM, key, iv),
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (&AES_256_GCM, key, iv),
            _ => return Err(error("not an AES-GCM cipher suite")),
        };
        let salt = iv
            .as_ref()
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or_else(|| error("short IV"))?;
        let key = UnboundKey::new(algorithm, key.as_ref()).map_err(error)?;
        Ok((LessSafeKey::new(key), salt))
    }

    fn nonce(salt: [u8; 4], explicit: [u8; EXPLICIT_NONCE]) -> aws_lc_rs::aead::Nonce {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&salt);
        nonce[4..].copy_from_slice(&explicit);
        aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce)
    }

    /// The additional data of a record: sequence number, header and plaintext length.
    fn aad(sequence: [u8; 8], length: usize) -> Result<aws_lc_rs::aead::Aad<[u8; 13]>, String> {
        let length = u16::try_from(length).map_err(|_| error("record too long"))?;
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&sequence);
        aad[8..11].copy_from_slice(&APPLICATION_DATA);
        aad[11..].copy_from_slice(&length.to_be_bytes());
        Ok(aws_lc_rs::aead::Aad::from(aad))
    }

    /// The plaintext of application data `records`.
    fn open(&mut self, mut records: &[u8]) -> Result<Vec<u8>, String> {
        let mut plain = Vec::new();
        while !records.is_empty() {
            let (header, rest) = records.split_at_checked(5).ok_or_else(|| error("truncated record"))?;
            if header.get(..3) != Some(&APPLICATION_DATA[..]) {
                return Err(error("not an application data record"));
            }
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let (body, next) = rest.split_at_checked(length).ok_or_else(|| error("truncated record"))?;
            records = next;
            let (explicit, sealed) = body
                .split_at_checked(EXPLICIT_NONCE)
                .ok_or_else(|| error("short record"))?;
            let explicit = <[u8; EXPLICIT_NONCE]>::try_from(explicit).map_err(error)?;
            let plain_length = sealed.len().checked_sub(TAG).ok_or_else(|| error("short record"))?;
            let mut opened = None;
            // The expected sequence number, or the one the explicit nonce gives (the Windows client skips one):
            // only ahead of the expected one, so that a record already opened is not accepted again.
            let claimed = u64::from_be_bytes(explicit);
            let candidates = [Some(self.rx_sequence), (claimed > self.rx_sequence).then_some(claimed)];
            for sequence in candidates.into_iter().flatten() {
                let mut buffer = sealed.to_vec();
                let aad = Self::aad(sequence.to_be_bytes(), plain_length)?;
                if let Ok(text) = self
                    .rx
                    .open_in_place(Self::nonce(self.rx_salt, explicit), aad, &mut buffer)
                {
                    opened = Some((sequence, text.to_vec()));
                    break;
                }
            }
            let (sequence, text) = opened.ok_or_else(|| error("cannot decrypt the client's message"))?;
            self.rx_sequence = sequence.wrapping_add(1);
            plain.extend_from_slice(&text);
        }
        Ok(plain)
    }

    /// `plain` as application data records.
    fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut records = Vec::new();
        for chunk in plain.chunks(PART) {
            let explicit = self.tx_sequence.to_be_bytes();
            self.tx_sequence += 1;
            let mut buffer = chunk.to_vec();
            self.tx
                .seal_in_place_append_tag(
                    Self::nonce(self.tx_salt, explicit),
                    Self::aad(explicit, chunk.len())?,
                    &mut buffer,
                )
                .map_err(error)?;
            let length = u16::try_from(EXPLICIT_NONCE + buffer.len()).map_err(|_| error("record too long"))?;
            records.extend_from_slice(&APPLICATION_DATA);
            records.extend_from_slice(&length.to_be_bytes());
            records.extend_from_slice(&explicit);
            records.extend_from_slice(&buffer);
        }
        Ok(records)
    }
}

/// The account of the credentials a client delegated: its user name (with no domain, `.`, the server's
/// domain or a DNS domain whose first label is it) and password.
fn verify_delegated(config: &ServerConfig, delegated: &AuthIdentity) -> Option<ClientIdentity> {
    let domain = domain(&delegated.username).filter(|d| !d.is_empty() && *d != ".");
    if let Some(domain) = domain {
        let label = domain.split('.').next().unwrap_or(domain);
        if !label.eq_ignore_ascii_case(&config.domain) {
            return None;
        }
    }
    let user = delegated.username.account_name();
    let known = crate::auth::verify_password(config, user, delegated.password.expose_secret())?;
    Some(ClientIdentity {
        user: known.username.clone(),
        domain: domain.map(|_| config.domain.clone()),
        method: AuthMethod::CredSsp,
    })
}

/// The NetBIOS domain or the UPN suffix of `username`.
fn domain(username: &Username) -> Option<&str> {
    match username.parts() {
        UsernameParts::UserPrincipalName(upn) => Some(upn.suffix()),
        UsernameParts::DownLevelLogonName(name) => name.netbios_domain(),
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
        let (bytes, rest) = rest.split_at(n);
        (bytes.iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b)), rest)
    };
    (rest.len() >= len).then(|| {
        let (content, rest) = rest.split_at(len);
        (tag, content, rest)
    })
}

/// `Certificate.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey`, without the unused-bits octet: what
/// CredSSP's `pubKeyAuth` covers.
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

#[cfg(test)]
mod tests {
    //! A client that does what the Windows CredSSP client does, against a server over TCP: raw NTLM inside
    //! CredSSP, its first message (in UTF-16) in the request that delegates the credentials, and a record
    //! sequence number skipped before it.

    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::sync::Arc;

    use ironwmi_wsman::encryption::{self, Protocol};
    use ironwmi_wsman::{Instance, Settings, Value, request};
    use sspi::credssp::{ClientMode, ClientState, CredSspClient, CredSspMode, TsRequest};
    use sspi::ntlm::NtlmConfig;
    use sspi::{AuthIdentity, Username};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::{CredSspService, Sealing, subject_public_key};
    use crate::{Repository, ServerConfig, WinRmServer};

    fn service() -> CredSspService {
        use picky::hash::HashAlgorithm;
        use picky::key::{EcCurve, PrivateKey};
        use picky::signature::SignatureAlgorithm;
        use picky::x509::certificate::CertificateBuilder;
        use picky::x509::date::UtcDate;
        use picky::x509::name::DirectoryName;

        let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let certificate = CertificateBuilder::new()
            .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
            .self_signed(DirectoryName::new_common_name("WSMan"), &key)
            .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
            .build()
            .unwrap();
        CredSspService::new(vec![certificate.to_der().unwrap()], key.to_pkcs8().unwrap()).unwrap()
    }

    /// Accepts any certificate, as CredSSP clients do (the session is bound to the key by `pubKeyAuth`).
    #[derive(Debug)]
    struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            certificate: &rustls::pki_types::CertificateDer<'_>,
            signature: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            let algorithms = &self.0.signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, certificate, signature, algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &rustls::pki_types::CertificateDer<'_>,
            signature: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            let algorithms = &self.0.signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, certificate, signature, algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    struct Reply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }

        fn credssp_token(&self) -> Option<Vec<u8>> {
            self.header("www-authenticate")
                .and_then(|v| v.strip_prefix("CredSSP "))
                .and_then(crate::base64::decode)
        }
    }

    async fn post(tcp: &mut TcpStream, records: Option<&[u8]>, content_type: &str, body: &[u8]) -> Reply {
        let mut head = format!(
            "POST /wsman HTTP/1.1\r\nHost: localhost:5985\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(records) = records {
            head.push_str(&format!(
                "Authorization: CredSSP {}\r\n",
                crate::base64::encode(records)
            ));
        }
        head.push_str("\r\n");
        tcp.write_all(head.as_bytes()).await.unwrap();
        tcp.write_all(body).await.unwrap();

        let mut buffer = Vec::new();
        let end = loop {
            if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            let mut chunk = [0u8; 4096];
            let n = tcp.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed");
            buffer.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8(buffer[..end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let length: usize = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.parse().unwrap());
        let mut body = buffer[end + 4..].to_vec();
        while body.len() < length {
            let mut chunk = vec![0u8; length - body.len()];
            let n = tcp.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed");
            body.extend_from_slice(&chunk[..n]);
        }
        Reply { status, headers, body }
    }

    fn outgoing(tls: &mut rustls::ClientConnection) -> Vec<u8> {
        let mut records = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut records).unwrap();
        }
        records
    }

    fn incoming(tls: &mut rustls::ClientConnection, mut records: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut plain = Vec::new();
        while !records.is_empty() {
            tls.read_tls(&mut records).unwrap();
            tls.process_new_packets().unwrap();
            let _ = tls.reader().read_to_end(&mut plain);
        }
        plain
    }

    fn utf16(text: &str) -> Vec<u8> {
        [0xFF, 0xFE]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect()
    }

    /// The sealed body of `plain`, as the Windows client frames it, at the client's next sequence number.
    fn seal(sealing: &mut Sealing, plain: &[u8]) -> Vec<u8> {
        let records = sealing.seal(plain).unwrap();
        let (signature, sealed) = records.split_at(16);
        encryption::encode(Protocol::CredSsp, plain.len(), signature, sealed)
    }

    fn open(sealing: &mut Sealing, body: &[u8]) -> String {
        let mut plain = Vec::new();
        for part in encryption::decode_all(body).unwrap() {
            let mut records = part.signature.to_vec();
            records.extend_from_slice(part.sealed);
            let mut text = sealing.open(&records).unwrap();
            text.truncate(part.plain_length);
            plain.extend_from_slice(&text);
        }
        String::from_utf8(plain).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_windows_style_credssp_client() {
        let mut repository = Repository::new();
        repository.add(
            "root\\cimv2",
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text("System".into()))
                .with("Handle", Value::Text("4".into())),
        );
        let config = ServerConfig::with_user("alice", "secret").with_credssp(service());
        let server = WinRmServer::start(config, repository).await.unwrap();
        let mut tcp = TcpStream::connect(server.address()).await.unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth();
        tls_config.enable_secret_extraction = true;
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = rustls::ClientConnection::new(Arc::new(tls_config), name).unwrap();
        let content_type = "application/soap+xml;charset=UTF-8";

        // The TLS handshake, in CredSSP headers.
        while tls.is_handshaking() {
            let records = outgoing(&mut tls);
            if records.is_empty() {
                break;
            }
            let reply = post(&mut tcp, Some(&records), content_type, &[]).await;
            assert_eq!(reply.status, 401);
            incoming(&mut tls, &reply.credssp_token().expect("a handshake token"));
        }
        assert!(!tls.is_handshaking());

        // Raw NTLM inside CredSSP, as the Windows client sends it.
        let certificate = tls.peer_certificates().unwrap()[0].clone();
        let public_key = subject_public_key(certificate.as_ref()).unwrap();
        let identity = AuthIdentity {
            username: Username::new_down_level_logon_name("alice", "TEST").unwrap(),
            password: "secret".to_owned().into(),
        };
        let mut client = CredSspClient::new(
            public_key,
            sspi::Credentials::AuthIdentity(identity),
            CredSspMode::WithCredentials,
            ClientMode::Ntlm(NtlmConfig::new("CLIENT".to_owned())),
            "HTTP/localhost".to_owned(),
        )
        .unwrap();
        let mut server_request = TsRequest::default();
        let auth_info = loop {
            let state = client.process(server_request).resolve_to_result().unwrap();
            let (reply, last) = match state {
                ClientState::ReplyNeeded(reply) => (reply, false),
                ClientState::FinalMessage(reply) => (reply, true),
            };
            let mut encoded = Vec::new();
            reply.encode_ts_request(&mut encoded).unwrap();
            std::io::Write::write_all(&mut tls.writer(), &encoded).unwrap();
            let records = outgoing(&mut tls);
            if last {
                break records;
            }
            let reply = post(&mut tcp, Some(&records), content_type, &[]).await;
            assert_eq!(reply.status, 401);
            let plain = incoming(&mut tls, &reply.credssp_token().expect("a CredSSP token"));
            server_request = TsRequest::from_buffer(&plain).unwrap();
        };

        // The first message, in UTF-16, sealed one sequence number further than the next, in the request that
        // delegates the credentials.
        let mut sealing = Sealing::new(tls.dangerous_extract_secrets().unwrap()).unwrap();
        sealing.tx_sequence += 1;
        let settings = Settings::new("http://localhost:5985/wsman");
        let enumerate = request::enumerate_wql("root\\cimv2", "SELECT * FROM Win32_Process", 10);
        let envelope = utf16(&enumerate.envelope(&settings, "uuid:00000000-0000-0000-0000-000000000001"));
        let body = seal(&mut sealing, &envelope);
        let encrypted = Protocol::CredSsp.content_type();
        let reply = post(&mut tcp, Some(&auth_info), &encrypted, &body).await;
        assert_eq!(reply.status, 200);
        let response = open(&mut sealing, &reply.body);
        assert!(response.contains("System"), "{response}");

        // The next message follows on from that sequence number.
        let envelope = utf16(&enumerate.envelope(&settings, "uuid:00000000-0000-0000-0000-000000000002"));
        let body = seal(&mut sealing, &envelope);
        let reply = post(&mut tcp, None, &encrypted, &body).await;
        assert_eq!(reply.status, 200);
        assert!(open(&mut sealing, &reply.body).contains("System"));
    }
}

#[cfg(test)]
mod sealing_tests {
    #![allow(clippy::unwrap_used)]

    use super::Sealing;

    /// Seals and opens with one key, as if the client's records came back from the server.
    fn loopback() -> Sealing {
        let key = || {
            aws_lc_rs::aead::LessSafeKey::new(
                aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_128_GCM, &[7; 16]).unwrap(),
            )
        };
        Sealing {
            rx: key(),
            rx_salt: [1, 2, 3, 4],
            rx_sequence: 0,
            tx: key(),
            tx_salt: [1, 2, 3, 4],
            tx_sequence: 0,
        }
    }

    // A record may skip ahead (the Windows client skips a sequence number), but never go back: a captured
    // record replayed in the same session is refused.
    #[test]
    fn records_are_opened_once_and_in_order() {
        let mut sealing = loopback();
        let first = sealing.seal(b"first").unwrap();
        let second = sealing.seal(b"second").unwrap();
        let third = sealing.seal(b"third").unwrap();

        assert_eq!(sealing.open(&first).unwrap(), b"first");
        assert_eq!(sealing.open(&third).unwrap(), b"third");
        assert!(sealing.open(&second).is_err(), "an earlier record");
        assert!(sealing.open(&first).is_err(), "a replayed record");
        assert!(sealing.open(&third).is_err(), "a replayed record");
    }
}
