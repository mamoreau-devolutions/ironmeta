//! CredSSP clients ([MS-CSSP], [MS-WSMV] 2.2.9.1.2): a TLS 1.2 session tunneled through the `CredSSP`
//! HTTP authentication headers, the CredSSP exchange inside it (SPNEGO with NTLM, then the client's delegated
//! credentials, which must be those of one of the accounts), and then messages sealed with that TLS session
//! (`application/HTTP-CredSSP-session-encrypted`).
//!
//! [MS-CSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/
//! [MS-WSMV]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/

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
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| invalid(&e))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| invalid(&e))?;
        Ok(Self {
            tls: Arc::new(tls),
            public_key,
        })
    }
}

/// The accounts NTLM inside CredSSP checks the client against.
struct Accounts(Vec<AuthIdentity>);

impl CredentialsProxy for Accounts {
    type AuthenticationData = AuthIdentity;

    fn auth_data_by_user(&mut self, username: &Username) -> io::Result<AuthIdentity> {
        self.0
            .iter()
            .find(|i| {
                i.username.account_name().eq_ignore_ascii_case(username.account_name())
                    && domain(&i.username).map(str::to_ascii_lowercase) == domain(username).map(str::to_ascii_lowercase)
            })
            .cloned()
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
    tls: rustls::ServerConnection,
    server: CredSspServer<Accounts>,
}

fn error(e: impl core::fmt::Display) -> String {
    format!("CredSSP: {e}")
}

impl CredSspAcceptor {
    pub(crate) fn new(service: &CredSspService, config: &ServerConfig) -> Result<Self, String> {
        let tls = rustls::ServerConnection::new(Arc::clone(&service.tls)).map_err(error)?;
        let identities = crate::auth::identities(&config.domain, &config.users).map_err(error)?;
        let negotiate = NegotiateConfig::new(
            Box::new(NtlmConfig::new(config.computer_name.clone())),
            Some("ntlm,!kerberos".to_owned()),
            config.computer_name.clone(),
        );
        let server = CredSspServer::new(
            service.public_key.clone(),
            Accounts(identities),
            ServerMode::Negotiate(negotiate),
        )
        .map_err(error)?;
        Ok(Self { tls, server })
    }

    /// Takes the TLS records of an `Authorization: CredSSP` header.
    pub(crate) fn step(&mut self, records: &[u8], config: &ServerConfig) -> Result<CredSspStep, String> {
        let plain = self.incoming(records)?;
        if self.tls.is_handshaking() || plain.is_empty() {
            return Ok(CredSspStep::Continue(self.outgoing()?));
        }
        let request = TsRequest::from_buffer(&plain).map_err(error)?;
        let state = self.server.process(request).resolve_to_result();
        match state {
            Ok(ServerState::ReplyNeeded(reply)) => {
                let mut encoded = Vec::new();
                reply.encode_ts_request(&mut encoded).map_err(error)?;
                Ok(CredSspStep::Continue(self.wrap(&encoded)?))
            }
            Ok(ServerState::Finished(delegated)) => {
                let identity = verify_delegated(config, &delegated)
                    .ok_or_else(|| error("the delegated credentials are not those of an account"))?;
                Ok(CredSspStep::Done(identity, self.outgoing()?))
            }
            Err(e) => Err(error(e.error)),
        }
    }

    fn outgoing(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out).map_err(error)?;
        }
        Ok(out)
    }

    fn incoming(&mut self, mut records: &[u8]) -> Result<Vec<u8>, String> {
        let mut plain = Vec::new();
        while !records.is_empty() {
            self.tls.read_tls(&mut records).map_err(error)?;
            self.tls.process_new_packets().map_err(error)?;
            match self.tls.reader().read_to_end(&mut plain) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(error(e)),
            }
        }
        Ok(plain)
    }

    fn wrap(&mut self, plain: &[u8]) -> Result<Vec<u8>, String> {
        self.tls.writer().write_all(plain).map_err(error)?;
        self.outgoing()
    }

    /// The envelope of an encrypted request body (one part or several).
    pub(crate) fn unseal(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut envelope = Vec::new();
        for part in encryption::decode_all(body).map_err(error)? {
            let mut records = part.signature.to_vec();
            records.extend_from_slice(part.sealed);
            let mut plain = self.incoming(&records)?;
            plain.truncate(part.plain_length);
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
            let wrapped = self.wrap(chunk)?;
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
