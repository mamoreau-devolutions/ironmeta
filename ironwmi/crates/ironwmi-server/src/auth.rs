//! The NTLM / SPNEGO / Kerberos acceptor of a connection, through sspi-rs, and the sealing of messages.

use ironwmi_winrm::digest::{Answer, Challenge};
use sspi::kerberos::ServerProperties;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, CredentialsBuffers, DataRepresentation, EncryptionFlags,
    Kerberos, KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig, Ntlm, SecurityBuffer,
    SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi, SspiImpl, Username,
};

use crate::{AuthMethod, ClientIdentity, KerberosService, KerberosSource, User};

/// DER of the Kerberos V5 mechanism OIDs: 1.2.840.113554.1.2.2 and Microsoft's 1.2.840.48018.1.2.2.
const KERBEROS_OIDS: [&[u8]; 2] = [
    &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02],
    &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02],
];
/// DER of the SPNEGO OID, 1.3.6.1.5.5.2.
const SPNEGO_OID: &[u8] = &[0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];

/// Whether a first token is an SPNEGO `NegTokenInit` (GSS-API framing with the SPNEGO OID).
fn is_spnego(token: &[u8]) -> bool {
    token.first() == Some(&0x60) && token.windows(SPNEGO_OID.len()).take(8).any(|w| w == SPNEGO_OID)
}

/// Whether a first token offers or carries Kerberos.
pub(crate) fn offers_kerberos(token: &[u8]) -> bool {
    KERBEROS_OIDS
        .iter()
        .any(|oid| token.windows(oid.len()).take(64).any(|w| w == *oid))
}

/// The `MsvAvChannelBindings` of an NTLM AUTHENTICATE message, raw or inside SPNEGO: `None` when `token`
/// holds no AUTHENTICATE message, `Some(None)` when it carries no binding (absent or all zeros, as clients
/// without one send it, [MS-NLMP] 2.2.2.1).
///
/// [MS-NLMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/
pub(crate) fn ntlm_channel_binding(token: &[u8]) -> Option<Option<[u8; 16]>> {
    const SIGNATURE: &[u8] = b"NTLMSSP\0";
    const AV_EOL: u16 = 0;
    const AV_CHANNEL_BINDINGS: u16 = 10;
    let start = token.windows(SIGNATURE.len()).position(|w| w == SIGNATURE)?;
    let message = token.get(start..)?;
    let u16_at = |bytes: &[u8], at: usize| bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| {
        message
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if u32_at(8)? != 3 {
        return None;
    }
    // NtChallengeResponseFields: length, maximum length, offset.
    let length = usize::from(u16_at(message, 20)?);
    let offset = usize::try_from(u32_at(24)?).ok()?;
    let response = message.get(offset..offset.checked_add(length)?)?;
    // NTLMv2_RESPONSE: NTProofStr (16), then NTLMv2_CLIENT_CHALLENGE with its AV pairs after 28 bytes.
    let mut pairs = response.get(16 + 28..)?;
    while let (Some(id), Some(len)) = (u16_at(pairs, 0), u16_at(pairs, 2)) {
        let value = pairs.get(4..4 + usize::from(len))?;
        match id {
            AV_EOL => break,
            AV_CHANNEL_BINDINGS => {
                let hash: [u8; 16] = value.try_into().ok()?;
                return Some((hash != [0; 16]).then_some(hash));
            }
            _ => pairs = pairs.get(4 + usize::from(len)..)?,
        }
    }
    Some(None)
}

/// The channel binding of a Kerberos AP-REQ in `token` (raw GSS or inside SPNEGO): `None` when `token` holds
/// no AP-REQ, `Some(None)` when its authenticator carries no binding (no GSS checksum, or a zero `Bnd`,
/// [RFC 4121] 4.1.1.2) or when none of the service `keys` decrypts the ticket (a user-to-user ticket is
/// encrypted with a session key the server does not hold), `Some(Some(bnd))` otherwise.
///
/// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121#section-4.1.1.2
pub(crate) fn kerberos_channel_binding(token: &[u8], keys: &[&[u8]]) -> Option<Option<[u8; 16]>> {
    let ap_req = kerberos_ap_req(token)?;
    Some(keys.iter().find_map(|key| kerberos_binding(ap_req, key)).flatten())
}

/// The AP-REQ after a Kerberos mechanism OID and the AP-REQ token ID (`01 00`), application tag 14. In SPNEGO
/// the OIDs come first in the list of mechanisms, so every occurrence is tried.
fn kerberos_ap_req(token: &[u8]) -> Option<&[u8]> {
    KERBEROS_OIDS.iter().find_map(|oid| {
        token.windows(oid.len()).enumerate().find_map(|(at, window)| {
            let rest = token.get(at + oid.len()..).filter(|_| window == *oid)?;
            let ap_req = rest.strip_prefix(&[0x01, 0x00])?;
            (ap_req.first() == Some(&0x6E)).then(|| der_element(ap_req)).flatten()
        })
    })
}

/// The first DER element of `bytes`, with its header.
fn der_element(bytes: &[u8]) -> Option<&[u8]> {
    let first = usize::from(*bytes.get(1)?);
    let (header, len) = if first < 0x80 {
        (2, first)
    } else {
        let count = first & 0x7F;
        if count > size_of::<usize>() {
            return None;
        }
        let mut len = 0usize;
        for byte in bytes.get(2..2 + count)? {
            len = len.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        (2 + count, len)
    };
    bytes.get(..header.checked_add(len)?)
}

/// The `Bnd` of the authenticator of `ap_req`, decrypting its ticket with `key`: `None` when the ticket or the
/// authenticator does not decrypt or parse, `Some(None)` when the binding is absent or zero.
fn kerberos_binding(ap_req: &[u8], key: &[u8]) -> Option<Option<[u8; 16]>> {
    use picky_krb::constants::key_usages::{AP_REQ_AUTHENTICATOR, TICKET_REP};
    use picky_krb::crypto::CipherSuite;
    use picky_krb::data_types::{Authenticator, EncTicketPart};
    use picky_krb::messages::ApReq;

    /// The GSS checksum type of an AP-REQ authenticator (RFC 4121 4.1.1).
    const GSS_CHECKSUM: [u8; 2] = [0x80, 0x03];
    let decrypt = |key: &[u8], etype: &[u8], usage: i32, cipher: &[u8]| {
        CipherSuite::try_from(etype)
            .ok()?
            .cipher()
            .decrypt(key, usage, cipher)
            .ok()
    };
    let ap_req: ApReq = picky_asn1_der::from_bytes(ap_req).ok()?;
    let ticket = &ap_req.0.ticket.0.0.enc_part.0;
    let part = decrypt(key, &ticket.etype.0.0, TICKET_REP, &ticket.cipher.0.0)?;
    let part: EncTicketPart = picky_asn1_der::from_bytes(&part).ok()?;
    let session = &part.0.key.0;
    let authenticator = &ap_req.0.authenticator.0;
    let plain = decrypt(
        &session.key_value.0.0,
        &session.key_type.0.0,
        AP_REQ_AUTHENTICATOR,
        &authenticator.cipher.0.0,
    )?;
    let authenticator: Authenticator = picky_asn1_der::from_bytes(&plain).ok()?;
    let Some(checksum) = authenticator.0.cksum.0.as_ref() else {
        return Some(None);
    };
    let kind = checksum.0.cksumtype.0.0.as_slice();
    let kind = &kind[kind.iter().position(|b| *b != 0).unwrap_or(kind.len())..];
    let bnd = (kind == GSS_CHECKSUM)
        .then(|| checksum.0.checksum.0.0.get(4..20))
        .flatten()
        .and_then(|bnd| <[u8; 16]>::try_from(bnd).ok());
    Some(bnd.filter(|bnd| *bnd != [0; 16]))
}

pub(crate) enum AuthStep {
    /// The exchange continues: answer 401 with the token.
    Continue(Vec<u8>),
    /// The client is authenticated: answer 200, with the (possibly empty) token.
    Done(Vec<u8>),
}

/// The context of a connection: raw NTLM (what WinRM clients send under the `Negotiate` scheme when they
/// pick NTLM) or SPNEGO.
pub(crate) struct Acceptor {
    context: Context,
    users: Vec<User>,
    domain: String,
    /// That of the [`KerberosService`], when it is known.
    service_realm: Option<String>,
    /// The client, once known: from the AUTHENTICATE message (NTLM), from the ticket (Kerberos).
    identity: Option<ClientIdentity>,
}

enum Context {
    Ntlm(Box<Ntlm>, <Ntlm as SspiImpl>::CredentialsHandle),
    Negotiate(Box<Negotiate>, <Negotiate as SspiImpl>::CredentialsHandle),
    /// SPNEGO choosing Kerberos, authorized from the ticket's client principal.
    NegotiateKerberos(Box<Negotiate>, <Negotiate as SspiImpl>::CredentialsHandle),
    /// A raw Kerberos GSS-API token (the `Kerberos` HTTP scheme).
    Kerberos(Box<Kerberos>, <Kerberos as SspiImpl>::CredentialsHandle),
}

fn sspi_error(error: impl ToString) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::InvalidParameter, error.to_string())
}

/// Each user with and without the domain: sspi-rs matches the user name and the domain exactly.
pub(crate) fn identities(domain: &str, users: &[User]) -> sspi::Result<Vec<AuthIdentity>> {
    let mut identities = Vec::new();
    for user in users {
        for domain in [Some(domain), None] {
            identities.push(AuthIdentity {
                username: Username::new(&user.username, domain).map_err(sspi_error)?,
                password: user.password.clone().into(),
            });
        }
    }
    Ok(identities)
}

/// The client of an HTTP Basic `credentials` (base64 of `user:password`), when it is one of the accounts of
/// `config`: `user`, or `DOMAIN\user` with the server's domain (or `.`, the local machine). The password is
/// compared in constant time.
pub(crate) fn verify_basic(config: &crate::ServerConfig, credentials: &str) -> Option<ClientIdentity> {
    let decoded = String::from_utf8(crate::base64::decode(credentials)?).ok()?;
    let (given, password) = decoded.split_once(':')?;
    let (domain, user) = split_user(config, given)?;
    let known = verify_password(config, user, password)?;
    Some(ClientIdentity {
        user: known.username.clone(),
        domain,
        method: AuthMethod::Basic,
    })
}

/// The client that answered `challenge` with `answer`, when it has the password of one of the accounts of `config`.
pub(crate) fn verify_digest(
    config: &crate::ServerConfig,
    challenge: &Challenge,
    answer: &Answer,
    method: &str,
    uri: &str,
) -> Option<ClientIdentity> {
    let (domain, user) = split_user(config, answer.user())?;
    let known = config.users.iter().find(|u| u.username.eq_ignore_ascii_case(user))?;
    answer
        .is_valid(challenge, &known.password, method, uri)
        .then(|| ClientIdentity {
            user: known.username.clone(),
            domain,
            method: AuthMethod::Digest,
        })
}

/// The domain, if any, and the name of `given`; None for the domain of another server.
fn split_user<'a>(config: &crate::ServerConfig, given: &'a str) -> Option<(Option<String>, &'a str)> {
    Some(match given.split_once('\\') {
        Some((".", user)) => (None, user),
        Some((domain, user)) if domain.eq_ignore_ascii_case(&config.domain) => (Some(config.domain.clone()), user),
        Some(_) => return None,
        None => (None, given),
    })
}

/// The account named `user` (case ignored) when `password` is its password, compared in constant time.
pub(crate) fn verify_password<'a>(config: &'a crate::ServerConfig, user: &str, password: &str) -> Option<&'a User> {
    let known = config.users.iter().find(|u| u.username.eq_ignore_ascii_case(user))?;
    let (a, b) = (known.password.as_bytes(), password.as_bytes());
    let differ = a.len() != b.len() || a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) != 0;
    (!differ).then_some(known)
}

fn accept<C>(
    context: &mut C,
    handle: &mut C::CredentialsHandle,
    token: &[u8],
    bindings: Option<&[u8]>,
) -> sspi::Result<AuthStep>
where
    C: Sspi + SspiImpl,
    C::AuthenticationData: Send,
{
    let mut input = vec![SecurityBuffer::new(token.to_vec(), BufferType::Token)];
    // Over TLS: NTLM checks the channel binding hash of the client against these.
    if let Some(bindings) = bindings {
        input.push(SecurityBuffer::new(bindings.to_vec(), BufferType::ChannelBindings));
    }
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let status = {
        let builder = context
            .accept_security_context()
            .with_credentials_handle(handle)
            .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        context
            .accept_security_context_impl(builder)?
            .resolve_to_result()?
            .status
    };
    let status = match status {
        SecurityStatus::CompleteAndContinue => {
            context.complete_auth_token(&mut output)?;
            SecurityStatus::ContinueNeeded
        }
        SecurityStatus::CompleteNeeded => context.complete_auth_token(&mut output)?,
        status => status,
    };
    let token = core::mem::take(&mut output[0].buffer);
    match status {
        SecurityStatus::ContinueNeeded => Ok(AuthStep::Continue(token)),
        SecurityStatus::Ok => Ok(AuthStep::Done(token)),
        other => Err(sspi::Error::new(
            sspi::ErrorKind::InternalError,
            format!("unexpected security status {other:?}"),
        )),
    }
}

fn seal(context: &mut impl Sspi, plain: &[u8]) -> sspi::Result<(Vec<u8>, Vec<u8>)> {
    let sizes = context.query_context_sizes()?;
    let mut trailer = vec![0u8; usize::try_from(sizes.security_trailer).map_err(sspi_error)?];
    let mut data = plain.to_vec();
    let mut buffers = [
        SecurityBufferRef::token_buf(&mut trailer),
        SecurityBufferRef::data_buf(&mut data),
    ];
    context.encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
    Ok((trailer, data))
}

fn unseal(context: &mut impl Sspi, signature: &[u8], sealed: &[u8]) -> sspi::Result<Vec<u8>> {
    let mut trailer = signature.to_vec();
    let mut data = sealed.to_vec();
    let mut buffers = [
        SecurityBufferRef::token_buf(&mut trailer),
        SecurityBufferRef::data_buf(&mut data),
    ];
    context.decrypt_message(&mut buffers)?;
    Ok(data)
}

/// The user name and domain of an NTLM AUTHENTICATE message ([MS-NLMP] 2.2.1.3), in Unicode.
/// The message may be inside a SPNEGO token.
fn authenticate_names(token: &[u8]) -> Option<(String, String)> {
    let start = token.windows(8).position(|w| w == b"NTLMSSP\0")?;
    let token = token.get(start..)?;
    if token.get(8..12)? != [3, 0, 0, 0] {
        return None;
    }
    let field = |at: usize| -> Option<String> {
        let length = usize::from(u16::from_le_bytes(token.get(at..at + 2)?.try_into().ok()?));
        let offset = usize::try_from(u32::from_le_bytes(token.get(at + 4..at + 8)?.try_into().ok()?)).ok()?;
        let units: Vec<u16> = token
            .get(offset..offset + length)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16(&units).ok()
    };
    Some((field(36)?, field(28)?))
}

/// The sspi-rs configuration of the Kerberos acceptor of `service`.
pub(crate) fn server_config(service: &KerberosService, computer_name: &str) -> sspi::Result<KerberosServerConfig> {
    Ok(match &service.source {
        KerberosSource::Key {
            service,
            key,
            max_time_skew,
            cache,
        } => KerberosServerConfig {
            kerberos_config: KerberosConfig::new(sspi::KdcResolution::KdcUrl(None), computer_name.to_owned()),
            server_properties: ServerProperties::new(
                &service.iter().map(String::as_str).collect::<Vec<_>>(),
                None,
                *max_time_skew,
                Some(key.clone().into()),
                std::sync::Arc::clone(cache),
            )?,
        },
        KerberosSource::Config(config) => (**config).clone(),
    })
}

/// Authorizes the Kerberos client `components@realm`: one of `users`, named `user`, `user@DOMAIN` or `DOMAIN\user`.
/// Returns its name (the components joined by `/`).
///
/// The domain of an account is the client's realm. For the clients of `service_realm`, it may also be left out, or be
/// `domain`. Those are not enough for a client of another realm, which a trust lets have a ticket: the user of the
/// same name there is someone else. The first label of a realm is not taken for its NetBIOS name, which can differ.
pub(crate) fn authorize_principal(
    users: &[User],
    domain: &str,
    service_realm: Option<&str>,
    components: &[String],
    realm: &str,
) -> sspi::Result<String> {
    let name = components.join("/");
    let is_own_realm = !realm.is_empty() && service_realm.is_some_and(|own| own.eq_ignore_ascii_case(realm));
    let known = !name.is_empty()
        && users.iter().any(|account| {
            let account = account.username.as_str();
            let (account_domain, user) = match account.split_once('\\') {
                Some((domain, user)) => (Some(domain), user),
                None => match account.rsplit_once('@') {
                    Some((user, domain)) => (Some(domain), user),
                    None => (None, account),
                },
            };
            user.eq_ignore_ascii_case(&name)
                && match account_domain {
                    None => is_own_realm,
                    Some("") => false,
                    Some(given) => {
                        (!realm.is_empty() && given.eq_ignore_ascii_case(realm))
                            || (is_own_realm && given.eq_ignore_ascii_case(domain))
                    }
                }
        });
    if known {
        Ok(name)
    } else {
        Err(sspi::Error::new(
            sspi::ErrorKind::LogonDenied,
            format!("{name}@{realm} is not a user"),
        ))
    }
}

impl Acceptor {
    /// The acceptor for a first token: raw NTLM when it is an NTLM message; with `kerberos`, Kerberos for a raw
    /// Kerberos token or an SPNEGO token that offers Kerberos; SPNEGO with NTLM otherwise.
    pub(crate) fn new(
        first_token: &[u8],
        computer_name: &str,
        domain: &str,
        users: &[User],
        kerberos: Option<&KerberosService>,
    ) -> sspi::Result<Self> {
        if let Some(service) = kerberos.filter(|_| offers_kerberos(first_token)) {
            let KerberosServerConfig {
                kerberos_config,
                server_properties: properties,
            } = server_config(service, computer_name)?;
            let context = if is_spnego(first_token) {
                let config = NegotiateConfig::new(
                    Box::new(KerberosServerConfig {
                        kerberos_config,
                        server_properties: properties,
                    }),
                    Some("kerberos,!ntlm".to_owned()),
                    computer_name.to_owned(),
                );
                let mut negotiate = Negotiate::new_server_authorizing_externally(config)?;
                let handle = negotiate
                    .acquire_credentials_handle()
                    .with_credential_use(CredentialUse::Inbound)
                    .execute(&mut negotiate)?
                    .credentials_handle;
                Context::NegotiateKerberos(Box::new(negotiate), handle)
            } else {
                let mut kerberos = Kerberos::new_server_from_config(kerberos_config, properties)?;
                let handle = kerberos
                    .acquire_credentials_handle()
                    .with_credential_use(CredentialUse::Inbound)
                    .execute(&mut kerberos)?
                    .credentials_handle;
                Context::Kerberos(Box::new(kerberos), handle)
            };
            return Ok(Self {
                context,
                users: users.to_vec(),
                domain: domain.to_owned(),
                service_realm: service.realm().map(str::to_owned),
                identity: None,
            });
        }
        let identities = identities(domain, users)?;
        let first = identities.first().cloned().map(Credentials::AuthIdentity);
        if first_token.starts_with(b"NTLMSSP\0") {
            let mut ntlm = Ntlm::with_config(NtlmConfig::new(computer_name.to_owned()));
            let mut builder = ntlm
                .acquire_credentials_handle()
                .with_credential_use(CredentialUse::Inbound);
            let first = identities.first().cloned();
            if let Some(first) = first.as_ref() {
                builder = builder.with_auth_data(first);
            }
            let handle = builder.execute(&mut ntlm)?.credentials_handle;
            return Ok(Self {
                context: Context::Ntlm(Box::new(ntlm), handle),
                users: users.to_vec(),
                domain: domain.to_owned(),
                service_realm: None,
                identity: None,
            });
        }
        let mut negotiate = Negotiate::new_server(
            NegotiateConfig::new(
                Box::new(NtlmConfig::new(computer_name.to_owned())),
                Some("ntlm,!kerberos".to_owned()),
                computer_name.to_owned(),
            ),
            identities,
        )?;
        let mut builder = negotiate
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound);
        if let Some(first) = first.as_ref() {
            builder = builder.with_auth_data(first);
        }
        let handle = builder.execute(&mut negotiate)?.credentials_handle;
        Ok(Self {
            context: Context::Negotiate(Box::new(negotiate), handle),
            users: users.to_vec(),
            domain: domain.to_owned(),
            service_realm: None,
            identity: None,
        })
    }

    /// The identity of the AUTHENTICATE message in `token`, if there is one: its user name and domain, with the
    /// password of that user. sspi-rs checks the response with the user name and domain of the credentials
    /// handle, so the handle must hold those of the message.
    fn wire_identity(&mut self, token: &[u8]) -> sspi::Result<Option<AuthIdentity>> {
        let Some((user, wire_domain)) = authenticate_names(token) else {
            return Ok(None);
        };
        let known = self.users.iter().find(|u| {
            u.username.eq_ignore_ascii_case(&user)
                && (wire_domain.is_empty() || wire_domain.eq_ignore_ascii_case(&self.domain))
        });
        let Some(known) = known else {
            return Err(sspi::Error::new(sspi::ErrorKind::LogonDenied, "unknown user"));
        };
        self.identity = Some(ClientIdentity {
            user: known.username.clone(),
            domain: (!wire_domain.is_empty()).then(|| self.domain.clone()),
            method: AuthMethod::Ntlm,
        });
        Ok(Some(AuthIdentity {
            username: Username::new(&user, (!wire_domain.is_empty()).then_some(wire_domain.as_str()))
                .map_err(sspi_error)?,
            password: known.password.clone().into(),
        }))
    }

    pub(crate) fn step(&mut self, token: &[u8], bindings: Option<&[u8]>) -> sspi::Result<AuthStep> {
        match &mut self.context {
            Context::NegotiateKerberos(context, handle) => {
                let step = accept(&mut **context, handle, token, bindings)?;
                if let AuthStep::Done(_) = step {
                    let principal = context
                        .client_principal()
                        .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, "no client principal"))?;
                    let principal = (principal.components().to_vec(), principal.realm().to_owned());
                    self.authorize(&principal.0, &principal.1)?;
                }
                return Ok(step);
            }
            Context::Kerberos(context, handle) => {
                let step = accept(&mut **context, handle, token, bindings)?;
                if let AuthStep::Done(_) = step {
                    let principal = context
                        .client_principal()
                        .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, "no client principal"))?;
                    let principal = (principal.components().to_vec(), principal.realm().to_owned());
                    self.authorize(&principal.0, &principal.1)?;
                }
                return Ok(step);
            }
            _ => {}
        }
        let identity = self.wire_identity(token)?;
        match &mut self.context {
            Context::Ntlm(context, handle) => {
                if let Some(identity) = identity {
                    *handle = Some(identity.into());
                }
                accept(&mut **context, handle, token, bindings)
            }
            Context::Negotiate(context, handle) => {
                if let Some(identity) = identity {
                    *handle = Some(CredentialsBuffers::AuthIdentity(identity.into()));
                }
                accept(&mut **context, handle, token, bindings)
            }
            Context::NegotiateKerberos(..) | Context::Kerberos(..) => unreachable!("handled above"),
        }
    }

    /// Authorizes the Kerberos client `components@realm` (see [`authorize_principal`]).
    fn authorize(&mut self, components: &[String], realm: &str) -> sspi::Result<()> {
        let name = authorize_principal(
            &self.users,
            &self.domain,
            self.service_realm.as_deref(),
            components,
            realm,
        )?;
        self.identity = Some(ClientIdentity {
            user: name,
            domain: Some(realm.to_owned()),
            method: AuthMethod::Kerberos,
        });
        Ok(())
    }

    /// Whether messages are sealed with Kerberos itself (`HTTP-Kerberos-session-encrypted`) rather than SPNEGO.
    pub(crate) fn is_raw_kerberos(&self) -> bool {
        matches!(self.context, Context::Kerberos(..))
    }

    /// The authenticated client (once the exchange is done).
    pub(crate) fn identity(&self) -> Option<&ClientIdentity> {
        self.identity.as_ref()
    }

    /// Seals `plain`; returns the signature (security trailer) and the sealed bytes.
    pub(crate) fn seal(&mut self, plain: &[u8]) -> sspi::Result<(Vec<u8>, Vec<u8>)> {
        match &mut self.context {
            Context::Ntlm(context, _) => seal(&mut **context, plain),
            Context::Negotiate(context, _) | Context::NegotiateKerberos(context, _) => seal(&mut **context, plain),
            Context::Kerberos(context, _) => seal(&mut **context, plain),
        }
    }

    /// Unseals `sealed` with its signature.
    pub(crate) fn unseal(&mut self, signature: &[u8], sealed: &[u8]) -> sspi::Result<Vec<u8>> {
        match &mut self.context {
            Context::Ntlm(context, _) => unseal(&mut **context, signature, sealed),
            Context::Negotiate(context, _) | Context::NegotiateKerberos(context, _) => {
                unseal(&mut **context, signature, sealed)
            }
            Context::Kerberos(context, _) => unseal(&mut **context, signature, sealed),
        }
    }
}

#[cfg(test)]
mod principal_tests {
    use super::authorize_principal;
    use crate::User;

    fn is_accepted(account: &str, service_realm: Option<&str>, components: &[&str], realm: &str) -> bool {
        let users = [User {
            username: account.to_owned(),
            password: String::new(),
        }];
        let components: Vec<String> = components.iter().map(|c| (*c).to_owned()).collect();
        authorize_principal(&users, "CORP", service_realm, &components, realm).is_ok()
    }

    #[test]
    fn clients_of_the_service_realm() {
        for account in [
            "alice",
            "ALICE",
            "alice@example.com",
            "corp\\alice",
            "example.com\\alice",
        ] {
            assert!(
                is_accepted(account, Some("example.com"), &["alice"], "EXAMPLE.COM"),
                "{account}"
            );
        }
        for account in [
            "bob",
            "EXAMPLE\\alice",
            "OTHER\\alice",
            "alice@other.com",
            "",
            "@",
            "\\alice",
        ] {
            assert!(
                !is_accepted(account, Some("EXAMPLE.COM"), &["alice"], "EXAMPLE.COM"),
                "{account}"
            );
        }
        assert!(is_accepted(
            "host/a",
            Some("EXAMPLE.COM"),
            &["host", "a"],
            "EXAMPLE.COM"
        ));
        assert!(!is_accepted("", Some("EXAMPLE.COM"), &[], "EXAMPLE.COM"));
        assert!(!is_accepted("alice", Some(""), &["alice"], ""));
    }

    /// The user of that name in a trusted realm is someone else.
    #[test]
    fn clients_of_another_realm() {
        for service_realm in [Some("EXAMPLE.COM"), None] {
            for account in ["alice", "CORP\\alice", "EXAMPLE\\alice", "alice@EXAMPLE.COM"] {
                assert!(
                    !is_accepted(account, service_realm, &["alice"], "EXAMPLE.ORG"),
                    "{account}"
                );
            }
            for account in ["alice@example.org", "EXAMPLE.ORG\\alice"] {
                assert!(
                    is_accepted(account, service_realm, &["alice"], "EXAMPLE.ORG"),
                    "{account}"
                );
            }
        }
    }

    /// A name that looks like that of an account with its realm.
    #[test]
    fn names_with_a_realm_in_them() {
        assert!(!is_accepted(
            "alice@EXAMPLE.COM",
            Some("EXAMPLE.COM"),
            &["alice@EXAMPLE.COM"],
            "OTHER.COM"
        ));
        assert!(!is_accepted(
            "CORP\\alice",
            Some("EXAMPLE.COM"),
            &["CORP\\alice"],
            "OTHER.COM"
        ));
    }
}

#[cfg(test)]
mod kerberos_binding_tests {
    #![allow(clippy::unwrap_used)]

    use picky_asn1::bit_string::BitString;
    use picky_asn1::date::GeneralizedTime;
    use picky_asn1::restricted_string::IA5String;
    use picky_asn1::wrapper::{
        Asn1SequenceOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
        ExplicitContextTag3, ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag7, IntegerAsn1,
        OctetStringAsn1, Optional,
    };
    use picky_krb::constants::key_usages::{AP_REQ_AUTHENTICATOR, TICKET_REP};
    use picky_krb::crypto::CipherSuite;
    use picky_krb::data_types::{
        Authenticator, AuthenticatorInner, Checksum, EncTicketPart, EncTicketPartInner, EncryptedData, EncryptionKey,
        KerberosStringAsn1, PrincipalName, Ticket, TicketInner, TransitedEncoding,
    };
    use picky_krb::messages::{ApReq, ApReqInner};

    use super::kerberos_channel_binding;

    const SERVICE_KEY: [u8; 32] = [0x11; 32];
    const SESSION_KEY: [u8; 32] = [0x22; 32];
    const KRB5_OID: [u8; 11] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

    fn name(components: &[&str]) -> PrincipalName {
        PrincipalName {
            name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![1])),
            name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(
                components
                    .iter()
                    .map(|c| KerberosStringAsn1::from(IA5String::from_string((*c).to_owned()).unwrap()))
                    .collect::<Vec<_>>(),
            )),
        }
    }

    fn encrypted(key: &[u8], usage: i32, plain: &[u8]) -> EncryptedData {
        let suite = CipherSuite::Aes256CtsHmacSha196;
        EncryptedData {
            etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![(&suite).into()])),
            kvno: Optional::from(None),
            cipher: ExplicitContextTag2::from(OctetStringAsn1::from(
                suite.cipher().encrypt(key, usage, plain).unwrap(),
            )),
        }
    }

    /// A GSS initial context token holding an AP-REQ whose authenticator checksum is `checksum`.
    fn token(checksum: Option<Vec<u8>>) -> Vec<u8> {
        let realm = || KerberosStringAsn1::from(IA5String::from_string("EXAMPLE.COM".to_owned()).unwrap());
        let now = || picky_asn1::wrapper::GeneralizedTimeAsn1::from(GeneralizedTime::new(2030, 1, 1, 0, 0, 0).unwrap());
        let part = EncTicketPart::from(EncTicketPartInner {
            flags: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(vec![0; 4]))),
            key: ExplicitContextTag1::from(EncryptionKey {
                key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![18])),
                key_value: ExplicitContextTag1::from(OctetStringAsn1::from(SESSION_KEY.to_vec())),
            }),
            crealm: ExplicitContextTag2::from(realm()),
            cname: ExplicitContextTag3::from(name(&["alice"])),
            transited: ExplicitContextTag4::from(TransitedEncoding {
                tr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
                contents: ExplicitContextTag1::from(OctetStringAsn1::from(Vec::new())),
            }),
            auth_time: ExplicitContextTag5::from(now()),
            starttime: Optional::from(None),
            endtime: ExplicitContextTag7::from(now()),
            renew_till: Optional::from(None),
            caddr: Optional::from(None),
            authorization_data: Optional::from(None),
        });
        let ticket = Ticket::from(TicketInner {
            tkt_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            realm: ExplicitContextTag1::from(realm()),
            sname: ExplicitContextTag2::from(name(&["HTTP", "server.example.com"])),
            enc_part: ExplicitContextTag3::from(encrypted(
                &SERVICE_KEY,
                TICKET_REP,
                &picky_asn1_der::to_vec(&part).unwrap(),
            )),
        });
        let authenticator = Authenticator::from(AuthenticatorInner {
            authenticator_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            crealm: ExplicitContextTag1::from(realm()),
            cname: ExplicitContextTag2::from(name(&["alice"])),
            cksum: Optional::from(checksum.map(|value| {
                ExplicitContextTag3::from(Checksum {
                    cksumtype: ExplicitContextTag0::from(IntegerAsn1::from(vec![0x00, 0x80, 0x03])),
                    checksum: ExplicitContextTag1::from(OctetStringAsn1::from(value)),
                })
            })),
            cusec: ExplicitContextTag4::from(IntegerAsn1::from(vec![0])),
            ctime: ExplicitContextTag5::from(now()),
            subkey: Optional::from(None),
            seq_number: Optional::from(None),
            authorization_data: Optional::from(None),
        });
        let ap_req = ApReq::from(ApReqInner {
            pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![14])),
            ap_options: ExplicitContextTag2::from(BitStringAsn1::from(BitString::with_bytes(vec![0; 4]))),
            ticket: ExplicitContextTag3::from(ticket),
            authenticator: ExplicitContextTag4::from(encrypted(
                &SESSION_KEY,
                AP_REQ_AUTHENTICATOR,
                &picky_asn1_der::to_vec(&authenticator).unwrap(),
            )),
        });
        let mut inner = KRB5_OID.to_vec();
        inner.extend_from_slice(&[0x01, 0x00]);
        inner.extend_from_slice(&picky_asn1_der::to_vec(&ap_req).unwrap());
        let mut token = vec![0x60, 0x82];
        token.extend_from_slice(&u16::try_from(inner.len()).unwrap().to_be_bytes());
        token.extend_from_slice(&inner);
        token
    }

    /// A GSS checksum (RFC 4121 4.1.1): Lgth, Bnd, Flags.
    fn gss_checksum(bnd: [u8; 16]) -> Vec<u8> {
        let mut value = 16u32.to_le_bytes().to_vec();
        value.extend_from_slice(&bnd);
        value.extend_from_slice(&0u32.to_le_bytes());
        value
    }

    #[test]
    fn the_binding_of_an_ap_req_is_read_with_the_service_key() {
        let keys: &[&[u8]] = &[&[0x99; 32], &SERVICE_KEY];
        assert_eq!(
            kerberos_channel_binding(&token(Some(gss_checksum([7; 16]))), keys),
            Some(Some([7; 16]))
        );
    }

    // What require_channel_binding refuses: an AP-REQ whose binding is absent, zero or unreadable.
    #[test]
    fn an_ap_req_without_a_readable_binding_is_unbound() {
        let keys: &[&[u8]] = &[&SERVICE_KEY];
        assert_eq!(kerberos_channel_binding(&token(None), keys), Some(None), "no checksum");
        assert_eq!(
            kerberos_channel_binding(&token(Some(gss_checksum([0; 16]))), keys),
            Some(None),
            "a zero Bnd"
        );
        assert_eq!(
            kerberos_channel_binding(&token(Some(gss_checksum([7; 16]))), &[&[0x99; 32]]),
            Some(None),
            "no key decrypts the ticket"
        );
    }

    #[test]
    fn a_token_without_an_ap_req_is_not_judged() {
        assert_eq!(kerberos_channel_binding(b"NTLMSSP\0\x01\0\0\0", &[&SERVICE_KEY]), None);
        assert_eq!(kerberos_channel_binding(&KRB5_OID, &[&SERVICE_KEY]), None);
    }
}
