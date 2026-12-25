//! The server side of LDAP binds, on top of sspi-rs: SPNEGO for `GSS-SPNEGO` binds (NTLM against known users,
//! Kerberos tickets for a service key), raw Kerberos for `GSSAPI` binds (with the security layer negotiation of
//! RFC 4752), raw NTLM for Sicily binds, and the SASL security layer they set up. The
//! test server (`ironldap-server`) and the credential-injection proxy (`ironldap-tokio`) accept binds with it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::sasl::{DEFAULT_MAX_BUFFER, peer_max_buffer, wrap_buffers};
use sspi::kerberos::ServerProperties;
use sspi::ntlm::NtlmConfig;
use sspi::{KdcResolution, Kerberos, KerberosConfig, KerberosServerConfig, NegotiatedProtocol};

use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, DataRepresentation, EncryptionFlags, Negotiate,
    NegotiateConfig, Ntlm, SecurityBuffer, SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl,
    Username, UsernameParts,
};

/// A user NTLM can authenticate: the account name and its password.
#[derive(Clone)]
pub struct NtlmUser {
    pub account: String,
    pub password: String,
}

impl NtlmUser {
    pub fn new(account: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            account: account.into(),
            password: password.into(),
        }
    }
}

impl core::fmt::Debug for NtlmUser {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NtlmUser")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Whether an acceptor checks the client's channel binding to the TLS connection it binds on (RFC 5929
/// `tls-server-end-point`), as Active Directory's `LdapEnforceChannelBinding` policy (0, 1, 2) does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelBindingCheck {
    /// Bindings are not checked.
    Never,
    /// A client that sends a binding must send the right one; a client that sends none is accepted.
    #[default]
    WhenSupported,
    /// Every client must send the right binding.
    Always,
}

/// The security package that authenticated a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPackage {
    Ntlm,
    Kerberos,
}

/// The outcome of one [`Acceptor::step`].
#[derive(Debug)]
pub enum AuthStep {
    /// Send the token with `saslBindInProgress`.
    Continue(Vec<u8>),
    /// The client is authenticated as `account` of `domain` (the NTLM domain it sent, or the Kerberos realm of
    /// its ticket; empty when it sent none) with `package`: send the (possibly empty) token with success.
    ///
    /// A Kerberos `account` is no account of the server by itself: the KDC also gives tickets to the users of the
    /// realms it trusts, where someone else has the same name. Compare the realm too, as
    /// [`KerberosService::is_client`] does.
    Done {
        token: Vec<u8>,
        account: String,
        domain: String,
        package: AuthPackage,
    },
}

/// The security layers a `GSSAPI` acceptor offers ([RFC 4752] 3.3): none (for a connection on TLS) or
/// confidentiality. Integrity alone is not offered: Active Directory clients seal.
///
/// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
const GSSAPI_LAYERS: u8 = 0x01 | 0x04;

/// Where a `GSSAPI` acceptance stands after its security context ([RFC 4752] 3.1).
#[derive(Debug)]
enum Gssapi {
    /// The context exchange.
    Context,
    /// The context is established and its last token sent: the client's empty response gets the layer offer.
    Established(String, String),
    /// The offer is sent: the client's answer picks the layer and ends the bind.
    Offered(String, String),
}

/// The server side of a security context: SPNEGO for `GSS-SPNEGO`, raw Kerberos for `GSSAPI`, raw NTLM for
/// Sicily.
pub struct Acceptor {
    inner: Inner,
    /// `GSSAPI` only: the security layer negotiation that follows the context.
    gssapi: Option<Gssapi>,
    /// The NTLM users of a `GSS-SPNEGO` acceptor, for a client that sends raw NTLM instead of SPNEGO.
    users: Vec<NtlmUser>,
    computer_name: String,
    started: bool,
    /// The service, for the check of a Kerberos client's channel binding, and for a client of a `GSS-SPNEGO` acceptor
    /// that sends raw Kerberos.
    kerberos: Option<KerberosService>,
    /// The channel binding application data the client must have bound to, and whether it must have.
    channel_binding: Option<(Vec<u8>, bool)>,
    /// Whether the message that authenticates the client came, and its binding was checked.
    binding_checked: bool,
    /// Whether the client asked for signing or sealing; `None` until a message says.
    protected: Option<bool>,
    /// The largest SASL buffer accepted, for a `GSSAPI` offer.
    max_buffer: usize,
    /// The largest SASL buffer the client accepts: a `GSSAPI` client says.
    max_send: usize,
}

enum Inner {
    Negotiate(Box<Negotiate>, <Negotiate as SspiImpl>::CredentialsHandle),
    Ntlm(Box<Ntlm>, <Ntlm as SspiImpl>::CredentialsHandle),
    Kerberos(Box<Kerberos>, <Kerberos as SspiImpl>::CredentialsHandle),
}

impl core::fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match &self.inner {
            Inner::Negotiate(..) => "Negotiate",
            Inner::Ntlm(..) => "Ntlm",
            Inner::Kerberos(..) => "Kerberos",
        };
        f.debug_tuple("Acceptor").field(&kind).finish()
    }
}

/// Runs `$body` with `$p` bound to the provider and `$h` to its credentials handle.
macro_rules! with_provider {
    ($acceptor:expr, ($p:ident, $h:ident) => $body:expr) => {
        match &mut $acceptor.inner {
            Inner::Negotiate($p, $h) => $body,
            Inner::Ntlm($p, $h) => $body,
            Inner::Kerberos($p, $h) => $body,
        }
    };
}

/// The signature that starts every NTLM message.
const NTLMSSP: &[u8] = b"NTLMSSP\0";

fn sspi_error(error: impl ToString) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::InvalidParameter, error.to_string())
}

impl Acceptor {
    /// An SPNEGO acceptor: NTLM for `users`, and Kerberos tickets for `kerberos` if given.
    pub fn new(
        computer_name: &str,
        domain: &str,
        users: &[NtlmUser],
        kerberos: Option<&KerberosService>,
    ) -> sspi::Result<Self> {
        // sspi-rs matches the user name and the domain exactly: each user is registered as `DOMAIN\user` and
        // as `user`. The first one is that of the acceptor, whose domain counts for a client that gives none: it has none.
        let mut identities = Vec::new();
        for user in users {
            for domain in [None, Some(domain)] {
                identities.push(AuthIdentity {
                    username: Username::new(&user.account, domain).map_err(sspi_error)?,
                    password: user.password.clone().into(),
                });
            }
        }
        let config = match kerberos {
            Some(service) => NegotiateConfig::new(
                Box::new(service.server_config(computer_name)?),
                None,
                computer_name.to_owned(),
            ),
            None => NegotiateConfig::new(
                Box::new(NtlmConfig::new(computer_name.to_owned())),
                Some("ntlm,!kerberos".to_owned()),
                computer_name.to_owned(),
            ),
        };
        let mut negotiate = Negotiate::new_server(config, identities.clone())?;
        let auth_data = identities.first().cloned().map(Credentials::AuthIdentity);
        let mut builder = negotiate
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound);
        if let Some(auth_data) = auth_data.as_ref() {
            builder = builder.with_auth_data(auth_data);
        }
        let handle = builder.execute(&mut negotiate)?.credentials_handle;
        Ok(Self {
            inner: Inner::Negotiate(Box::new(negotiate), handle),
            gssapi: None,
            users: users.to_vec(),
            computer_name: computer_name.to_owned(),
            started: false,
            kerberos: kerberos.cloned(),
            channel_binding: None,
            binding_checked: false,
            protected: None,
            max_buffer: DEFAULT_MAX_BUFFER,
            max_send: usize::MAX,
        })
    }

    /// A `GSSAPI` acceptor ([RFC 4752]): raw Kerberos tickets for `kerberos`, then the security layer
    /// negotiation (the client picks no layer or sealing). The bind ends with an empty token.
    ///
    /// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
    pub fn gssapi(computer_name: &str, service: &KerberosService) -> sspi::Result<Self> {
        Ok(Self {
            inner: service.acceptor(computer_name)?,
            gssapi: Some(Gssapi::Context),
            users: Vec::new(),
            computer_name: computer_name.to_owned(),
            started: false,
            kerberos: Some(service.clone()),
            channel_binding: None,
            binding_checked: false,
            protected: None,
            max_buffer: DEFAULT_MAX_BUFFER,
            max_send: usize::MAX,
        })
    }

    /// A raw NTLM acceptor, for Sicily: its NEGOTIATE step needs no user.
    pub fn ntlm(computer_name: &str) -> Self {
        let ntlm = Ntlm::with_auth_identity(None, NtlmConfig::new(computer_name.to_owned()));
        Self {
            inner: Inner::Ntlm(Box::new(ntlm), None),
            gssapi: None,
            users: Vec::new(),
            computer_name: computer_name.to_owned(),
            started: false,
            kerberos: None,
            channel_binding: None,
            binding_checked: false,
            protected: None,
            max_buffer: DEFAULT_MAX_BUFFER,
            max_send: usize::MAX,
        }
    }

    /// Checks the client's channel binding against `application_data` (for TLS, [`tls_server_end_point`] of the
    /// certificate the client sees), as `check` says: an NTLM client's `MsvAvChannelBindings`, a Kerberos client's
    /// `Bnd` in the authenticator checksum (RFC 4121 4.1.1). A wrong binding fails the step with
    /// `SEC_E_BAD_BINDINGS`.
    ///
    /// [`tls_server_end_point`]: crate::tls_server_end_point
    pub fn check_channel_binding(&mut self, application_data: Vec<u8>, check: ChannelBindingCheck) {
        self.channel_binding = match check {
            ChannelBindingCheck::Never => None,
            ChannelBindingCheck::WhenSupported => Some((application_data, false)),
            ChannelBindingCheck::Always => Some((application_data, true)),
        };
    }

    /// Sets the one user a raw NTLM acceptor accepts, before its AUTHENTICATE step (sspi-rs's NTLM acceptor
    /// checks the credentials handle; the client's user name and domain must match it exactly).
    pub fn set_ntlm_user(&mut self, user: &str, domain: &str, password: &str) -> sspi::Result<()> {
        let Inner::Ntlm(ntlm, handle) = &mut self.inner else {
            return Ok(());
        };
        let domain = (!domain.is_empty()).then_some(domain);
        let identity = AuthIdentity {
            username: Username::new(user, domain).map_err(sspi_error)?,
            password: password.to_owned().into(),
        };
        *handle = ntlm
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .with_auth_data(&identity)
            .execute(ntlm.as_mut())?
            .credentials_handle;
        Ok(())
    }

    /// Whether the client asked for a security layer (signing or sealing), once the bind is done: `true` too when its
    /// messages did not say. On a connection without TLS, everything it sends after the bind must then come in the
    /// layer, as on a domain controller: a message in clear is not from the client, but from someone in between, or
    /// who relayed the bind.
    pub fn is_protected(&self) -> bool {
        self.protected.unwrap_or(true)
    }

    /// Runs one step. A panic in sspi-rs (picky-krb unwraps some malformed SPNEGO tokens) fails the step instead
    /// of the connection.
    pub fn step(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.step_unguarded(token))).unwrap_or_else(|_| {
            Err(sspi::Error::new(
                sspi::ErrorKind::InvalidToken,
                "the security package panicked on this token",
            ))
        })
    }

    fn step_unguarded(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
        match self.gssapi.take() {
            Some(Gssapi::Established(account, domain)) => {
                // The client's response to the context's last token is empty; the offer: the layers and the
                // largest buffer, wrapped.
                let mut offer = u32::try_from(self.max_buffer)
                    .unwrap_or(u32::MAX)
                    .min(0x00FF_FFFF)
                    .to_be_bytes();
                offer[0] = GSSAPI_LAYERS;
                let wrapped = self.seal(&offer)?;
                self.gssapi = Some(Gssapi::Offered(account, domain));
                return Ok(AuthStep::Continue(wrapped));
            }
            Some(Gssapi::Offered(account, domain)) => {
                // The client's choice: one layer, its largest buffer, and an authorization identity (ignored:
                // the client acts as itself).
                let choice = self.unseal(token)?;
                let layer = choice.first().copied().unwrap_or_default();
                if choice.len() < 4 || !matches!(layer, 0x01 | 0x04) || layer & GSSAPI_LAYERS == 0 {
                    return Err(sspi::Error::new(
                        sspi::ErrorKind::InvalidToken,
                        format!("GSSAPI security layer choice 0x{layer:02x} of {} bytes", choice.len()),
                    ));
                }
                self.protected = Some(layer != 0x01);
                let max_send = choice.first_chunk().copied().and_then(peer_max_buffer);
                self.max_send = max_send.unwrap_or(usize::MAX);
                return Ok(AuthStep::Done {
                    token: Vec::new(),
                    account,
                    domain,
                    package: AuthPackage::Kerberos,
                });
            }
            Some(Gssapi::Context) => self.gssapi = Some(Gssapi::Context),
            None => {}
        }
        if let Some((application_data, required)) = &self.channel_binding {
            self.binding_checked |= check_binding(
                token,
                application_data,
                *required,
                self.kerberos.as_ref().map(|service| service.key.as_slice()),
            )?;
        }
        if let Some(protected) = asks_protection(token, self.kerberos.as_ref().map(|service| service.key.as_slice())) {
            self.protected = Some(protected || self.protected == Some(true));
        }
        let step = self.context_step(token)?;
        // The security package read a message that `check_binding` did not recognize.
        if matches!(step, AuthStep::Done { .. }) && self.channel_binding.is_some() && !self.binding_checked {
            return Err(bad_bindings("no message whose channel binding can be checked"));
        }
        match (step, self.gssapi.is_some()) {
            (
                AuthStep::Done {
                    token, account, domain, ..
                },
                true,
            ) => {
                self.gssapi = Some(Gssapi::Established(account, domain));
                Ok(AuthStep::Continue(token))
            }
            (step, _) => Ok(step),
        }
    }

    fn context_step(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
        // Windows' Negotiate restricted to NTLM sends raw NTLM messages in a `GSS-SPNEGO` bind, which Active
        // Directory accepts, as it does raw Kerberos: the acceptor goes on with that mechanism.
        let first = !core::mem::replace(&mut self.started, true);
        if first && matches!(self.inner, Inner::Negotiate(..)) && token.starts_with(NTLMSSP) {
            let ntlm = Ntlm::with_auth_identity(None, NtlmConfig::new(self.computer_name.clone()));
            self.inner = Inner::Ntlm(Box::new(ntlm), None);
        } else if first
            && matches!(self.inner, Inner::Negotiate(..))
            && is_raw_kerberos(token)
            && let Some(service) = &self.kerberos
        {
            self.inner = service.acceptor(&self.computer_name)?;
        }
        if !self.users.is_empty()
            && let Some((user, domain)) = authenticate_user(token)
        {
            let password = self
                .users
                .iter()
                .find(|known| known.account.eq_ignore_ascii_case(&user))
                .map(|known| known.password.clone())
                .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, "unknown user"))?;
            self.set_ntlm_user(&user, &domain, &password)?;
        }
        let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = with_provider!(self, (provider, handle) => {
            let builder = provider
                .accept_security_context()
                .with_credentials_handle(handle)
                .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            provider.accept_security_context_impl(builder)?.resolve_to_result()?.status
        });
        let status = match status {
            SecurityStatus::CompleteAndContinue => {
                with_provider!(self, (provider, _h) => provider.complete_auth_token(&mut output)?);
                SecurityStatus::ContinueNeeded
            }
            SecurityStatus::CompleteNeeded => {
                with_provider!(self, (provider, _h) => provider.complete_auth_token(&mut output)?)
            }
            status => status,
        };
        let token = core::mem::take(&mut output[0].buffer);
        match status {
            SecurityStatus::ContinueNeeded => Ok(AuthStep::Continue(token)),
            SecurityStatus::Ok => {
                // Not the context's names for Kerberos: of `alice/admin` they keep `alice`, and of a name of the
                // enterprise type the realm that the name gives, not that of the ticket.
                let principal = match &self.inner {
                    Inner::Kerberos(kerberos, _) => kerberos.client_principal(),
                    Inner::Negotiate(negotiate, _) => negotiate.client_principal(),
                    Inner::Ntlm(..) => None,
                };
                let package = match &self.inner {
                    Inner::Kerberos(..) => AuthPackage::Kerberos,
                    Inner::Negotiate(negotiate, _)
                        if matches!(negotiate.negotiated_protocol(), NegotiatedProtocol::Kerberos(_)) =>
                    {
                        AuthPackage::Kerberos
                    }
                    Inner::Negotiate(..) | Inner::Ntlm(..) => AuthPackage::Ntlm,
                };
                if package == AuthPackage::Kerberos {
                    let principal = principal.ok_or_else(|| {
                        sspi::Error::new(sspi::ErrorKind::InternalError, "a Kerberos client without a principal")
                    })?;
                    // A separator within a name has a backslash: the realm follows the last `@`.
                    let name = principal.to_string();
                    return Ok(AuthStep::Done {
                        token,
                        account: name.rsplit_once('@').map_or("", |(account, _)| account).to_owned(),
                        domain: principal.realm().to_owned(),
                        package,
                    });
                }
                let names = with_provider!(self, (provider, _h) => provider.query_context_names()?);
                Ok(AuthStep::Done {
                    token,
                    account: names.username.account_name().to_owned(),
                    domain: match names.username.parts() {
                        UsernameParts::UserPrincipalName(upn) => upn.suffix().to_owned(),
                        UsernameParts::DownLevelLogonName(name) => name.netbios_domain().unwrap_or_default().to_owned(),
                    },
                    package,
                })
            }
            other => Err(sspi::Error::new(
                sspi::ErrorKind::InternalError,
                format!("unexpected security status {other:?}"),
            )),
        }
    }

    /// The largest SASL buffer accepted, header excluded, which a `GSSAPI` acceptor tells the client:
    /// [`DEFAULT_MAX_BUFFER`] unless set, and at most 16 MB. The caller must refuse larger ones.
    pub fn set_max_buffer(&mut self, max: usize) {
        self.max_buffer = max;
    }

    /// Protects `plaintext`, one or more encoded messages, and returns the bytes to send: one SASL buffer with its
    /// header, or several when a `GSSAPI` client accepts only smaller ones.
    pub fn wrap(&mut self, plaintext: &[u8]) -> sspi::Result<Vec<u8>> {
        wrap_buffers(plaintext, self.max_send, |chunk| self.seal(chunk))
    }

    /// Encrypts a SASL buffer's contents: the security trailer, then the data.
    pub fn seal(&mut self, plaintext: &[u8]) -> sspi::Result<Vec<u8>> {
        let sizes = with_provider!(self, (provider, _h) => provider.query_context_sizes()?);
        let mut trailer = vec![0u8; usize::try_from(sizes.security_trailer).map_err(sspi_error)?];
        let mut data = plaintext.to_vec();
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut trailer),
            SecurityBufferRef::data_buf(&mut data),
        ];
        with_provider!(self, (provider, _h) => provider.encrypt_message(EncryptionFlags::empty(), &mut buffers)?);
        let [trailer, data] = &buffers;
        let mut token = trailer.data().to_vec();
        token.extend_from_slice(data.data());
        Ok(token)
    }

    /// Verifies and decrypts a SASL buffer's contents.
    pub fn unseal(&mut self, token: &[u8]) -> sspi::Result<Vec<u8>> {
        let mut stream = token.to_vec();
        let mut buffers = [
            SecurityBufferRef::stream_buf(&mut stream),
            SecurityBufferRef::data_buf(&mut []),
        ];
        with_provider!(self, (provider, _h) => provider.decrypt_message(&mut buffers)?);
        let [_, data] = &buffers;
        Ok(data.data().to_vec())
    }
}

/// The GSS-API object identifiers of Kerberos V5: the standard one, and Microsoft's.
const KRB5_OIDS: [&[u8]; 2] = [
    &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02],
    &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02],
];

/// The `MsvAvChannelBindings` AV pair ([MS-NLMP] 2.2.2.1).
const AV_CHANNEL_BINDINGS: u16 = 0x000A;

/// The GSS checksum type of an AP-REQ authenticator (RFC 4121 4.1.1).
const GSS_CHECKSUM: i64 = 0x8003;

fn bad_bindings(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::BadBindings, message.into())
}

/// Checks the channel binding of the authenticating message in `token` (an NTLM AUTHENTICATE message or a
/// Kerberos AP-REQ, raw or in SPNEGO): an absent binding passes unless `required`. `false` when there is none.
///
/// Every message found must pass, not only the first: which one the security package reads is its business, and a
/// relayed token can carry one with the right binding in a field nobody reads.
fn check_binding(
    token: &[u8],
    application_data: &[u8],
    required: bool,
    kerberos_key: Option<&[u8]>,
) -> sspi::Result<bool> {
    let mut sent = Vec::new();
    for at in find_all(token, b"NTLMSSP\0\x03\0\0\0") {
        sent.push(ntlm_binding(&token[at..]).ok_or_else(|| bad_bindings("a malformed NTLM AUTHENTICATE message"))?);
    }
    for ap_req in kerberos_ap_reqs(token) {
        let ap_req = ap_req.ok_or_else(|| bad_bindings("a malformed AP-REQ"))?;
        let key = kerberos_key.ok_or_else(|| bad_bindings("no service key to read the Kerberos binding"))?;
        sent.push(kerberos_checksum(ap_req, key)?.0);
    }
    for binding in &sent {
        match binding {
            Some(hash) if *hash == binding_hash(application_data) => {}
            Some(_) => return Err(bad_bindings("the client's channel binding is for another connection")),
            None if required => return Err(bad_bindings("the client sent no channel binding")),
            None => {}
        }
    }
    Ok(!sent.is_empty())
}

/// Whether the authenticating message in `token` asks for signing or sealing; `None` when there is none. Of several,
/// one that asks is enough, and so is one that cannot be read.
fn asks_protection(token: &[u8], kerberos_key: Option<&[u8]>) -> Option<bool> {
    /// `NTLMSSP_NEGOTIATE_SIGN` and `NTLMSSP_NEGOTIATE_SEAL` ([MS-NLMP] 2.2.2.5).
    const NTLM_PROTECTION: u32 = 0x10 | 0x20;
    /// `GSS_C_CONF_FLAG` and `GSS_C_INTEG_FLAG` (RFC 4121 4.1.1.1).
    const GSS_PROTECTION: u32 = 0x10 | 0x20;
    let ntlm = find_all(token, b"NTLMSSP\0\x03\0\0\0").map(|at| {
        token
            .get(at + 60..at + 64)
            .and_then(|flags| flags.try_into().ok())
            .is_none_or(|flags| u32::from_le_bytes(flags) & NTLM_PROTECTION != 0)
    });
    let kerberos = kerberos_ap_reqs(token).map(|ap_req| {
        ap_req
            .zip(kerberos_key)
            .and_then(|(ap_req, key)| kerberos_checksum(ap_req, key).ok())
            .is_none_or(|(_, flags)| flags & GSS_PROTECTION != 0)
    });
    ntlm.chain(kerberos).reduce(|a, b| a || b)
}

fn find_all<'a>(haystack: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(move |(at, window)| (window == needle).then_some(at))
}

/// The MD5 of a `gss_channel_bindings_struct` without addresses (RFC 4121 4.1.1.2, [MS-NLMP] 3.1.5.2.2).
fn binding_hash(application_data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    let mut md5 = md5::Md5::new();
    md5.update([0u8; 16]);
    md5.update(u32::try_from(application_data.len()).unwrap_or(u32::MAX).to_le_bytes());
    md5.update(application_data);
    md5.finalize().into()
}

/// The `MsvAvChannelBindings` of an NTLMv2 AUTHENTICATE message, `None` when absent or zero.
fn ntlm_binding(message: &[u8]) -> Option<Option<[u8; 16]>> {
    let len = usize::from(u16::from_le_bytes(message.get(20..22)?.try_into().ok()?));
    let offset = usize::try_from(u32::from_le_bytes(message.get(24..28)?.try_into().ok()?)).ok()?;
    let response = message.get(offset..offset.checked_add(len)?)?;
    // NTProofStr (16) and the NTLMv2 client challenge header (28), then the AV pairs; NTLMv1 has none.
    let Some(mut pairs) = response.get(44..) else {
        return Some(None);
    };
    while let [a, b, c, d, rest @ ..] = pairs {
        let (id, len) = (u16::from_le_bytes([*a, *b]), usize::from(u16::from_le_bytes([*c, *d])));
        let value = rest.get(..len)?;
        if id == 0 {
            break;
        }
        if id == AV_CHANNEL_BINDINGS {
            let hash: [u8; 16] = value.try_into().ok()?;
            return Some((hash != [0; 16]).then_some(hash));
        }
        pairs = &rest[len..];
    }
    Some(None)
}

/// The AP-REQs of Kerberos GSS-API initial tokens (RFC 4121 4.1), raw or as the mechanism token of SPNEGO; `None` for
/// one whose length is wrong.
fn kerberos_ap_reqs(token: &[u8]) -> impl Iterator<Item = Option<&[u8]>> {
    // The OID, then the token ID of an AP-REQ (01 00) and the AP-REQ, application tag 14. In SPNEGO, the OIDs
    // come first in the list of mechanisms: every occurrence is tried.
    KRB5_OIDS.iter().flat_map(move |oid| {
        find_all(token, oid).filter_map(move |at| {
            let ap_req = token.get(at + oid.len()..)?.strip_prefix(&[0x01, 0x00])?;
            (ap_req.first() == Some(&0x6E)).then(|| der_element(ap_req))
        })
    })
}

/// Whether this is a Kerberos token of GSS-API (RFC 4121 4.1), not one of SPNEGO.
fn is_raw_kerberos(token: &[u8]) -> bool {
    let content = token.strip_prefix(&[0x60]).and_then(|rest| {
        // One octet of length, or the number of those that follow.
        let first = usize::from(*rest.first()?);
        rest.get(if first < 0x80 { 1 } else { 1 + (first & 0x7F) }..)
    });
    content.is_some_and(|content| content.starts_with(KRB5_OIDS[0]))
}

/// The first DER element of `bytes`, with its header.
fn der_element(bytes: &[u8]) -> Option<&[u8]> {
    let first = usize::from(*bytes.get(1)?);
    let (header, len) = if first < 0x80 {
        (2, first)
    } else {
        let count = first & 0x7F;
        let mut len = 0usize;
        for byte in bytes.get(2..2 + count)? {
            len = len.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        (2 + count, len)
    };
    bytes.get(..header.checked_add(len)?)
}

/// The `Bnd` (`None` when absent or zero) and the flags of a Kerberos AP-REQ's authenticator checksum, decrypted with
/// the service `key`.
fn kerberos_checksum(ap_req: &[u8], key: &[u8]) -> sspi::Result<(Option<[u8; 16]>, u32)> {
    use picky_krb::constants::key_usages::{AP_REQ_AUTHENTICATOR, TICKET_REP};
    use picky_krb::crypto::CipherSuite;
    use picky_krb::data_types::{Authenticator, EncTicketPart};
    use picky_krb::messages::ApReq;

    fn malformed(what: &'static str) -> impl Fn(picky_asn1_der::Asn1DerError) -> sspi::Error {
        move |e| bad_bindings(format!("{what}: {e}"))
    }
    let ap_req: ApReq = picky_asn1_der::from_bytes(ap_req).map_err(malformed("the AP-REQ"))?;
    let decrypt = |key: &[u8], etype: &[u8], usage: i32, cipher: &[u8]| -> sspi::Result<Vec<u8>> {
        let suite = CipherSuite::try_from(etype).map_err(|e| bad_bindings(e.to_string()))?;
        suite
            .cipher()
            .decrypt(key, usage, cipher)
            .map_err(|e| bad_bindings(format!("decrypting the AP-REQ: {e}")))
    };
    let ticket = &ap_req.0.ticket.0.0.enc_part.0;
    let part = decrypt(key, &ticket.etype.0.0, TICKET_REP, &ticket.cipher.0.0)?;
    let part: EncTicketPart = picky_asn1_der::from_bytes(&part).map_err(malformed("the ticket"))?;
    let session = &part.0.key.0;
    let authenticator = &ap_req.0.authenticator.0;
    let plain = decrypt(
        &session.key_value.0.0,
        &session.key_type.0.0,
        AP_REQ_AUTHENTICATOR,
        &authenticator.cipher.0.0,
    )?;
    let authenticator: Authenticator = picky_asn1_der::from_bytes(&plain).map_err(malformed("the authenticator"))?;
    let Some(checksum) = authenticator.0.cksum.0.as_ref() else {
        return Ok((None, 0));
    };
    let kind = checksum
        .0
        .cksumtype
        .0
        .0
        .iter()
        .fold(0i64, |n, byte| (n << 8) | i64::from(*byte));
    let bytes = &checksum.0.checksum.0.0;
    if kind != GSS_CHECKSUM || bytes.len() < 20 {
        return Ok((None, 0));
    }
    let bnd: [u8; 16] = bytes[4..20]
        .try_into()
        .map_err(|_| bad_bindings("a short GSS checksum"))?;
    let flags = bytes
        .get(20..24)
        .and_then(|flags| flags.try_into().ok())
        .map_or(0, u32::from_le_bytes);
    Ok(((bnd != [0; 16]).then_some(bnd), flags))
}

/// The user name and domain of an NTLM AUTHENTICATE message ([MS-NLMP] 2.2.1.3).
///
/// [MS-NLMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/
pub fn authenticate_user(message: &[u8]) -> Option<(String, String)> {
    if message.get(..12)? != b"NTLMSSP\0\x03\0\0\0" {
        return None;
    }
    let field = |at: usize| -> Option<&[u8]> {
        let len = usize::from(u16::from_le_bytes(message.get(at..at + 2)?.try_into().ok()?));
        let offset = usize::try_from(u32::from_le_bytes(message.get(at + 4..at + 8)?.try_into().ok()?)).ok()?;
        message.get(offset..offset.checked_add(len)?)
    };
    let flags = u32::from_le_bytes(message.get(60..64)?.try_into().ok()?);
    let text = |bytes: &[u8]| -> Option<String> {
        if flags & 1 != 0 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            String::from_utf16(&units).ok()
        } else {
            String::from_utf8(bytes.to_vec()).ok()
        }
    };
    Some((text(field(36)?)?, text(field(28)?)?))
}

/// A service principal and its key: an [`Acceptor`] accepts Kerberos tickets for it, issued by a real KDC.
///
/// A ticket proves who the client is, not that it may come in: any user of the realm can get one, and so can those of
/// every realm that it trusts. See [`KerberosService::is_client`].
#[derive(Clone)]
pub struct KerberosService {
    /// The service principal name without the realm, such as `ldap/dc.example.com`.
    pub(crate) principal: String,
    /// The realm of the service.
    pub(crate) realm: String,
    /// The principal's AES256-CTS-HMAC-SHA1-96 key.
    pub(crate) key: Vec<u8>,
    /// The replay cache of the authenticators, shared by every connection.
    pub(crate) authenticators: Arc<Mutex<sspi::kerberos::AuthenticatorsCache>>,
}

impl KerberosService {
    /// The service `principal` (without the realm, such as `ldap/dc.example.com`), its `realm` (`EXAMPLE.COM`) and its
    /// AES256-CTS-HMAC-SHA1-96 key, as [`KerberosService::aes256_key`] derives it.
    pub fn new(principal: impl Into<String>, realm: impl Into<String>, key: Vec<u8>) -> Self {
        Self {
            principal: principal.into(),
            realm: realm.into(),
            key,
            authenticators: Arc::default(),
        }
    }

    /// Whether a realm is the service's own.
    pub fn is_own_realm(&self, realm: &str) -> bool {
        !realm.is_empty() && self.realm.eq_ignore_ascii_case(realm)
    }

    /// Whether the client that a ticket names, `account` of `realm` ([`AuthStep::Done`]), is `user`: `alice` for the
    /// service's own realm, or `alice@OTHER.COM` for one that it trusts. Case does not matter, as in Active Directory.
    pub fn is_client(&self, user: &str, account: &str, realm: &str) -> bool {
        let (name, is_same_realm) = match user.rsplit_once('@') {
            Some((name, user_realm)) => (name, !realm.is_empty() && user_realm.eq_ignore_ascii_case(realm)),
            None => (user, self.is_own_realm(realm)),
        };
        is_same_realm && !name.is_empty() && name.eq_ignore_ascii_case(account)
    }

    /// The Kerberos acceptor's settings for this service.
    fn server_config(&self, computer_name: &str) -> sspi::Result<KerberosServerConfig> {
        let names: Vec<&str> = self.principal.split('/').collect();
        let properties = ServerProperties::new(
            &names,
            None,
            Duration::from_secs(5 * 60),
            Some(self.key.clone().into()),
            Arc::clone(&self.authenticators),
        )?;
        Ok(KerberosServerConfig {
            kerberos_config: KerberosConfig::new(KdcResolution::KdcUrl(None), computer_name.to_owned()),
            server_properties: properties,
        })
    }

    /// The acceptor of raw Kerberos.
    fn acceptor(&self, computer_name: &str) -> sspi::Result<Inner> {
        let config = self.server_config(computer_name)?;
        let kerberos = Kerberos::new_server_from_config(config.kerberos_config, config.server_properties)?;
        Ok(Inner::Kerberos(Box::new(kerberos), None))
    }

    /// Derives the AES256 key of a password ([RFC 3962]). Active Directory salts a user account's keys with the
    /// realm in upper case followed by the `sAMAccountName` as written (`EXAMPLE.COMsvc-ldap`).
    ///
    /// [RFC 3962]: https://www.rfc-editor.org/rfc/rfc3962
    pub fn aes256_key(password: &str, salt: &str) -> Result<Vec<u8>, String> {
        picky_krb::crypto::CipherSuite::Aes256CtsHmacSha196
            .cipher()
            .generate_key_from_password(password.as_bytes(), salt.as_bytes())
            .map_err(|e| e.to_string())
    }
}

impl core::fmt::Debug for KerberosService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KerberosService")
            .field("principal", &self.principal)
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An AUTHENTICATE message with this NTLMv2 channel binding and nothing else.
    fn authenticate(binding: [u8; 16]) -> Vec<u8> {
        let mut response = vec![0; 44];
        response.extend_from_slice(&AV_CHANNEL_BINDINGS.to_le_bytes());
        response.extend_from_slice(&16u16.to_le_bytes());
        response.extend_from_slice(&binding);
        response.extend_from_slice(&[0; 4]);
        let mut message = b"NTLMSSP\0\x03\0\0\0".to_vec();
        message.resize(64, 0);
        let len = u16::try_from(response.len()).unwrap();
        message[20..22].copy_from_slice(&len.to_le_bytes());
        message[24..28].copy_from_slice(&64u32.to_le_bytes());
        message.extend_from_slice(&response);
        message
    }

    #[test]
    fn clients_of_a_service() {
        let service = KerberosService::new("ldap/dc.example.com", "EXAMPLE.COM", vec![7; 32]);
        for (user, account, realm, expected) in [
            ("alice", "alice", "EXAMPLE.COM", true),
            ("ALICE", "alice", "example.com", true),
            ("alice@example.com", "alice", "EXAMPLE.COM", true),
            ("alice@OTHER.COM", "alice", "OTHER.COM", true),
            ("alice", "alice", "OTHER.COM", false),
            ("alice@EXAMPLE.COM", "alice", "OTHER.COM", false),
            ("alice@OTHER.COM", "alice", "EXAMPLE.COM", false),
            ("alice", "alice", "EXAMPLE", false),
            ("alice", "alice/admin", "EXAMPLE.COM", false),
            ("alice", "alice", "", false),
            ("alice@", "alice", "", false),
            ("", "", "EXAMPLE.COM", false),
            ("bob", "alice", "EXAMPLE.COM", false),
        ] {
            assert_eq!(
                service.is_client(user, account, realm),
                expected,
                "{user}, {account}@{realm}"
            );
        }
        let nowhere = KerberosService::new("ldap/dc.example.com", "", vec![7; 32]);
        assert!(!nowhere.is_client("alice", "alice", ""));
    }

    /// A `GSS-SPNEGO` bind may carry the messages of one mechanism, without SPNEGO.
    #[test]
    fn mechanism_of_the_first_token() {
        let service = KerberosService::new("ldap/dc.example.com", "EXAMPLE.COM", vec![7; 32]);
        let kerberos = [&[0x60, 0x0D][..], KRB5_OIDS[0], &[1, 0]].concat();
        let long = [&[0x60, 0x82, 0x00, 0x0D][..], KRB5_OIDS[0], &[1, 0]].concat();
        let spnego = [0x60, 0x08, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
        for (token, service, expected) in [
            (kerberos.as_slice(), Some(&service), "Kerberos"),
            (long.as_slice(), Some(&service), "Kerberos"),
            (kerberos.as_slice(), None, "Negotiate"),
            (spnego.as_slice(), Some(&service), "Negotiate"),
            (&[0x60], Some(&service), "Negotiate"),
            (b"NTLMSSP\0\x01\0\0\0", Some(&service), "Ntlm"),
        ] {
            let mut acceptor = Acceptor::new("SRV", "EXAMPLE", &[], service).unwrap();
            assert!(acceptor.step(token).is_err(), "{token:02x?}");
            assert_eq!(format!("{acceptor:?}"), format!("Acceptor({expected:?})"));
        }
    }

    /// A relayed message with a wrong binding does not pass behind, or in front of, one with the right binding; nor
    /// does an AP-REQ.
    #[test]
    fn every_binding_of_a_token_is_checked() {
        let data = b"tls-server-end-point:certificate";
        let right = authenticate(binding_hash(data));
        let wrong = authenticate([7; 16]);
        assert!(check_binding(&right, data, true, None).unwrap());
        assert!(!check_binding(b"NTLMSSP\0\x01\0\0\0", data, true, None).unwrap());
        for token in [
            wrong.clone(),
            [right.as_slice(), &wrong].concat(),
            [wrong.as_slice(), &right].concat(),
            [right.as_slice(), KRB5_OIDS[0], &[1, 0, 0x6E, 0]].concat(),
            [KRB5_OIDS[1], &[1, 0, 0x6E, 0x7F]].concat(),
        ] {
            let error = check_binding(&token, data, false, Some(&[0; 32])).unwrap_err();
            assert_eq!(error.error_type, sspi::ErrorKind::BadBindings, "{error}");
        }
    }
}
