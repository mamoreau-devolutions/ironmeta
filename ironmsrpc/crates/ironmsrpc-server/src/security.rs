//! The server side of authentication and packet protection ([MS-RPCE] 3.3.3.5.2).
//!
//! An [`Authenticator`] makes one [`ServerSecurityProvider`] per authenticated association, from the
//! `auth_type` of the bind. [`SspiAuthenticator`] accepts NTLM (`RPC_C_AUTHN_WINNT`, three legs ending with an
//! auth3) and SPNEGO with NTLM inside (`RPC_C_AUTHN_GSS_NEGOTIATE`, its last leg in an alter_context) for a list
//! of users, with sspi-rs. Given a [`KerberosService`] (a service principal and its key) it also accepts Kerberos
//! (`RPC_C_AUTHN_GSS_KERBEROS`), and SPNEGO whose client prefers Kerberos.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{KERBEROS_MIC_SIZE, ProtectedPdu, SecurityToken};
use ironmsrpc_pdu::{AuthLevel, AuthType};
use sspi::credssp::SspiContext;
use sspi::kerberos::{AuthenticatorsCache, ClientPrincipal, ServerProperties};
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, CredentialsBuffers, DataRepresentation, EncryptionFlags, KdcResolution,
    Kerberos, KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig, Ntlm, SecurityBuffer,
    SecurityBufferFlags, SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl as _, Username,
};

use crate::{ServerError, ServerResult};

/// A server security context: the token exchange, then the signing and sealing of PDUs.
pub trait ServerSecurityProvider: fmt::Debug + Send {
    /// The `auth_type` of the `sec_trailer`.
    fn auth_type(&self) -> AuthType;

    /// Runs one step of the exchange with the client's token. `complete` once the context is established.
    fn accept(&mut self, client_token: &[u8]) -> ServerResult<SecurityToken>;

    /// The authenticated client, once the context is established.
    fn client_name(&self) -> Option<String>;

    /// Size of the token that protects a PDU at this level, integrity or privacy, once the context is established. It is
    /// exact: the length of the token is in the PDU ([MS-RPCE] 2.2.2.11).
    fn token_size(&mut self, level: AuthLevel) -> ServerResult<usize>;

    /// Signs (and seals) an outgoing PDU in place.
    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()>;

    /// Verifies (and unseals) an incoming PDU in place.
    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()>;

    /// Checks the client's channel binding against `sec_channel_bindings`, the `SEC_CHANNEL_BINDINGS` of the
    /// connection (such as its TLS `tls-server-end-point`): a client bound to another channel fails. Returns
    /// whether the context can check it; by default it cannot.
    fn set_channel_bindings(&mut self, sec_channel_bindings: Vec<u8>) -> bool {
        let _ = sec_channel_bindings;
        false
    }

    /// Whether the client bound the authentication to the channel, once it completed: `Some(true)` when it
    /// did (to the channel's bindings, or it would have failed), `Some(false)` when it did not, `None` when the
    /// context cannot tell.
    fn channel_bound(&self) -> Option<bool> {
        None
    }
}

/// Makes the security context of an association.
pub trait Authenticator: fmt::Debug + Send + Sync {
    /// A context for `auth_type`, or `None` if the server does not support it (the bind is then refused).
    fn acceptor(&self, auth_type: AuthType) -> Option<Box<dyn ServerSecurityProvider>>;
}

/// A user the server authenticates.
#[derive(Clone)]
pub struct User {
    pub name: String,
    pub domain: String,
    pub password: String,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("name", &self.name)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl User {
    pub fn new(name: impl Into<String>, domain: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            domain: domain.into(),
            password: password.into(),
        }
    }
}

/// The largest clock difference a Kerberos authenticator may show.
const MAX_TIME_SKEW: Duration = Duration::from_secs(300);

/// A Kerberos service principal and its long-term key: what a keytab entry holds.
///
/// Any user of the realm can get a ticket for it, and so can those of the realms that it trusts: see
/// [`SspiAuthenticator::with_kerberos`] for who is accepted. A client is named `user@REALM`.
#[derive(Clone)]
pub struct KerberosService {
    /// The name components, `["host", "server.example.com"]` for `host/server.example.com`.
    components: Vec<String>,
    key: Arc<Vec<u8>>,
    /// The service's own realm, that of the users without a domain.
    realm: Option<String>,
    /// The short name of that realm's domain.
    netbios_domain: Option<String>,
    /// The replay cache, shared by every context of the service.
    cache: Arc<Mutex<AuthenticatorsCache>>,
}

impl fmt::Debug for KerberosService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KerberosService")
            .field("principal", &self.components.join("/"))
            .finish_non_exhaustive()
    }
}

impl KerberosService {
    /// `spn` (`service/host`, without the realm) and the key its tickets are encrypted with. Name the service's
    /// realm with [`KerberosService::with_realm`].
    pub fn with_key(spn: &str, key: Vec<u8>) -> Self {
        Self {
            components: spn.split('/').map(str::to_owned).collect(),
            key: Arc::new(key),
            realm: None,
            netbios_domain: None,
            cache: Arc::default(),
        }
    }

    /// `spn` registered on the account `account` of `realm`, with its AES256-CTS-HMAC-SHA1-96 key derived from
    /// `password` (salt: the realm in upper case, then the account name). The account must allow AES256 tickets.
    pub fn with_password(spn: &str, realm: &str, account: &str, password: &str) -> ServerResult<Self> {
        use picky_krb::crypto::aes::{AesSize, derive_key_from_password};
        let salt = format!("{}{account}", realm.to_ascii_uppercase());
        let key = derive_key_from_password(password, salt, &AesSize::Aes256)
            .map_err(|e| ServerError::protocol(format!("Kerberos key derivation: {e:?}")))?;
        Ok(Self::with_key(spn, key).with_realm(realm))
    }

    /// The service's own realm. A user without a domain is a Kerberos client of this realm only, and of none when it
    /// is not given.
    #[must_use]
    pub fn with_realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// The NetBIOS name of the service's own domain, which users may have in place of the realm.
    #[must_use]
    pub fn with_netbios_domain(mut self, name: impl Into<String>) -> Self {
        self.netbios_domain = Some(name.into());
        self
    }

    /// Whether the client `name` of `realm` is `user`: the realm always counts, since the same name in another one is
    /// someone else.
    fn is_client(&self, user: &User, name: &str, realm: &str) -> bool {
        let (user_name, domain) = if !user.domain.is_empty() {
            (user.name.as_str(), user.domain.as_str())
        } else if let Some((domain, user_name)) = user.name.split_once('\\') {
            (user_name, domain)
        } else {
            user.name.rsplit_once('@').unwrap_or((user.name.as_str(), ""))
        };
        if name.is_empty() || realm.is_empty() || !user_name.eq_ignore_ascii_case(name) {
            return false;
        }
        let is = |own: &Option<String>, other: &str| own.as_deref().is_some_and(|o| o.eq_ignore_ascii_case(other));
        domain.eq_ignore_ascii_case(realm)
            || (is(&self.realm, realm) && (domain.is_empty() || is(&self.netbios_domain, domain)))
    }

    fn server_config(&self, computer_name: &str) -> ServerResult<KerberosServerConfig> {
        let components: Vec<&str> = self.components.iter().map(String::as_str).collect();
        let server_properties = ServerProperties::new(
            &components,
            None,
            MAX_TIME_SKEW,
            Some(secrecy::SecretSlice::from(self.key.as_ref().clone())),
            Arc::clone(&self.cache),
        )?;
        Ok(KerberosServerConfig {
            kerberos_config: KerberosConfig::new(KdcResolution::KdcUrl(None), computer_name.to_owned()),
            server_properties,
        })
    }
}

/// NTLM and SPNEGO (NTLM) for a list of users, with sspi-rs; Kerberos too with a [`KerberosService`].
#[derive(Debug, Clone)]
pub struct SspiAuthenticator {
    computer_name: String,
    users: Arc<Vec<User>>,
    kerberos: Option<KerberosService>,
}

impl SspiAuthenticator {
    pub fn new(computer_name: impl Into<String>, users: Vec<User>) -> Self {
        Self {
            computer_name: computer_name.into(),
            users: Arc::new(users),
            kerberos: None,
        }
    }

    /// Accepts Kerberos tickets for `service`, from the clients that are one of the users, realm included. Their
    /// passwords do not count.
    #[must_use]
    pub fn with_kerberos(mut self, service: KerberosService) -> Self {
        self.kerberos = Some(service);
        self
    }
}

impl Authenticator for SspiAuthenticator {
    fn acceptor(&self, auth_type: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        let acceptor = match auth_type {
            AuthType::WINNT => SspiAcceptor::ntlm(&self.computer_name, Arc::clone(&self.users)),
            AuthType::GSS_NEGOTIATE => {
                SspiAcceptor::negotiate(&self.computer_name, Arc::clone(&self.users)).map(|mut acceptor| {
                    acceptor.unwrapped_ntlm = Some((self.computer_name.clone(), Arc::clone(&self.users)));
                    acceptor.kerberos = self.kerberos.clone().map(|k| (k, self.computer_name.clone()));
                    acceptor.kerberos_users = self.kerberos.clone().map(|k| (k, Arc::clone(&self.users)));
                    acceptor
                })
            }
            AuthType::GSS_KERBEROS => {
                SspiAcceptor::kerberos(&self.computer_name, self.kerberos.as_ref()?, Arc::clone(&self.users))
            }
            _ => return None,
        };
        match acceptor {
            Ok(acceptor) => Some(Box::new(acceptor)),
            Err(error) => {
                tracing::warn!(%error, "failed to create the security context");
                None
            }
        }
    }
}

/// An sspi-rs server context.
pub struct SspiAcceptor {
    context: SspiContext,
    credentials: Option<CredentialsBuffers>,
    auth_type: AuthType,
    /// The users of NTLM, raw or in SPNEGO: its AUTHENTICATE message picks the one the credentials handle names.
    ntlm_users: Option<Arc<Vec<User>>>,
    /// The AUTHENTICATE message named one of `ntlm_users`.
    is_ntlm_user: bool,
    /// Negotiate before its first token: the context becomes raw NTLM if the client starts with that.
    unwrapped_ntlm: Option<(String, Arc<Vec<User>>)>,
    /// SPNEGO before its first token: if the client prefers Kerberos, the context becomes SPNEGO with Kerberos.
    kerberos: Option<(KerberosService, String)>,
    /// The service of Kerberos clients, and the users that they may be.
    kerberos_users: Option<(KerberosService, Arc<Vec<User>>)>,
    client: Option<String>,
    /// The `SEC_CHANNEL_BINDINGS` of the connection, given to every step.
    channel_bindings: Option<Vec<u8>>,
    /// Whether the client's NTLM AUTHENTICATE message carried a channel binding.
    ntlm_bound: Option<bool>,
}

impl fmt::Debug for SspiAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SspiAcceptor")
            .field("auth_type", &self.auth_type)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

fn identity(user: &str, domain: Option<&str>, password: &str) -> ServerResult<AuthIdentity> {
    Ok(AuthIdentity {
        username: Username::new(user, domain)
            .map_err(|e| ServerError::protocol(format!("invalid user name `{user}`: {e}")))?,
        password: password.to_owned().into(),
    })
}

impl SspiAcceptor {
    fn ntlm(computer_name: &str, users: Arc<Vec<User>>) -> ServerResult<Self> {
        let context = SspiContext::Ntlm(Ntlm::with_auth_identity(
            None,
            NtlmConfig::new(computer_name.to_owned()),
        ));
        Ok(Self {
            context,
            credentials: None,
            auth_type: AuthType::WINNT,
            ntlm_users: Some(users),
            is_ntlm_user: false,
            unwrapped_ntlm: None,
            kerberos: None,
            kerberos_users: None,
            client: None,
            channel_bindings: None,
            ntlm_bound: None,
        })
    }

    fn kerberos(computer_name: &str, service: &KerberosService, users: Arc<Vec<User>>) -> ServerResult<Self> {
        let config = service.server_config(computer_name)?;
        let kerberos = Kerberos::new_server_from_config(config.kerberos_config, config.server_properties)?;
        Ok(Self {
            context: SspiContext::Kerberos(kerberos),
            credentials: None,
            auth_type: AuthType::GSS_KERBEROS,
            ntlm_users: None,
            is_ntlm_user: false,
            unwrapped_ntlm: None,
            kerberos: None,
            kerberos_users: Some((service.clone(), users)),
            client: None,
            channel_bindings: None,
            ntlm_bound: None,
        })
    }

    /// SPNEGO with Kerberos only: `admit_kerberos` decides on the client, once its ticket names it.
    fn negotiate_kerberos(&mut self, service: &KerberosService, computer_name: &str) -> ServerResult<()> {
        let config = NegotiateConfig::new(
            Box::new(service.server_config(computer_name)?),
            Some(String::from("kerberos,!ntlm")),
            computer_name.to_owned(),
        );
        self.context = SspiContext::Negotiate(Negotiate::new_server_authorizing_externally(config)?);
        self.credentials = None;
        self.ntlm_users = None;
        Ok(())
    }

    fn negotiate(computer_name: &str, users: Arc<Vec<User>>) -> ServerResult<Self> {
        // sspi-rs matches the user name and the domain exactly: each user is known as `user` and `DOMAIN\user`. The first
        // identity goes into the credentials handle, whose domain counts for a client that gives none: it has none.
        // As with raw NTLM, a name without a domain is the first user of that name, and no other.
        let mut identities = Vec::new();
        for (i, user) in users.iter().enumerate() {
            let is_first = !users
                .iter()
                .take(i)
                .any(|other| other.name.eq_ignore_ascii_case(&user.name));
            if is_first {
                identities.push(identity(&user.name, None, &user.password)?);
            }
            if !user.domain.is_empty() {
                identities.push(identity(&user.name, Some(&user.domain), &user.password)?);
            }
        }
        let config = NegotiateConfig::new(
            Box::new(NtlmConfig::new(computer_name.to_owned())),
            Some(String::from("ntlm,!kerberos")),
            computer_name.to_owned(),
        );
        let mut context = SspiContext::Negotiate(Negotiate::new_server(config, identities.clone())?);
        let mut builder = context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound);
        let auth_data = identities.first().cloned().map(sspi::Credentials::AuthIdentity);
        if let Some(auth_data) = auth_data.as_ref() {
            builder = builder.with_auth_data(auth_data);
        }
        let credentials = builder.execute(&mut context)?.credentials_handle;
        Ok(Self {
            context,
            credentials,
            auth_type: AuthType::GSS_NEGOTIATE,
            ntlm_users: Some(users),
            is_ntlm_user: false,
            unwrapped_ntlm: None,
            kerberos: None,
            kerberos_users: None,
            client: None,
            channel_bindings: None,
            ntlm_bound: None,
        })
    }

    /// Before NTLM's AUTHENTICATE message, raw or in SPNEGO: the credentials handle names the user it claims.
    fn select_ntlm_user(&mut self, token: &[u8]) -> ServerResult<()> {
        let Some(users) = &self.ntlm_users else {
            return Ok(());
        };
        let mut messages = token
            .windows(NTLM_AUTHENTICATE.len())
            .enumerate()
            .filter(|(_, window)| *window == NTLM_AUTHENTICATE)
            .map(|(start, _)| &token[start..]);
        let Some(message) = messages.next() else {
            return Ok(());
        };
        if messages.next().is_some() {
            return Err(ServerError::protocol("two NTLM AUTHENTICATE messages in one token"));
        }
        let Some((name, domain)) = ntlm_authenticate_names(message) else {
            return Ok(());
        };
        let user = users
            .iter()
            .find(|u| {
                u.name.eq_ignore_ascii_case(&name) && (domain.is_empty() || u.domain.eq_ignore_ascii_case(&domain))
            })
            .ok_or_else(|| {
                ServerError::Sspi(sspi::Error::new(
                    sspi::ErrorKind::LogonDenied,
                    format!("unknown user {domain}\\{name}"),
                ))
            })?;
        let identity = identity(&name, Some(domain.as_str()).filter(|d| !d.is_empty()), &user.password)?;
        self.credentials = Some(CredentialsBuffers::AuthIdentity(identity.into()));
        self.is_ntlm_user = true;
        Ok(())
    }

    /// Whether NTLM protects the PDUs, raw or chosen through SPNEGO.
    fn is_ntlm(&self) -> bool {
        match &self.context {
            SspiContext::Ntlm(_) => true,
            SspiContext::Negotiate(negotiate) => negotiate.negotiated_protocol().is_ntlm(),
            _ => false,
        }
    }

    /// Whether a PDU at integrity level goes through `MakeSignature` / `VerifySignature` (Kerberos, and SPNEGO
    /// over it: an RFC 4121 MIC token) rather than `EncryptMessage` with read-only buffers, which NTLM signs
    /// unsealed. The NTLM of sspi-rs does not number what goes through `MakeSignature`, and signs the first buffer
    /// only.
    fn signs_only(&self, pdu: &ProtectedPdu<'_>) -> bool {
        !pdu.seal && !self.is_ntlm()
    }

    /// The buffers of a PDU, laid out as the client does ([MS-RPCE] 3.3.1.5.2.2): NTLM always covers the header
    /// and the trailer, Kerberos only with header signing.
    fn buffers<'a>(&self, pdu: &'a mut ProtectedPdu<'_>) -> Vec<SecurityBufferRef<'a>> {
        let readonly = if pdu.sign_header {
            SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM
        } else {
            SecurityBufferFlags::SECBUFFER_READONLY
        };
        let body_flags = if pdu.seal { SecurityBufferFlags::NONE } else { readonly };
        let with_header = pdu.sign_header || self.is_ntlm();
        let mut buffers = Vec::with_capacity(4);
        if with_header {
            buffers.push(SecurityBufferRef::data_buf(pdu.header).with_flags(readonly));
        }
        buffers.push(SecurityBufferRef::data_buf(pdu.body).with_flags(body_flags));
        if with_header {
            buffers.push(SecurityBufferRef::data_buf(pdu.trailer).with_flags(readonly));
        }
        buffers.push(SecurityBufferRef::token_buf(pdu.token));
        buffers
    }

    /// Windows' Negotiate leaves SPNEGO out when only NTLM can do, as for an account of a machine: raw NTLM messages, under
    /// the name of Negotiate.
    fn unwrap_ntlm(&mut self, first_token: &[u8]) -> ServerResult<()> {
        if let Some((computer_name, users)) = self.unwrapped_ntlm.take()
            && first_token.starts_with(b"NTLMSSP\0")
        {
            *self = Self {
                auth_type: self.auth_type,
                channel_bindings: self.channel_bindings.take(),
                ..Self::ntlm(&computer_name, users)?
            };
        }
        Ok(())
    }

    fn accept_unguarded(&mut self, client_token: &[u8]) -> ServerResult<SecurityToken> {
        self.unwrap_ntlm(client_token)?;
        if let Some((service, computer_name)) = self.kerberos.take()
            && prefers_kerberos(client_token)
        {
            self.negotiate_kerberos(&service, &computer_name)?;
        }
        self.select_ntlm_user(client_token)?;
        if let Some(bound) = ntlm_channel_bound(client_token) {
            self.ntlm_bound = Some(bound);
        }
        let mut input = vec![SecurityBuffer::new(client_token.to_vec(), BufferType::Token)];
        if let Some(bindings) = &self.channel_bindings {
            input.push(SecurityBuffer::new(bindings.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let builder = self
                .context
                .accept_security_context()
                .with_credentials_handle(&mut self.credentials)
                .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY | ServerRequestFlags::USE_DCE_STYLE)
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            self.context
                .accept_security_context_impl(builder)?
                .resolve_to_result()?
                .status
        };
        let status = match status {
            SecurityStatus::CompleteAndContinue => {
                self.context.complete_auth_token(&mut output)?;
                SecurityStatus::ContinueNeeded
            }
            SecurityStatus::CompleteNeeded => self.context.complete_auth_token(&mut output)?,
            status => status,
        };
        let [output] = output;
        let complete = match status {
            SecurityStatus::Ok => true,
            SecurityStatus::ContinueNeeded => false,
            other => return Err(ServerError::protocol(format!("unexpected SSPI status {other:?}"))),
        };
        if complete {
            self.client = Some(match self.kerberos_client() {
                // `user@REALM`, as the ticket names the client.
                Some(principal) => {
                    let (name, realm) = (principal.components().join("/"), principal.realm().to_owned());
                    self.admit_kerberos(&name, &realm)?;
                    format!("{name}@{realm}")
                }
                // `DOMAIN\user`, `user@suffix` or `user`, as the client gave it.
                None => {
                    // The end of SPNEGO does not mean that the password was checked, nor that the name is that of a user.
                    self.context.complete_auth_token(&mut [])?;
                    if !self.is_ntlm_user {
                        return Err(ServerError::Sspi(sspi::Error::new(
                            sspi::ErrorKind::LogonDenied,
                            "the NTLM client is none of the users",
                        )));
                    }
                    self.context.query_context_names()?.username.inner().to_owned()
                }
            });
        }
        tracing::debug!(?status, token_len = output.buffer.len(), "SSPI AcceptSecurityContext");
        Ok(SecurityToken {
            token: output.buffer,
            complete,
        })
    }
}

impl SspiAcceptor {
    /// A ticket tells who the client is, not that it may come in: it must be one of the users.
    fn admit_kerberos(&self, name: &str, realm: &str) -> ServerResult<()> {
        let is_user = self
            .kerberos_users
            .as_ref()
            .is_some_and(|(service, users)| users.iter().any(|user| service.is_client(user, name, realm)));
        if is_user {
            return Ok(());
        }
        Err(ServerError::Sspi(sspi::Error::new(
            sspi::ErrorKind::LogonDenied,
            format!("unknown Kerberos client {name}@{realm}"),
        )))
    }

    fn kerberos_client(&self) -> Option<&ClientPrincipal> {
        match &self.context {
            SspiContext::Kerberos(kerberos) => kerberos.client_principal(),
            SspiContext::Negotiate(negotiate) => negotiate.client_principal(),
            _ => None,
        }
    }
}

/// Whether the first mechanism an SPNEGO `NegTokenInit` names is Kerberos (RFC 4178 4.2.1): the earliest of the
/// Kerberos and NTLM object identifiers in the token.
fn prefers_kerberos(token: &[u8]) -> bool {
    const KERBEROS: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
    const MS_KERBEROS: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02];
    const NTLM: &[u8] = &[0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
    let find = |oid: &[u8]| token.windows(oid.len()).position(|w| w == oid);
    let kerberos = [find(KERBEROS), find(MS_KERBEROS)].into_iter().flatten().min();
    match (kerberos, find(NTLM)) {
        (Some(kerberos), Some(ntlm)) => kerberos < ntlm,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

impl ServerSecurityProvider for SspiAcceptor {
    fn auth_type(&self) -> AuthType {
        self.auth_type
    }

    fn accept(&mut self, client_token: &[u8]) -> ServerResult<SecurityToken> {
        // sspi-rs panics on some malformed tokens: fail the step instead of the server.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.accept_unguarded(client_token))).unwrap_or_else(
            |_| {
                Err(ServerError::Sspi(sspi::Error::new(
                    sspi::ErrorKind::InvalidToken,
                    "the security package panicked on this token",
                )))
            },
        )
    }

    fn client_name(&self) -> Option<String> {
        self.client.clone()
    }

    fn set_channel_bindings(&mut self, sec_channel_bindings: Vec<u8>) -> bool {
        self.channel_bindings = Some(sec_channel_bindings);
        true
    }

    /// Known for NTLM, raw or in SPNEGO, from its AUTHENTICATE message. A Kerberos client bound to another
    /// channel fails in sspi-rs, but whether one that sent no binding did is not exposed: `None`.
    fn channel_bound(&self) -> Option<bool> {
        self.ntlm_bound
    }

    fn token_size(&mut self, level: AuthLevel) -> ServerResult<usize> {
        if level != AuthLevel::PKT_PRIVACY && !self.is_ntlm() {
            return Ok(KERBEROS_MIC_SIZE);
        }
        let sizes = self.context.query_context_sizes()?;
        usize::try_from(sizes.security_trailer).map_err(|_| ServerError::protocol("token size too large"))
    }

    fn protect(&mut self, mut pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        let signs_only = self.signs_only(&pdu);
        let mut buffers = self.buffers(&mut pdu);
        if signs_only {
            self.context.make_signature(0, &mut buffers, 0)?;
        } else {
            self.context.encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
        }
        Ok(())
    }

    fn unprotect(&mut self, mut pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        let signs_only = self.signs_only(&pdu);
        let mut buffers = self.buffers(&mut pdu);
        if signs_only {
            self.context.verify_signature(&mut buffers, 0)?;
        } else {
            self.context.decrypt_message(&mut buffers)?;
        }
        Ok(())
    }
}

/// Whether the NTLM AUTHENTICATE message in `token` (raw, or in a SPNEGO token) carries a channel binding: a
/// non-zero `MsvAvChannelBindings` in the AV pairs of its NTLMv2 response ([MS-NLMP] 2.2.1.3, 2.2.2.7, 2.2.2.1).
/// `None` if `token` holds no AUTHENTICATE message.
fn ntlm_channel_bound(token: &[u8]) -> Option<bool> {
    /// `MsvAvEOL` and `MsvAvChannelBindings`.
    const AV_EOL: u16 = 0;
    const AV_CHANNEL_BINDINGS: u16 = 0x000A;
    let start = token.windows(12).position(|window| window == b"NTLMSSP\0\x03\0\0\0")?;
    let message = &token[start..];
    let u16_at = |data: &[u8], at: usize| Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let length = usize::from(u16_at(message, 20)?);
    let offset = usize::try_from(u32::from_le_bytes(message.get(24..28)?.try_into().ok()?)).ok()?;
    // The NTLMv2 response: NTProofStr (16), then the client challenge structure, whose AV pairs start at 28.
    let Some(mut pairs) = message
        .get(offset..offset.checked_add(length)?)
        .and_then(|response| response.get(16 + 28..))
    else {
        // An NTLMv1 response has no AV pairs, hence no channel binding.
        return Some(false);
    };
    while let (Some(id), Some(len)) = (u16_at(pairs, 0), u16_at(pairs, 2)) {
        let value = pairs.get(4..4 + usize::from(len))?;
        match id {
            AV_EOL => break,
            AV_CHANNEL_BINDINGS => return Some(value.iter().any(|byte| *byte != 0)),
            _ => pairs = &pairs[4 + value.len()..],
        }
    }
    Some(false)
}

/// The start of an NTLM AUTHENTICATE message ([MS-NLMP] 2.2.1.3).
const NTLM_AUTHENTICATE: &[u8] = b"NTLMSSP\0\x03\0\0\0";

/// The user and domain names of an NTLM AUTHENTICATE message ([MS-NLMP] 2.2.1.3), if `token` is one.
fn ntlm_authenticate_names(token: &[u8]) -> Option<(String, String)> {
    if token.get(..8)? != b"NTLMSSP\0" || token.get(8..12)? != [3, 0, 0, 0] {
        return None;
    }
    let field = |offset: usize| -> Option<String> {
        let len = usize::from(u16::from_le_bytes(token.get(offset..offset + 2)?.try_into().ok()?));
        let start = usize::try_from(u32::from_le_bytes(token.get(offset + 4..offset + 8)?.try_into().ok()?)).ok()?;
        let bytes = token.get(start..start.checked_add(len)?)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16(&units).ok()
    };
    Some((field(36)?, field(28)?))
}

/// HTTP authentication of an RPC over HTTP proxy's clients ([MS-NTHT], SPNEGO): `NTLM` and `Negotiate` with
/// the same users (and Kerberos service) as the RPC binds.
#[cfg(feature = "tokio")]
impl ironmsrpc_tokio::http::HttpAuthenticator for SspiAuthenticator {
    fn schemes(&self) -> Vec<String> {
        vec![String::from("Negotiate"), String::from("NTLM")]
    }

    fn acceptor(&self, scheme: &str) -> Option<Box<dyn ironmsrpc_tokio::http::HttpAcceptor>> {
        let auth_type = if scheme.eq_ignore_ascii_case("NTLM") {
            AuthType::WINNT
        } else if scheme.eq_ignore_ascii_case("Negotiate") {
            AuthType::GSS_NEGOTIATE
        } else {
            return None;
        };
        let context = Authenticator::acceptor(self, auth_type)?;
        Some(Box::new(HttpSspiAcceptor { context }))
    }
}

/// A [`ServerSecurityProvider`] running the HTTP authentication of a connection.
#[cfg(feature = "tokio")]
struct HttpSspiAcceptor {
    context: Box<dyn ServerSecurityProvider>,
}

#[cfg(feature = "tokio")]
impl ironmsrpc_tokio::http::HttpAcceptor for HttpSspiAcceptor {
    fn accept(&mut self, token: &[u8]) -> ironmsrpc_tokio::Result<ironmsrpc_tokio::http::HttpAuthStep> {
        let step = self
            .context
            .accept(token)
            .map_err(|e| ironmsrpc_tokio::Error::Protocol(format!("HTTP authentication failed: {e}")))?;
        Ok(ironmsrpc_tokio::http::HttpAuthStep {
            token: step.token,
            complete: step.complete,
            user: if step.complete {
                self.context.client_name()
            } else {
                None
            },
            channel_bound: if step.complete {
                self.context.channel_bound()
            } else {
                None
            },
        })
    }

    fn bind_channel(&mut self, sec_channel_bindings: &[u8]) -> bool {
        self.context.set_channel_bindings(sec_channel_bindings.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::{KerberosService, User, prefers_kerberos};

    #[test]
    fn spnego_mechanism_preference() {
        let kerberos = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
        let ms_kerberos = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02];
        let ntlm = [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
        let spnego = [0x60, 0x40, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0, 0x30];
        assert!(prefers_kerberos(
            &[&spnego[..], &ms_kerberos, &kerberos, &ntlm].concat()
        ));
        assert!(prefers_kerberos(&[&spnego[..], &kerberos].concat()));
        assert!(!prefers_kerberos(&[&spnego[..], &ntlm, &kerberos].concat()));
        assert!(!prefers_kerberos(&[&spnego[..], &ntlm].concat()));
        assert!(!prefers_kerberos(b"NTLMSSP\0"));
    }

    /// The realm counts: the user of the same name in a trusted realm is someone else.
    #[test]
    fn the_users_that_kerberos_clients_are() {
        let service = KerberosService::with_key("host/server.example.com", vec![0; 32]);
        let named = service.clone().with_realm("example.com").with_netbios_domain("CORP");
        let is = |service: &KerberosService, (domain, user): (&str, &str), name: &str, realm: &str| {
            service.is_client(&User::new(user, domain, "not used"), name, realm)
        };
        for user in [
            ("", "ALICE"),
            ("corp", "alice"),
            ("Example.com", "alice"),
            ("", "corp\\alice"),
            ("", "alice@example.com"),
        ] {
            assert!(is(&named, user, "alice", "EXAMPLE.COM"), "{user:?}");
            assert!(!is(&named, user, "alice", "OTHER.COM"), "{user:?}");
            assert!(!is(&named, user, "alice@EXAMPLE.COM", "OTHER.COM"), "{user:?}");
        }
        for user in [
            ("", "bob"),
            ("", ""),
            ("EXAMPLE", "alice"),
            ("OTHER.COM", "alice"),
            ("", "alice@other.com"),
        ] {
            assert!(!is(&named, user, "alice", "EXAMPLE.COM"), "{user:?}");
        }
        assert!(!is(&named, ("", ""), "", "EXAMPLE.COM"));
        assert!(is(&named, ("OTHER.COM", "alice"), "alice", "OTHER.COM"));

        // Without the realm of the service, only a user with a full domain can be told.
        assert!(!is(&service, ("", "alice"), "alice", "EXAMPLE.COM"));
        assert!(is(&service, ("EXAMPLE.COM", "alice"), "alice", "EXAMPLE.COM"));
    }
}
