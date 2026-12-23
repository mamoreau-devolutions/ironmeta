//! Acceptor of NTLM, and of Kerberos with a service key, inside SPNEGO or not, on top of sspi-rs: the users of a
//! [`ServerConfig`], also for a proxy that authenticates clients itself.

use ironsmb_pdu::SessionFlags;
use secrecy::ExposeSecret as _;
use sspi::credssp::SspiContext;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, CredentialsBuffers, DataRepresentation, Negotiate,
    NegotiateConfig, Ntlm, SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl as _, Username,
    UsernameParts,
};

use crate::config::{ServerConfig, User};
use crate::kerberos::{self, KerberosService};

/// A SPNEGO `NegTokenResp` that says accept-completed (RFC 4178 4.2.2).
const ACCEPT_COMPLETED: [u8; 9] = [0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00];

/// Outcome of one acceptor step.
pub enum AuthStep {
    /// The exchange continues: send the token with `STATUS_MORE_PROCESSING_REQUIRED`.
    Continue(Vec<u8>),
    /// The client is authenticated: send the (possibly empty) token with `STATUS_SUCCESS`.
    Done {
        token: Vec<u8>,
        user: String,
        session_key: Vec<u8>,
        /// Domain of the account, when the configuration gives it one.
        domain: Option<String>,
        /// `IS_GUEST` or `IS_NULL` for a client that proved nothing: a guest, or nobody.
        unproven: SessionFlags,
    },
}

pub struct Acceptor {
    accounts: Vec<User>,
    computer_name: String,
    kerberos: Option<KerberosService>,
    /// Whether the first token, which says what the client uses, has come.
    started: bool,
    /// NTLM without SPNEGO.
    raw_ntlm: bool,
    /// The service whose ticket the client has.
    service: Option<KerberosService>,
    allow_anonymous: bool,
    unknown_users_are_guests: bool,
    context: SspiContext,
    handle: Option<CredentialsBuffers>,
}

impl Acceptor {
    pub fn new(config: &ServerConfig) -> sspi::Result<Self> {
        // sspi-rs matches the user name and the domain exactly: a user with a domain is registered both as
        // `DOMAIN\user` and as `user`.
        let mut identities = Vec::new();
        for user in &config.users {
            for domain in [None, user.domain.as_deref()] {
                let username = username(&user.username, domain)?;
                // sspi-rs takes the password of any identity of that name: leave only that of the user whom
                // `account_of` finds.
                if !identities
                    .iter()
                    .any(|known: &AuthIdentity| known.username.eq_ignore_ascii_case(&username))
                {
                    identities.push(AuthIdentity {
                        username,
                        password: user.password.clone().into(),
                    });
                }
            }
        }

        let ntlm = NtlmConfig::new(config.computer_name.clone());
        let mut negotiate = Negotiate::new_server(
            NegotiateConfig::new(
                Box::new(ntlm),
                Some("ntlm,!kerberos".to_owned()),
                config.computer_name.clone(),
            ),
            identities.clone(),
        )?;

        let auth_data = identities.first().cloned().map(Credentials::AuthIdentity);
        let mut builder = negotiate
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound);
        if let Some(auth_data) = auth_data.as_ref() {
            builder = builder.with_auth_data(auth_data);
        }
        let handle = builder.execute(&mut negotiate)?.credentials_handle;

        Ok(Self {
            accounts: config.users.clone(),
            computer_name: config.computer_name.clone(),
            kerberos: config.kerberos.clone(),
            started: false,
            raw_ntlm: false,
            service: None,
            allow_anonymous: config.allow_anonymous,
            unknown_users_are_guests: config.unknown_users_are_guests,
            context: SspiContext::Negotiate(negotiate),
            handle,
        })
    }

    /// The session of a client named `name` (empty for nobody) that needs to prove nothing.
    fn unproven(&self, name: &str) -> Option<AuthStep> {
        let (user, unproven) = if name.is_empty() {
            self.allow_anonymous
                .then_some(("ANONYMOUS LOGON", SessionFlags::IS_NULL))?
        } else {
            let known = self
                .accounts
                .iter()
                .any(|account| account.username.eq_ignore_ascii_case(name));
            (self.unknown_users_are_guests && !known).then_some(("Guest", SessionFlags::IS_GUEST))?
        };
        Some(AuthStep::Done {
            token: if self.raw_ntlm {
                Vec::new()
            } else {
                ACCEPT_COMPLETED.to_vec()
            },
            user: user.to_owned(),
            // All zeros ([MS-NLMP] 5.1).
            session_key: vec![0; 16],
            domain: None,
            unproven,
        })
    }

    /// Changes the context, made for NTLM in SPNEGO, for a client whose first token is another.
    fn choose_mechanism(&mut self, token: &[u8]) -> sspi::Result<()> {
        if token.starts_with(b"NTLMSSP\0") {
            self.raw_ntlm = true;
            let config = NtlmConfig::new(self.computer_name.clone());
            self.context = SspiContext::Ntlm(Ntlm::with_auth_identity(None, config));
            self.handle = None;
        } else if let Some(service) = &self.kerberos {
            self.context = if kerberos::is_raw(token) {
                SspiContext::Kerberos(service.kerberos(&self.computer_name)?)
            } else if kerberos::is_preferred(token) {
                SspiContext::Negotiate(service.negotiate(&self.computer_name)?)
            } else {
                return Ok(());
            };
            self.handle = None;
            self.service = Some(service.clone());
        }
        Ok(())
    }

    /// Without SPNEGO, the credentials are those of one user, whom the last message names.
    fn use_password_of(&mut self, client: &NtlmClient) -> sspi::Result<()> {
        let account = account_of(&self.accounts, &client.user, &client.domain)
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, "the client is no user"))?;
        let identity = AuthIdentity {
            username: username(&client.user, Some(&client.domain))?,
            password: account.password.clone().into(),
        };
        self.handle = self
            .context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .with_auth_data(&Credentials::AuthIdentity(identity))
            .execute(&mut self.context)?
            .credentials_handle;
        Ok(())
    }

    pub fn step(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
        if !self.started {
            self.started = true;
            self.choose_mechanism(token)?;
        }
        if let Some(client) = NtlmClient::find(token) {
            if (self.allow_anonymous || self.unknown_users_are_guests)
                && let Some(step) = self.unproven(&client.user)
            {
                return Ok(step);
            }
            if self.raw_ntlm {
                self.use_password_of(&client)?;
            }
        }
        let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let status = {
            let builder = self
                .context
                .accept_security_context()
                .with_credentials_handle(&mut self.handle)
                .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            self.context
                .accept_security_context_impl(builder)?
                .resolve_to_result()?
                .status
        };

        let status = if matches!(
            status,
            SecurityStatus::CompleteAndContinue | SecurityStatus::CompleteNeeded
        ) {
            let completed = self.context.complete_auth_token(&mut output)?;
            if status == SecurityStatus::CompleteAndContinue {
                SecurityStatus::ContinueNeeded
            } else {
                completed
            }
        } else {
            status
        };

        let token = std::mem::take(&mut output[0].buffer);
        match status {
            SecurityStatus::ContinueNeeded => Ok(AuthStep::Continue(token)),
            SecurityStatus::Ok => {
                let session_key = self.context.query_context_session_key()?.session_key;
                let session_key = session_key.expose_secret().to_vec();
                if let Some(service) = &self.service {
                    // A ticket only tells who the client is: whether it may come in is decided here.
                    let client = match &self.context {
                        SspiContext::Negotiate(negotiate) => negotiate.client_principal(),
                        SspiContext::Kerberos(kerberos) => kerberos.client_principal(),
                        _ => None,
                    };
                    let account = client.and_then(|client| service.find(&self.accounts, client));
                    let Some(account) = account else {
                        return Err(sspi::Error::new(
                            sspi::ErrorKind::LogonDenied,
                            client.map_or_else(|| "no client".to_owned(), |client| format!("{client} is no user")),
                        ));
                    };
                    return Ok(AuthStep::Done {
                        token,
                        user: account.username.clone(),
                        session_key,
                        domain: account.domain.clone(),
                        unproven: SessionFlags::empty(),
                    });
                }
                let names = self.context.query_context_names()?;
                let user = names.username.account_name().to_owned();
                let given = match names.username.parts() {
                    UsernameParts::DownLevelLogonName(name) => name.netbios_domain(),
                    UsernameParts::UserPrincipalName(name) => Some(name.suffix()),
                };
                let domain = account_of(&self.accounts, &user, given.unwrap_or_default())
                    .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, "the client is no user"))?
                    .domain
                    .clone();
                Ok(AuthStep::Done {
                    token,
                    user,
                    session_key,
                    domain,
                    unproven: SessionFlags::empty(),
                })
            }
            other => Err(sspi::Error::new(
                sspi::ErrorKind::InternalError,
                format!("unexpected security status {other:?}"),
            )),
        }
    }
}

fn username(name: &str, domain: Option<&str>) -> sspi::Result<Username> {
    Username::new(name, domain.filter(|domain| !domain.is_empty()))
        .map_err(|e| sspi::Error::new(sspi::ErrorKind::InvalidParameter, e.to_string()))
}

/// The user that an NTLM client is, whose password it must know: users of two domains may have the same name. The domain
/// that the client gives tells them apart; without one, it is the first.
fn account_of<'a>(accounts: &'a [User], name: &str, domain: &str) -> Option<&'a User> {
    accounts.iter().find(|account| {
        account.username.eq_ignore_ascii_case(name)
            && (domain.is_empty()
                || account
                    .domain
                    .as_deref()
                    .is_some_and(|own| own.eq_ignore_ascii_case(domain)))
    })
}

/// Who an NTLM AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3), also inside SPNEGO, says that the client is.
struct NtlmClient {
    /// Empty for an anonymous client.
    user: String,
    domain: String,
}

impl NtlmClient {
    /// `None` when there is no such message.
    fn find(token: &[u8]) -> Option<Self> {
        const START: &[u8] = b"NTLMSSP\0\x03\0\0\0";
        const DOMAIN_FIELD: usize = 28;
        const USER_FIELD: usize = 36;
        const FLAGS_FIELD: usize = 60;
        let start = token.windows(START.len()).position(|window| window == START)?;
        let message = &token[start..];
        let text = |field: usize| {
            let field = message.get(field..field + 8)?;
            let length = usize::from(u16::from_le_bytes([field[0], field[1]]));
            if length == 0 {
                return Some(String::new());
            }
            let offset = usize::try_from(u32::from_le_bytes([field[4], field[5], field[6], field[7]])).ok()?;
            let text = message.get(offset..offset.checked_add(length)?)?;
            let is_unicode = message.get(FLAGS_FIELD)? & 1 != 0;
            Some(if is_unicode {
                let units: Vec<u16> = text.as_chunks().0.iter().copied().map(u16::from_le_bytes).collect();
                String::from_utf16_lossy(&units)
            } else {
                text.iter().copied().map(char::from).collect()
            })
        };
        Some(Self {
            user: text(USER_FIELD)?,
            domain: text(DOMAIN_FIELD)?,
        })
    }
}
