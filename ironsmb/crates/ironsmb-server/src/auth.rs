//! SPNEGO/NTLM acceptor on top of sspi-rs: the users of a [`ServerConfig`], also for a proxy that authenticates
//! clients itself.

use ironsmb_pdu::SessionFlags;
use secrecy::ExposeSecret as _;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, DataRepresentation, Negotiate, NegotiateConfig,
    SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl, Username, UsernameParts,
};

use crate::config::ServerConfig;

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
    /// The accounts: user name and domain.
    accounts: Vec<(String, Option<String>)>,
    allow_anonymous: bool,
    unknown_users_are_guests: bool,
    negotiate: Negotiate,
    handle: <Negotiate as SspiImpl>::CredentialsHandle,
}

impl Acceptor {
    pub fn new(config: &ServerConfig) -> sspi::Result<Self> {
        // sspi-rs matches the user name and the domain exactly: a user with a domain is registered both as
        // `DOMAIN\user` and as `user`.
        let mut identities = Vec::new();
        for user in &config.users {
            let mut domains = vec![None];
            if let Some(domain) = user.domain.as_deref() {
                domains.push(Some(domain));
            }
            for domain in domains {
                let username = Username::new(&user.username, domain)
                    .map_err(|e| sspi::Error::new(sspi::ErrorKind::InvalidParameter, e.to_string()))?;
                identities.push(AuthIdentity {
                    username,
                    password: user.password.clone().into(),
                });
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

        let accounts = config
            .users
            .iter()
            .map(|user| (user.username.clone(), user.domain.clone()))
            .collect();
        Ok(Self {
            accounts,
            allow_anonymous: config.allow_anonymous,
            unknown_users_are_guests: config.unknown_users_are_guests,
            negotiate,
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
                .any(|(account, _)| account.eq_ignore_ascii_case(name));
            (self.unknown_users_are_guests && !known).then_some(("Guest", SessionFlags::IS_GUEST))?
        };
        Some(AuthStep::Done {
            token: ACCEPT_COMPLETED.to_vec(),
            user: user.to_owned(),
            // All zeros ([MS-NLMP] 5.1).
            session_key: vec![0; 16],
            domain: None,
            unproven,
        })
    }

    pub fn step(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
        if (self.allow_anonymous || self.unknown_users_are_guests)
            && let Some(step) = ntlm_client_name(token).and_then(|name| self.unproven(&name))
        {
            return Ok(step);
        }
        let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let status = {
            let builder = self
                .negotiate
                .accept_security_context()
                .with_credentials_handle(&mut self.handle)
                .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            self.negotiate
                .accept_security_context_impl(builder)?
                .resolve_to_result()?
                .status
        };

        let status = if matches!(
            status,
            SecurityStatus::CompleteAndContinue | SecurityStatus::CompleteNeeded
        ) {
            let completed = self.negotiate.complete_auth_token(&mut output)?;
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
                let names = self.negotiate.query_context_names()?;
                let user = names.username.account_name().to_owned();
                // The domain the client gave picks one of the accounts with this name; without one, it is the first.
                let given = match names.username.parts() {
                    UsernameParts::DownLevelLogonName(name) => name.netbios_domain(),
                    UsernameParts::UserPrincipalName(name) => Some(name.suffix()),
                }
                .filter(|domain| !domain.is_empty());
                let domain = self
                    .accounts
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case(&user))
                    .map(|(_, domain)| domain.clone())
                    .find(|domain| match (given, domain) {
                        (Some(given), Some(domain)) => given.eq_ignore_ascii_case(domain),
                        _ => true,
                    })
                    .flatten();
                let keys = self.negotiate.query_context_session_key()?;
                let session_key = keys.session_key.expose_secret().to_vec();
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

/// The user name in an NTLM AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3), also inside SPNEGO: empty for an anonymous
/// client, `None` when there is no such message.
fn ntlm_client_name(token: &[u8]) -> Option<String> {
    const START: &[u8] = b"NTLMSSP\0\x03\0\0\0";
    const USER_NAME_FIELD: usize = 36;
    const FLAGS_FIELD: usize = 60;
    let start = token.windows(START.len()).position(|window| window == START)?;
    let message = &token[start..];
    let field = message.get(USER_NAME_FIELD..USER_NAME_FIELD + 8)?;
    let length = usize::from(u16::from_le_bytes([field[0], field[1]]));
    if length == 0 {
        return Some(String::new());
    }
    let offset = usize::try_from(u32::from_le_bytes([field[4], field[5], field[6], field[7]])).ok()?;
    let name = message.get(offset..offset.checked_add(length)?)?;
    let is_unicode = message.get(FLAGS_FIELD)? & 1 != 0;
    Some(if is_unicode {
        let units: Vec<u16> = name.as_chunks().0.iter().copied().map(u16::from_le_bytes).collect();
        String::from_utf16_lossy(&units)
    } else {
        name.iter().copied().map(char::from).collect()
    })
}
