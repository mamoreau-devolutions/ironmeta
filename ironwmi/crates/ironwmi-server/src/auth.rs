//! The NTLM / SPNEGO acceptor of a connection, through sspi-rs, and the sealing of messages.

use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, CredentialsBuffers, DataRepresentation, EncryptionFlags,
    Negotiate, NegotiateConfig, Ntlm, SecurityBuffer, SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi,
    SspiImpl, Username,
};

use crate::User;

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
    /// The user of the AUTHENTICATE message, `DOMAIN\user` or `user`.
    user: String,
}

enum Context {
    Ntlm(Box<Ntlm>, <Ntlm as SspiImpl>::CredentialsHandle),
    Negotiate(Box<Negotiate>, <Negotiate as SspiImpl>::CredentialsHandle),
}

fn sspi_error(error: impl ToString) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::InvalidParameter, error.to_string())
}

/// Each user with and without the domain: sspi-rs matches the user name and the domain exactly.
fn identities(domain: &str, users: &[User]) -> sspi::Result<Vec<AuthIdentity>> {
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

impl Acceptor {
    /// The acceptor for a first token: raw NTLM when it is an NTLM message, SPNEGO otherwise.
    pub(crate) fn new(first_token: &[u8], computer_name: &str, domain: &str, users: &[User]) -> sspi::Result<Self> {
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
                user: String::new(),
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
            user: String::new(),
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
        self.user = if wire_domain.is_empty() {
            known.username.clone()
        } else {
            format!("{}\\{}", self.domain, known.username)
        };
        Ok(Some(AuthIdentity {
            username: Username::new(&user, (!wire_domain.is_empty()).then_some(wire_domain.as_str()))
                .map_err(sspi_error)?,
            password: known.password.clone().into(),
        }))
    }

    pub(crate) fn step(&mut self, token: &[u8], bindings: Option<&[u8]>) -> sspi::Result<AuthStep> {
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
        }
    }

    /// The authenticated user, `DOMAIN\user` or `user` as the client gave it.
    pub(crate) fn user(&self) -> &str {
        &self.user
    }

    /// Seals `plain`; returns the signature (security trailer) and the sealed bytes.
    pub(crate) fn seal(&mut self, plain: &[u8]) -> sspi::Result<(Vec<u8>, Vec<u8>)> {
        match &mut self.context {
            Context::Ntlm(context, _) => seal(&mut **context, plain),
            Context::Negotiate(context, _) => seal(&mut **context, plain),
        }
    }

    /// Unseals `sealed` with its signature.
    pub(crate) fn unseal(&mut self, signature: &[u8], sealed: &[u8]) -> sspi::Result<Vec<u8>> {
        match &mut self.context {
            Context::Ntlm(context, _) => unseal(&mut **context, signature, sealed),
            Context::Negotiate(context, _) => unseal(&mut **context, signature, sealed),
        }
    }
}
