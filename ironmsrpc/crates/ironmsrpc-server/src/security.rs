//! The server side of authentication and packet protection ([MS-RPCE] 3.3.3.5.2).
//!
//! An [`Authenticator`] makes one [`ServerSecurityProvider`] per authenticated association, from the
//! `auth_type` of the bind. [`SspiAuthenticator`] accepts NTLM (`RPC_C_AUTHN_WINNT`, three legs ending with an
//! auth3) and SPNEGO with NTLM inside (`RPC_C_AUTHN_GSS_NEGOTIATE`, its last leg in an alter_context) for a list
//! of users, with sspi-rs.

use core::fmt;
use std::sync::Arc;

use ironmsrpc_connector::{ProtectedPdu, SecurityToken};
use ironmsrpc_pdu::AuthType;
use sspi::credssp::SspiContext;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, CredentialsBuffers, DataRepresentation, EncryptionFlags, Negotiate,
    NegotiateConfig, Ntlm, SecurityBuffer, SecurityBufferFlags, SecurityBufferRef, SecurityStatus, ServerRequestFlags,
    Sspi as _, SspiImpl as _, Username,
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

    /// Size of the token that protects a PDU, once the context is established.
    fn token_size(&mut self) -> ServerResult<usize>;

    /// Signs (and seals) an outgoing PDU in place.
    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()>;

    /// Verifies (and unseals) an incoming PDU in place.
    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()>;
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

/// NTLM and SPNEGO (NTLM) for a list of users, with sspi-rs.
#[derive(Debug, Clone)]
pub struct SspiAuthenticator {
    computer_name: String,
    users: Arc<Vec<User>>,
}

impl SspiAuthenticator {
    pub fn new(computer_name: impl Into<String>, users: Vec<User>) -> Self {
        Self {
            computer_name: computer_name.into(),
            users: Arc::new(users),
        }
    }
}

impl Authenticator for SspiAuthenticator {
    fn acceptor(&self, auth_type: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        let acceptor = match auth_type {
            AuthType::WINNT => SspiAcceptor::ntlm(&self.computer_name, Arc::clone(&self.users)),
            AuthType::GSS_NEGOTIATE => SspiAcceptor::negotiate(&self.computer_name, &self.users),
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
    /// The users of raw NTLM: its AUTHENTICATE message picks the one the credentials handle names.
    ntlm_users: Option<Arc<Vec<User>>>,
    client: Option<String>,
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
            client: None,
        })
    }

    fn negotiate(computer_name: &str, users: &[User]) -> ServerResult<Self> {
        // sspi-rs matches the user name and the domain exactly: each user is known as `DOMAIN\user` and `user`.
        let mut identities = Vec::new();
        for user in users {
            for domain in [Some(user.domain.as_str()).filter(|d| !d.is_empty()), None] {
                identities.push(identity(&user.name, domain, &user.password)?);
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
            ntlm_users: None,
            client: None,
        })
    }

    /// Before raw NTLM's AUTHENTICATE message: the credentials handle names the user it claims.
    fn select_ntlm_user(&mut self, token: &[u8]) -> ServerResult<()> {
        let Some(users) = &self.ntlm_users else {
            return Ok(());
        };
        let Some((name, domain)) = ntlm_authenticate_names(token) else {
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
        self.credentials = self
            .context
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut self.context)?
            .credentials_handle;
        Ok(())
    }

    /// The buffers of a PDU, laid out as the client does ([MS-RPCE] 3.3.1.5.2.2): NTLM always covers the header
    /// and the trailer, SPNEGO only with header signing.
    fn buffers<'a>(&self, pdu: &'a mut ProtectedPdu<'_>) -> Vec<SecurityBufferRef<'a>> {
        let readonly = if pdu.sign_header {
            SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM
        } else {
            SecurityBufferFlags::SECBUFFER_READONLY
        };
        let body_flags = if pdu.seal { SecurityBufferFlags::NONE } else { readonly };
        let with_header = pdu.sign_header || self.auth_type == AuthType::WINNT;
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

    fn accept_unguarded(&mut self, client_token: &[u8]) -> ServerResult<SecurityToken> {
        self.select_ntlm_user(client_token)?;
        let mut input = [SecurityBuffer::new(client_token.to_vec(), BufferType::Token)];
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
            let names = self.context.query_context_names()?;
            // `DOMAIN\user`, `user@suffix` or `user`, as the client gave it.
            self.client = Some(names.username.inner().to_owned());
        }
        tracing::debug!(?status, token_len = output.buffer.len(), "SSPI AcceptSecurityContext");
        Ok(SecurityToken {
            token: output.buffer,
            complete,
        })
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

    fn token_size(&mut self) -> ServerResult<usize> {
        let sizes = self.context.query_context_sizes()?;
        usize::try_from(sizes.security_trailer).map_err(|_| ServerError::protocol("token size too large"))
    }

    fn protect(&mut self, mut pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        let mut buffers = self.buffers(&mut pdu);
        self.context.encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
        Ok(())
    }

    fn unprotect(&mut self, mut pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        let mut buffers = self.buffers(&mut pdu);
        self.context.decrypt_message(&mut buffers)?;
        Ok(())
    }
}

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
