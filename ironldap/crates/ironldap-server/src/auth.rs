//! NTLM through SPNEGO for `GSS-SPNEGO` binds, and the SASL security layer, on top of sspi-rs.

use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, DataRepresentation, EncryptionFlags, Negotiate,
    NegotiateConfig, SecurityBuffer, SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl,
    Username,
};

/// A user NTLM can authenticate: `sAMAccountName`, password, and the DN the bind gives.
pub(crate) struct NtlmUser {
    pub(crate) account: String,
    pub(crate) password: String,
}

pub(crate) enum AuthStep {
    /// Send the token with `saslBindInProgress`.
    Continue(Vec<u8>),
    /// The client is authenticated as `account`: send the (possibly empty) token with success.
    Done { token: Vec<u8>, account: String },
}

/// The server side of a `GSS-SPNEGO` security context.
pub(crate) struct Acceptor {
    negotiate: Negotiate,
    handle: <Negotiate as SspiImpl>::CredentialsHandle,
}

fn sspi_error(error: impl ToString) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::InvalidParameter, error.to_string())
}

impl Acceptor {
    pub(crate) fn new(computer_name: &str, domain: &str, users: &[NtlmUser]) -> sspi::Result<Self> {
        // sspi-rs matches the user name and the domain exactly: each user is registered as `DOMAIN\user` and
        // as `user`.
        let mut identities = Vec::new();
        for user in users {
            for domain in [Some(domain), None] {
                identities.push(AuthIdentity {
                    username: Username::new(&user.account, domain).map_err(sspi_error)?,
                    password: user.password.clone().into(),
                });
            }
        }
        let ntlm = NtlmConfig::new(computer_name.to_owned());
        let mut negotiate = Negotiate::new_server(
            NegotiateConfig::new(
                Box::new(ntlm),
                Some("ntlm,!kerberos".to_owned()),
                computer_name.to_owned(),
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
        Ok(Self { negotiate, handle })
    }

    pub(crate) fn step(&mut self, token: &[u8]) -> sspi::Result<AuthStep> {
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
        let status = match status {
            SecurityStatus::CompleteAndContinue => {
                self.negotiate.complete_auth_token(&mut output)?;
                SecurityStatus::ContinueNeeded
            }
            SecurityStatus::CompleteNeeded => self.negotiate.complete_auth_token(&mut output)?,
            status => status,
        };
        let token = core::mem::take(&mut output[0].buffer);
        match status {
            SecurityStatus::ContinueNeeded => Ok(AuthStep::Continue(token)),
            SecurityStatus::Ok => {
                let names = self.negotiate.query_context_names()?;
                Ok(AuthStep::Done {
                    token,
                    account: names.username.account_name().to_owned(),
                })
            }
            other => Err(sspi::Error::new(
                sspi::ErrorKind::InternalError,
                format!("unexpected security status {other:?}"),
            )),
        }
    }

    /// Encrypts a SASL buffer's contents: the security trailer, then the data.
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> sspi::Result<Vec<u8>> {
        let sizes = self.negotiate.query_context_sizes()?;
        let mut trailer = vec![0u8; usize::try_from(sizes.security_trailer).map_err(sspi_error)?];
        let mut data = plaintext.to_vec();
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut trailer),
            SecurityBufferRef::data_buf(&mut data),
        ];
        self.negotiate.encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
        let [trailer, data] = &buffers;
        let mut token = trailer.data().to_vec();
        token.extend_from_slice(data.data());
        Ok(token)
    }

    /// Verifies and decrypts a SASL buffer's contents.
    pub(crate) fn unseal(&mut self, token: &[u8]) -> sspi::Result<Vec<u8>> {
        let mut stream = token.to_vec();
        let mut buffers = [
            SecurityBufferRef::stream_buf(&mut stream),
            SecurityBufferRef::data_buf(&mut []),
        ];
        self.negotiate.decrypt_message(&mut buffers)?;
        let [_, data] = &buffers;
        Ok(data.data().to_vec())
    }
}
