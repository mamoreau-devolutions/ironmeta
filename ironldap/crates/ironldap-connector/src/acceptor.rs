//! The server side of LDAP binds, on top of sspi-rs: SPNEGO for `GSS-SPNEGO` binds (NTLM against known users,
//! Kerberos tickets for a service key), raw NTLM for Sicily binds, and the SASL security layer they set up. The
//! test server (`ironldap-server`) and the credential-injection proxy (`ironldap-tokio`) accept binds with it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sspi::kerberos::ServerProperties;
use sspi::ntlm::NtlmConfig;
use sspi::{KdcResolution, KerberosConfig, KerberosServerConfig};

use sspi::{
    AuthIdentity, BufferType, CredentialUse, Credentials, DataRepresentation, EncryptionFlags, Negotiate,
    NegotiateConfig, Ntlm, SecurityBuffer, SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl,
    Username,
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

/// The outcome of one [`Acceptor::step`].
#[derive(Debug)]
pub enum AuthStep {
    /// Send the token with `saslBindInProgress`.
    Continue(Vec<u8>),
    /// The client is authenticated as `account`: send the (possibly empty) token with success.
    Done { token: Vec<u8>, account: String },
}

/// The server side of a security context: SPNEGO for `GSS-SPNEGO`, raw NTLM for Sicily.
pub struct Acceptor {
    inner: Inner,
    /// The NTLM users of a `GSS-SPNEGO` acceptor, for a client that sends raw NTLM instead of SPNEGO.
    users: Vec<NtlmUser>,
    computer_name: String,
    started: bool,
}

enum Inner {
    Negotiate(Box<Negotiate>, <Negotiate as SspiImpl>::CredentialsHandle),
    Ntlm(Box<Ntlm>, <Ntlm as SspiImpl>::CredentialsHandle),
}

impl core::fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match &self.inner {
            Inner::Negotiate(..) => "Negotiate",
            Inner::Ntlm(..) => "Ntlm",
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
        let config = match kerberos {
            Some(service) => {
                let names: Vec<&str> = service.principal.split('/').collect();
                let properties = ServerProperties::new(
                    &names,
                    None,
                    Duration::from_secs(5 * 60),
                    Some(service.key.clone().into()),
                    Arc::clone(&service.authenticators),
                )?;
                let kerberos = KerberosServerConfig {
                    kerberos_config: KerberosConfig::new(KdcResolution::KdcUrl(None), computer_name.to_owned()),
                    server_properties: properties,
                };
                NegotiateConfig::new(Box::new(kerberos), None, computer_name.to_owned())
            }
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
            users: users.to_vec(),
            computer_name: computer_name.to_owned(),
            started: false,
        })
    }

    /// A raw NTLM acceptor, for Sicily: its NEGOTIATE step needs no user.
    pub fn ntlm(computer_name: &str) -> Self {
        let ntlm = Ntlm::with_auth_identity(None, NtlmConfig::new(computer_name.to_owned()));
        Self {
            inner: Inner::Ntlm(Box::new(ntlm), None),
            users: Vec::new(),
            computer_name: computer_name.to_owned(),
            started: false,
        }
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
        // Windows' Negotiate restricted to NTLM sends raw NTLM messages in a `GSS-SPNEGO` bind, which Active
        // Directory accepts: the acceptor goes on as raw NTLM, with its users.
        let first = !core::mem::replace(&mut self.started, true);
        if first && matches!(self.inner, Inner::Negotiate(..)) && token.starts_with(NTLMSSP) {
            let ntlm = Ntlm::with_auth_identity(None, NtlmConfig::new(self.computer_name.clone()));
            self.inner = Inner::Ntlm(Box::new(ntlm), None);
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
                let names = with_provider!(self, (provider, _h) => provider.query_context_names()?);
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

/// A service principal and its key: an [`Acceptor`] accepts Kerberos tickets for it, issued by a real KDC. The
/// client is the account named by the first component of the ticket's client name.
#[derive(Clone)]
pub struct KerberosService {
    /// The service principal name without the realm, such as `ldap/dc.example.com`.
    pub(crate) principal: String,
    /// The principal's AES256-CTS-HMAC-SHA1-96 key.
    pub(crate) key: Vec<u8>,
    /// The replay cache of the authenticators, shared by every connection.
    pub(crate) authenticators: Arc<Mutex<sspi::kerberos::AuthenticatorsCache>>,
}

impl KerberosService {
    /// The service `principal` (without the realm, such as `ldap/dc.example.com`) and its AES256-CTS-HMAC-SHA1-96
    /// key, as [`KerberosService::aes256_key`] derives it.
    pub fn new(principal: impl Into<String>, key: Vec<u8>) -> Self {
        Self {
            principal: principal.into(),
            key,
            authenticators: Arc::default(),
        }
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
            .finish_non_exhaustive()
    }
}
