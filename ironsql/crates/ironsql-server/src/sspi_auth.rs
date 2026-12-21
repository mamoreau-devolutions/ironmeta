//! Authentication of clients as SQL Server does it, with sspi-rs for Windows logins: SQL Server logins checked
//! against a list, NTLM (raw or inside SPNEGO) against a list of Windows users, and Kerberos (raw or inside SPNEGO)
//! for a service principal whose key the server holds. The verified identity is kept, for a proxy that maps it to
//! other credentials.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use ironsql_pdu::token::ServerMessage;
use sspi::credssp::SspiContext;
use sspi::kerberos::{AuthenticatorsCache, ClientPrincipal, ServerProperties};
use sspi::ntlm::NtlmConfig;
use sspi::{
    AuthIdentity, BufferType, CredentialUse, CredentialsBuffers, DataRepresentation, KdcResolution, Kerberos,
    KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig, Ntlm, SecurityBuffer, SecurityStatus,
    ServerRequestFlags, Sspi as _, SspiImpl as _, Username,
};

use crate::acceptor::{AuthMethod, Authenticator, ClientIdentity, LoginCredentials, LoginDecision, LoginRequest};

/// The largest clock difference a Kerberos authenticator may show.
const MAX_TIME_SKEW: Duration = Duration::from_secs(300);

/// A Kerberos service principal and its long-term key, as a keytab entry holds them: `MSSQLSvc/host:port` (or
/// `MSSQLSvc/host`) for SQL Server. Any client with a valid ticket for it is accepted.
#[derive(Clone)]
pub struct KerberosService {
    /// The name components, `["MSSQLSvc", "sql.example.com:1433"]`.
    components: Vec<String>,
    key: Arc<Vec<u8>>,
    /// The replay cache, shared by every connection.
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
    /// `spn` (`service/host`, without the realm) and the key its tickets are encrypted with.
    pub fn with_key(spn: &str, key: Vec<u8>) -> Self {
        Self {
            components: spn.split('/').map(str::to_owned).collect(),
            key: Arc::new(key),
            cache: Arc::default(),
        }
    }

    /// `spn` registered on the account `account` of `realm`, with its AES256-CTS-HMAC-SHA1-96 key derived from
    /// `password` (salt: the realm in upper case, then the account name). The account must allow AES256 tickets.
    pub fn with_password(spn: &str, realm: &str, account: &str, password: &str) -> Result<Self, String> {
        Self::with_salt(spn, &format!("{}{account}", realm.to_ascii_uppercase()), password)
    }

    /// As [`KerberosService::with_password`], with the salt the KDC names in its ETYPE-INFO2 for AES256, for an
    /// account whose salt is not the usual one (the built-in administrator of a server promoted to domain
    /// controller keeps `COMPUTERNAMEaccount`).
    pub fn with_salt(spn: &str, salt: &str, password: &str) -> Result<Self, String> {
        use picky_krb::crypto::aes::{AesSize, derive_key_from_password};
        let key = derive_key_from_password(password, salt, &AesSize::Aes256)
            .map_err(|e| format!("Kerberos key derivation: {e:?}"))?;
        Ok(Self::with_key(spn, key))
    }

    fn server_config(&self, computer_name: &str) -> sspi::Result<KerberosServerConfig> {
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

#[derive(Clone)]
struct User {
    name: String,
    /// Empty for SQL Server logins, and for Windows users that match any domain.
    domain: String,
    password: String,
}

/// What every connection of a [`LoginAuthenticator`] shares.
#[derive(Default, Clone)]
struct Accounts {
    computer_name: String,
    sql_logins: Vec<User>,
    windows_users: Vec<User>,
    kerberos: Option<KerberosService>,
    /// `SEC_CHANNEL_BINDINGS` with the `tls-server-end-point` of the server certificate.
    channel_bindings: Option<Vec<u8>>,
    require_channel_binding: bool,
}

/// Decides on client logins like SQL Server: SQL Server authentication against [`with_sql_login`] entries, NTLM
/// (raw, or inside SPNEGO) against [`with_windows_user`] entries, Kerberos (raw, or inside SPNEGO when the client
/// prefers it) with [`with_kerberos`]. [`Authenticator::identity`] then names the client.
///
/// One per connection: a clone starts a new exchange with the same accounts.
///
/// [`with_sql_login`]: LoginAuthenticator::with_sql_login
/// [`with_windows_user`]: LoginAuthenticator::with_windows_user
/// [`with_kerberos`]: LoginAuthenticator::with_kerberos
pub struct LoginAuthenticator {
    accounts: Arc<Accounts>,
    context: Option<Context>,
    identity: Option<ClientIdentity>,
}

impl Clone for LoginAuthenticator {
    fn clone(&self) -> Self {
        Self {
            accounts: Arc::clone(&self.accounts),
            context: None,
            identity: None,
        }
    }
}

impl fmt::Debug for LoginAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginAuthenticator")
            .field("sql_logins", &self.accounts.sql_logins.len())
            .field("windows_users", &self.accounts.windows_users.len())
            .field("kerberos", &self.accounts.kerberos)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl LoginAuthenticator {
    /// No accounts yet; `computer_name` is the NetBIOS name NTLM challenges carry.
    pub fn new(computer_name: impl Into<String>) -> Self {
        Self {
            accounts: Arc::new(Accounts {
                computer_name: computer_name.into(),
                ..Accounts::default()
            }),
            context: None,
            identity: None,
        }
    }

    fn accounts(&mut self) -> &mut Accounts {
        Arc::make_mut(&mut self.accounts)
    }

    /// Accepts the SQL Server login `name` (case-insensitive, as SQL Server compares by default) with `password`.
    #[must_use]
    pub fn with_sql_login(mut self, name: impl Into<String>, password: impl Into<String>) -> Self {
        self.accounts().sql_logins.push(User {
            name: name.into(),
            domain: String::new(),
            password: password.into(),
        });
        self
    }

    /// Accepts the Windows user `domain\name` with `password` over NTLM; an empty `domain` matches any.
    #[must_use]
    pub fn with_windows_user(
        mut self,
        domain: impl Into<String>,
        name: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.accounts().windows_users.push(User {
            name: name.into(),
            domain: domain.into(),
            password: password.into(),
        });
        self
    }

    /// Accepts Kerberos tickets for `service`.
    #[must_use]
    pub fn with_kerberos(mut self, service: KerberosService) -> Self {
        self.accounts().kerberos = Some(service);
        self
    }

    /// Checks Windows logins against the TLS channel (Extended Protection): a client that binds its login to a
    /// TLS channel (`tls-server-end-point`, RFC 5929, as ironsql clients and Windows clients over TDS 8.0 do) must
    /// have bound it to this server's certificate, `certificate_der` (the leaf the TLS configuration presents).
    /// A login relayed from another TLS channel is refused, NTLM (`MsvAvChannelBindings`) and Kerberos (the
    /// authenticator checksum's binding, which sspi-rs checks) alike. With `require`, an NTLM login without a
    /// channel binding is refused too, as SQL Server's `Required` setting does; a Kerberos login without one
    /// passes (its authenticator is encrypted, and a ticket only opens the service it names). Clients that bind
    /// TDS 7.x logins with `tls-unique` (Windows clients) are refused: use this with TDS 8.0 clients and ironsql
    /// clients.
    #[must_use]
    pub fn with_channel_binding(mut self, certificate_der: &[u8], require: bool) -> Self {
        let hash = ironsql_tls::certificate_hash(certificate_der);
        let accounts = self.accounts();
        accounts.channel_bindings = Some(sec_channel_bindings(b"tls-server-end-point:", &hash));
        accounts.require_channel_binding = require;
        self
    }

    fn sql_login(&mut self, username: &str, password: &str) -> LoginDecision {
        let known = self
            .accounts
            .sql_logins
            .iter()
            .any(|login| login.name.eq_ignore_ascii_case(username) && login.password == password);
        if !known {
            return LoginDecision::Reject(failure(18456, format!("Login failed for user '{username}'.")));
        }
        self.identity = Some(ClientIdentity {
            method: AuthMethod::SqlServer,
            name: username.to_owned(),
            domain: None,
        });
        LoginDecision::Accept
    }

    fn sspi(&mut self, token: &[u8]) -> LoginDecision {
        // sspi-rs panics on some malformed tokens: fail the login instead of the server.
        let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.step(token))).unwrap_or_else(|_| {
            Err(sspi::Error::new(
                sspi::ErrorKind::InvalidToken,
                "the security package panicked on this token",
            ))
        });
        match step {
            Ok((false, token)) => LoginDecision::SspiContinue(token),
            Ok((true, token)) => LoginDecision::AcceptWithToken(token),
            Err(error) => {
                tracing::debug!(%error, "Windows authentication failed");
                self.context = None;
                LoginDecision::Reject(failure(
                    18452,
                    String::from(
                        "Login failed. The login is from an untrusted domain and cannot be used with Integrated \
                         authentication.",
                    ),
                ))
            }
        }
    }

    /// One round of the exchange: whether it is complete, and the token for the client.
    fn step(&mut self, token: &[u8]) -> sspi::Result<(bool, Vec<u8>)> {
        let accounts = Arc::clone(&self.accounts);
        let context = match self.context.take() {
            Some(context) => context,
            None => Context::new(&accounts, token)?,
        };
        let context = self.context.insert(context);
        context.select_ntlm_user(&accounts, token)?;
        if accounts.require_channel_binding && ntlm_authenticate_binding(token) == Some(false) {
            return Err(sspi::Error::new(
                sspi::ErrorKind::BadBindings,
                "the NTLM login has no channel binding, which is required",
            ));
        }
        let mut input = vec![SecurityBuffer::new(token.to_vec(), BufferType::Token)];
        if let Some(bindings) = &accounts.channel_bindings {
            input.push(SecurityBuffer::new(bindings.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let builder = context
                .sspi
                .accept_security_context()
                .with_credentials_handle(&mut context.credentials)
                .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            context
                .sspi
                .accept_security_context_impl(builder)?
                .resolve_to_result()?
                .status
        };
        let status = match status {
            SecurityStatus::CompleteAndContinue => {
                context.sspi.complete_auth_token(&mut output)?;
                SecurityStatus::ContinueNeeded
            }
            SecurityStatus::CompleteNeeded => context.sspi.complete_auth_token(&mut output)?,
            status => status,
        };
        let [output] = output;
        match status {
            SecurityStatus::ContinueNeeded => Ok((false, output.buffer)),
            SecurityStatus::Ok => {
                self.identity = Some(context.identity()?);
                self.context = None;
                Ok((true, output.buffer))
            }
            other => Err(sspi::Error::new(
                sspi::ErrorKind::InternalError,
                format!("unexpected security status {other:?}"),
            )),
        }
    }
}

impl Authenticator for LoginAuthenticator {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision {
        self.identity = None;
        match &request.credentials {
            LoginCredentials::SqlServer { username, password } => self.sql_login(username, password),
            LoginCredentials::Sspi(token) => self.sspi(token),
            LoginCredentials::AccessToken(_) => LoginDecision::Reject(failure(
                18456,
                String::from("Login failed: access tokens are not accepted."),
            )),
        }
    }

    fn identity(&self) -> Option<ClientIdentity> {
        self.identity.clone()
    }
}

fn failure(number: i32, message: String) -> ServerMessage {
    ServerMessage {
        number,
        state: 1,
        class: 14,
        message,
        server: String::new(),
        procedure: String::new(),
        line: 1,
    }
}

/// The security context of one exchange.
struct Context {
    sspi: SspiContext,
    credentials: Option<CredentialsBuffers>,
    /// Raw NTLM: its AUTHENTICATE message picks the user the credentials handle names.
    raw_ntlm: bool,
}

/// The GSS-API object identifier of SPNEGO (RFC 4178), after the `0x60` application tag.
const SPNEGO: &[u8] = &[0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];

fn identity(user: &str, domain: Option<&str>, password: &str) -> sspi::Result<AuthIdentity> {
    Ok(AuthIdentity {
        username: Username::new(user, domain)
            .map_err(|e| sspi::Error::new(sspi::ErrorKind::InvalidParameter, e.to_string()))?,
        password: password.to_owned().into(),
    })
}

fn no_kerberos() -> sspi::Error {
    sspi::Error::new(
        sspi::ErrorKind::UnknownCredentials,
        "Kerberos is not accepted: no service key",
    )
}

impl Context {
    /// The context the client's first token asks for.
    fn new(accounts: &Accounts, token: &[u8]) -> sspi::Result<Self> {
        let computer_name = accounts.computer_name.clone();
        if token.starts_with(b"NTLMSSP\0") {
            return Ok(Self {
                sspi: SspiContext::Ntlm(Ntlm::with_auth_identity(None, NtlmConfig::new(computer_name))),
                credentials: None,
                raw_ntlm: true,
            });
        }
        let spnego = token.first() == Some(&0x60) && token.windows(SPNEGO.len()).take(8).any(|w| w == SPNEGO);
        if !spnego {
            // A GSS-API Kerberos token.
            let service = accounts.kerberos.as_ref().ok_or_else(no_kerberos)?;
            let config = service.server_config(&computer_name)?;
            let kerberos = Kerberos::new_server_from_config(config.kerberos_config, config.server_properties)?;
            return Ok(Self {
                sspi: SspiContext::Kerberos(kerberos),
                credentials: None,
                raw_ntlm: false,
            });
        }
        if prefers_kerberos(token)
            && let Some(service) = &accounts.kerberos
        {
            // SPNEGO with Kerberos only: any principal with a ticket for the service is accepted.
            let config = NegotiateConfig::new(
                Box::new(service.server_config(&computer_name)?),
                Some(String::from("kerberos,!ntlm")),
                computer_name,
            );
            return Ok(Self {
                sspi: SspiContext::Negotiate(Negotiate::new_server_authorizing_externally(config)?),
                credentials: None,
                raw_ntlm: false,
            });
        }
        // SPNEGO with NTLM: sspi-rs matches the user name and the domain exactly, so each user is known both as
        // `DOMAIN\user` and as `user`.
        let mut identities = Vec::new();
        for user in &accounts.windows_users {
            for domain in [Some(user.domain.as_str()).filter(|d| !d.is_empty()), None] {
                identities.push(identity(&user.name, domain, &user.password)?);
            }
        }
        if identities.is_empty() {
            return Err(sspi::Error::new(
                sspi::ErrorKind::UnknownCredentials,
                "NTLM is not accepted: no Windows users",
            ));
        }
        let config = NegotiateConfig::new(
            Box::new(NtlmConfig::new(computer_name.clone())),
            Some(String::from("ntlm,!kerberos")),
            computer_name,
        );
        let mut sspi = SspiContext::Negotiate(Negotiate::new_server(config, identities.clone())?);
        let auth_data = sspi::Credentials::AuthIdentity(identities.swap_remove(0));
        let credentials = sspi
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .with_auth_data(&auth_data)
            .execute(&mut sspi)?
            .credentials_handle;
        Ok(Self {
            sspi,
            credentials,
            raw_ntlm: false,
        })
    }

    /// Before raw NTLM's AUTHENTICATE message: the credentials handle names the user it claims.
    fn select_ntlm_user(&mut self, accounts: &Accounts, token: &[u8]) -> sspi::Result<()> {
        if !self.raw_ntlm {
            return Ok(());
        }
        let Some((name, domain)) = ntlm_authenticate_names(token) else {
            return Ok(());
        };
        let user = accounts
            .windows_users
            .iter()
            .find(|u| {
                u.name.eq_ignore_ascii_case(&name) && (u.domain.is_empty() || u.domain.eq_ignore_ascii_case(&domain))
            })
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, format!("unknown user {domain}\\{name}")))?;
        let identity = identity(&name, Some(domain.as_str()).filter(|d| !d.is_empty()), &user.password)?;
        self.credentials = self
            .sspi
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut self.sspi)?
            .credentials_handle;
        Ok(())
    }

    fn kerberos_client(&self) -> Option<&ClientPrincipal> {
        match &self.sspi {
            SspiContext::Kerberos(kerberos) => kerberos.client_principal(),
            SspiContext::Negotiate(negotiate) => negotiate.client_principal(),
            _ => None,
        }
    }

    /// The client, once the exchange completed.
    fn identity(&mut self) -> sspi::Result<ClientIdentity> {
        if let Some(principal) = self.kerberos_client() {
            return Ok(ClientIdentity {
                method: AuthMethod::Kerberos,
                name: principal.components().join("/"),
                domain: Some(principal.realm().to_owned()),
            });
        }
        let names = self.sspi.query_context_names()?;
        // `DOMAIN\user` or `user@suffix`, as the client gave it.
        let (name, domain) = match names.username.parts() {
            sspi::UsernameParts::UserPrincipalName(upn) => (upn.account_name(), Some(upn.suffix())),
            sspi::UsernameParts::DownLevelLogonName(name) => (name.account_name(), name.netbios_domain()),
        };
        Ok(ClientIdentity {
            method: AuthMethod::Ntlm,
            name: name.to_owned(),
            domain: domain.filter(|d| !d.is_empty()).map(str::to_owned),
        })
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

/// The user and domain names of an NTLM AUTHENTICATE message ([MS-NLMP] 2.2.1.3), if `token` is one.
/// `SEC_CHANNEL_BINDINGS` with no addresses and `prefix` + `hash` as application data.
fn sec_channel_bindings(prefix: &[u8], hash: &[u8]) -> Vec<u8> {
    const HEADER_SIZE: u32 = 32;
    let app_data_len = u32::try_from(prefix.len() + hash.len()).unwrap_or(0);
    let mut out = vec![0u8; 24];
    out.extend_from_slice(&app_data_len.to_le_bytes());
    out.extend_from_slice(&HEADER_SIZE.to_le_bytes());
    out.extend_from_slice(prefix);
    out.extend_from_slice(hash);
    out
}

/// For a token holding an NTLM AUTHENTICATE message (raw, or inside SPNEGO): whether its NTLMv2 response carries a
/// channel binding (a non-zero `MsvAvChannelBindings`, [MS-NLMP] 2.2.2.1). `None` for other tokens.
fn ntlm_authenticate_binding(token: &[u8]) -> Option<bool> {
    const AUTHENTICATE: &[u8] = b"NTLMSSP\0\x03\0\0\0";
    const MSV_AV_EOL: u16 = 0;
    const MSV_AV_CHANNEL_BINDINGS: u16 = 0x000A;
    /// NTProofStr, then the NTLMv2_CLIENT_CHALLENGE fields before its AV pairs ([MS-NLMP] 2.2.2.7).
    const AV_PAIRS_OFFSET: usize = 16 + 28;
    let start = token.windows(AUTHENTICATE.len()).position(|w| w == AUTHENTICATE)?;
    let message = &token[start..];
    let u16_at = |b: &[u8], i: usize| -> Option<u16> { Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?)) };
    // NtChallengeResponseFields: length, maximum length, offset.
    let len = usize::from(u16_at(message, 20)?);
    let offset = usize::try_from(u32::from_le_bytes(message.get(24..28)?.try_into().ok()?)).ok()?;
    let response = message.get(offset..offset.checked_add(len)?)?;
    let mut pairs = response.get(AV_PAIRS_OFFSET..)?;
    loop {
        let (id, len) = (u16_at(pairs, 0)?, usize::from(u16_at(pairs, 2)?));
        let value = pairs.get(4..4 + len)?;
        match id {
            MSV_AV_EOL => return Some(false),
            MSV_AV_CHANNEL_BINDINGS => return Some(value.iter().any(|b| *b != 0)),
            _ => pairs = &pairs[4 + len..],
        }
    }
}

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
