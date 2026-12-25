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
/// `MSSQLSvc/host`) for SQL Server.
///
/// Any user of the realm can get a ticket for it, and so can those of the realms that it trusts: see
/// [`LoginAuthenticator::with_kerberos`] for who is accepted.
#[derive(Clone)]
pub struct KerberosService {
    /// The name components, `["MSSQLSvc", "sql.example.com:1433"]`.
    components: Vec<String>,
    key: Arc<Vec<u8>>,
    /// The service's own realm, that of the accounts without a domain.
    realm: Option<String>,
    /// The short name of that realm's domain.
    netbios_domain: Option<String>,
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
    /// `spn` (`service/host`, without the realm) and the key its tickets are encrypted with. Name the service's realm
    /// with [`KerberosService::with_realm`].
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
    pub fn with_password(spn: &str, realm: &str, account: &str, password: &str) -> Result<Self, String> {
        let service = Self::with_salt(spn, &format!("{}{account}", realm.to_ascii_uppercase()), password)?;
        Ok(service.with_realm(realm))
    }

    /// The service's own realm. A Windows user without a domain is a Kerberos client of this realm only, and of none when
    /// it is not given.
    #[must_use]
    pub fn with_realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// The NetBIOS name of the service's own domain, which Windows users may have in place of the realm.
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
        let is = |other: &Option<String>, name: &str| other.as_deref().is_some_and(|o| o.eq_ignore_ascii_case(name));
        domain.eq_ignore_ascii_case(realm)
            || (is(&self.realm, realm) && (domain.is_empty() || is(&self.netbios_domain, domain)))
    }

    /// As [`KerberosService::with_password`], with the salt the KDC names in its ETYPE-INFO2 for AES256, for an
    /// account whose salt is not the usual one (the built-in administrator of a server promoted to domain
    /// controller keeps `COMPUTERNAMEaccount`). Name the service's realm with [`KerberosService::with_realm`].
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

/// Whether a Kerberos client may log in.
type KerberosPolicy = Arc<dyn Fn(&ClientIdentity) -> bool + Send + Sync>;

/// What every connection of a [`LoginAuthenticator`] shares.
#[derive(Default, Clone)]
struct Accounts {
    computer_name: String,
    sql_logins: Vec<User>,
    windows_users: Vec<User>,
    kerberos: Option<KerberosService>,
    /// Takes Kerberos clients that are none of `windows_users`.
    kerberos_policy: Option<KerberosPolicy>,
    /// `SEC_CHANNEL_BINDINGS` with the `tls-server-end-point` of the server certificate.
    channel_bindings: Option<Vec<u8>>,
    require_channel_binding: bool,
}

/// Decides on client logins like SQL Server: SQL Server authentication against [`with_sql_login`] entries, NTLM
/// (raw, or inside SPNEGO) against [`with_windows_user`] entries, Kerberos (raw, or inside SPNEGO when the client
/// prefers it) against the same entries with [`with_kerberos`]. [`Authenticator::identity`] then names the client.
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

    /// Accepts the Windows user `domain\name`, over NTLM with `password`, and over Kerberos when [`with_kerberos`] is
    /// set, whatever the password here. An empty `domain` matches any over NTLM, and only the service's own realm over
    /// Kerberos. An NTLM client may leave its domain out: it is then the user without a domain, or else the first one of
    /// that name.
    ///
    /// [`with_kerberos`]: LoginAuthenticator::with_kerberos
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

    /// Accepts Kerberos tickets for `service`, from the clients that are a [`with_windows_user`] entry, realm included.
    ///
    /// [`with_windows_user`]: LoginAuthenticator::with_windows_user
    #[must_use]
    pub fn with_kerberos(mut self, service: KerberosService) -> Self {
        self.accounts().kerberos = Some(service);
        self
    }

    /// Also accepts the Kerberos clients that `accepts` takes, besides the [`with_windows_user`] entries. Compare
    /// [`ClientIdentity::domain`] too, the realm: the user of the same name in another realm is someone else.
    ///
    /// [`with_windows_user`]: LoginAuthenticator::with_windows_user
    #[must_use]
    pub fn with_kerberos_policy(mut self, accepts: impl Fn(&ClientIdentity) -> bool + Send + Sync + 'static) -> Self {
        self.accounts().kerberos_policy = Some(Arc::new(accepts));
        self
    }

    /// Lets the client that proved to be `identity` in, if it may.
    fn admit(&mut self, identity: ClientIdentity, token: Vec<u8>) -> LoginDecision {
        // An NTLM client knew the password of the account. A ticket only tells who the client is.
        if identity.method == AuthMethod::Kerberos {
            let accounts = &self.accounts;
            let realm = identity.domain.as_deref().unwrap_or_default();
            let known = accounts.kerberos.as_ref().is_some_and(|service| {
                accounts
                    .windows_users
                    .iter()
                    .any(|user| service.is_client(user, &identity.name, realm))
            }) || accounts
                .kerberos_policy
                .as_ref()
                .is_some_and(|accepts| accepts(&identity));
            if !known {
                return LoginDecision::Reject(failure(18456, format!("Login failed for user '{}'.", identity.name)));
            }
        }
        self.identity = Some(identity);
        LoginDecision::AcceptWithToken(token)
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
            .find(|login| login.name.eq_ignore_ascii_case(username) && login.password == password);
        let Some(login) = known else {
            return LoginDecision::Reject(failure(18456, format!("Login failed for user '{username}'.")));
        };
        self.identity = Some(ClientIdentity {
            method: AuthMethod::SqlServer,
            name: login.name.clone(),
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
            Ok((None, token)) => LoginDecision::SspiContinue(token),
            Ok((Some(identity), token)) => self.admit(identity, token),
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

    /// One round of the exchange: who the client is once it is complete, and the token for the client.
    fn step(&mut self, token: &[u8]) -> sspi::Result<(Option<ClientIdentity>, Vec<u8>)> {
        let accounts = Arc::clone(&self.accounts);
        let context = match self.context.take() {
            Some(context) => context,
            None => Context::new(&accounts, token)?,
        };
        let context = self.context.insert(context);
        context.select_ntlm_user(&accounts, token)?;
        if accounts.require_channel_binding
            && ntlm_authenticate(token)?.is_some_and(|message| ntlm_authenticate_binding(message) != Some(true))
        {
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
            SecurityStatus::ContinueNeeded => Ok((None, output.buffer)),
            SecurityStatus::Ok => {
                if context.kerberos_client().is_none() {
                    // The proof of the password: SPNEGO may end without having checked it.
                    context.sspi.complete_auth_token(&mut [])?;
                }
                let identity = context.identity()?;
                self.context = None;
                Ok((Some(identity), output.buffer))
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
    /// NTLM, raw or inside SPNEGO: its AUTHENTICATE message picks the user the credentials handle names.
    ntlm: bool,
    /// The user that message picked.
    user: Option<User>,
}

impl User {
    /// Who the NTLM client that proved to be this user is, `domain` being the one it gave: named as the account is, since
    /// what depends on the identity must not depend on how the client writes it.
    fn ntlm_identity(&self, domain: Option<&str>) -> ClientIdentity {
        let (name, own) = if !self.domain.is_empty() {
            (self.name.as_str(), Some(self.domain.as_str()))
        } else {
            match self.name.rsplit_once('@') {
                Some((name, suffix)) if !name.is_empty() => (name, Some(suffix)),
                _ => (self.name.as_str(), None),
            }
        };
        ClientIdentity {
            method: AuthMethod::Ntlm,
            name: name.to_owned(),
            domain: own.or(domain).filter(|d| !d.is_empty()).map(str::to_owned),
        }
    }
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

/// The user that the names of an NTLM client mean. A name without a domain is one user only, whose password the client must
/// know: the one without a domain, or else the first of that name.
fn ntlm_user<'a>(users: &'a [User], name: &str, domain: &str) -> Option<&'a User> {
    let named = || users.iter().filter(|user| user.name.eq_ignore_ascii_case(name));
    named()
        .find(|user| user.domain.eq_ignore_ascii_case(domain))
        .or_else(|| named().find(|user| user.domain.is_empty() || domain.is_empty()))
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
                ntlm: true,
                user: None,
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
                ntlm: false,
                user: None,
            });
        }
        if prefers_kerberos(token)
            && let Some(service) = &accounts.kerberos
        {
            // SPNEGO with Kerberos only: `admit` decides on the client.
            let config = NegotiateConfig::new(
                Box::new(service.server_config(&computer_name)?),
                Some(String::from("kerberos,!ntlm")),
                computer_name,
            );
            return Ok(Self {
                sspi: SspiContext::Negotiate(Negotiate::new_server_authorizing_externally(config)?),
                credentials: None,
                ntlm: false,
                user: None,
            });
        }
        // SPNEGO with NTLM: sspi-rs matches the user name and the domain exactly, so a user is known both as `user`, unless
        // that name means another one, and as `DOMAIN\user`. Those without
        // a domain come first: the first identity is also in the credentials handle, whose domain counts for a client that
        // gives none.
        let users = &accounts.windows_users;
        let mut identities = Vec::new();
        for user in users {
            if ntlm_user(users, &user.name, "").is_some_and(|other| core::ptr::eq(other, user)) {
                identities.push(identity(&user.name, None, &user.password)?);
            }
        }
        for user in users.iter().filter(|user| !user.domain.is_empty()) {
            identities.push(identity(&user.name, Some(&user.domain), &user.password)?);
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
            ntlm: true,
            user: None,
        })
    }

    /// Before NTLM's AUTHENTICATE message, raw or inside SPNEGO: the credentials handle names the user it claims.
    fn select_ntlm_user(&mut self, accounts: &Accounts, token: &[u8]) -> sspi::Result<()> {
        if !self.ntlm {
            return Ok(());
        }
        let Some((name, domain)) = ntlm_authenticate(token)?.and_then(ntlm_authenticate_names) else {
            return Ok(());
        };
        let user = ntlm_user(&accounts.windows_users, &name, &domain)
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, format!("unknown user {domain}\\{name}")))?;
        let identity = identity(&name, Some(domain.as_str()).filter(|d| !d.is_empty()), &user.password)?;
        self.credentials = Some(CredentialsBuffers::AuthIdentity(identity.into()));
        self.user = Some(user.clone());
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
        let domain = match names.username.parts() {
            sspi::UsernameParts::UserPrincipalName(upn) => Some(upn.suffix()),
            sspi::UsernameParts::DownLevelLogonName(name) => name.netbios_domain(),
        };
        let user = self
            .user
            .as_ref()
            .ok_or_else(|| sspi::Error::new(sspi::ErrorKind::LogonDenied, "the client named no user"))?;
        Ok(user.ntlm_identity(domain))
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

/// The NTLM AUTHENTICATE message in `token` (raw, or inside SPNEGO), and what follows it. With two of them, it would not be
/// known which one the login is.
fn ntlm_authenticate(token: &[u8]) -> sspi::Result<Option<&[u8]>> {
    const AUTHENTICATE: &[u8] = b"NTLMSSP\0\x03\0\0\0";
    let mut found = token
        .windows(AUTHENTICATE.len())
        .enumerate()
        .filter(|(_, w)| *w == AUTHENTICATE);
    let start = found.next().map(|(start, _)| start);
    if found.next().is_some() {
        return Err(sspi::Error::new(
            sspi::ErrorKind::InvalidToken,
            "more than one NTLM AUTHENTICATE message",
        ));
    }
    Ok(start.and_then(|start| token.get(start..)))
}

/// Whether the NTLMv2 response of an NTLM AUTHENTICATE message carries a channel binding (a non-zero
/// `MsvAvChannelBindings`, [MS-NLMP] 2.2.2.1). `None` when it is malformed.
fn ntlm_authenticate_binding(message: &[u8]) -> Option<bool> {
    const MSV_AV_EOL: u16 = 0;
    const MSV_AV_CHANNEL_BINDINGS: u16 = 0x000A;
    /// NTProofStr, then the NTLMv2_CLIENT_CHALLENGE fields before its AV pairs ([MS-NLMP] 2.2.2.7).
    const AV_PAIRS_OFFSET: usize = 16 + 28;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What becomes of a client with a valid ticket, when `user` of `domain` is the only account.
    fn admits(service: &KerberosService, (domain, user): (&str, &str), name: &str, realm: &str) -> bool {
        let mut authenticator = LoginAuthenticator::new("PROXY")
            .with_windows_user(domain, user, "not used")
            .with_kerberos(service.clone());
        admitted(&mut authenticator, name, realm)
    }

    fn admitted(authenticator: &mut LoginAuthenticator, name: &str, realm: &str) -> bool {
        let client = ClientIdentity {
            method: AuthMethod::Kerberos,
            name: name.to_owned(),
            domain: Some(realm.to_owned()),
        };
        match authenticator.admit(client.clone(), Vec::new()) {
            LoginDecision::AcceptWithToken(_) => {
                assert_eq!(authenticator.identity(), Some(client));
                true
            }
            LoginDecision::Reject(message) => {
                assert_eq!(message.number, 18456);
                assert_eq!(authenticator.identity(), None);
                false
            }
            other => panic!("{other:?}"),
        }
    }

    fn service() -> KerberosService {
        KerberosService::with_key("MSSQLSvc/sql.example.com", vec![0; 32])
            .with_realm("example.com")
            .with_netbios_domain("CORP")
    }

    #[test]
    fn kerberos_clients_of_the_own_realm() {
        let service = service();
        for account in [
            ("", "alice"),
            ("", "ALICE"),
            ("", "alice@example.com"),
            ("", "corp\\alice"),
            ("", "\\alice"),
            ("corp", "alice"),
            ("Example.com", "alice"),
        ] {
            assert!(admits(&service, account, "alice", "EXAMPLE.COM"), "{account:?}");
        }
        for account in [
            ("", "bob"),
            ("", ""),
            ("EXAMPLE", "alice"),
            ("OTHER.COM", "alice"),
            ("", "alice@other.com"),
        ] {
            assert!(!admits(&service, account, "alice", "EXAMPLE.COM"), "{account:?}");
        }
        assert!(!admits(&service, ("", ""), "", "EXAMPLE.COM"));
        assert!(!admits(&service, ("", "alice"), "alice", ""));
    }

    /// The user of the same name in a trusted realm is someone else.
    #[test]
    fn kerberos_clients_of_another_realm() {
        let without_realm =
            KerberosService::with_key("MSSQLSvc/sql.example.com", vec![0; 32]).with_netbios_domain("CORP");
        for service in [service(), without_realm] {
            for account in [
                ("", "alice"),
                ("CORP", "alice"),
                ("EXAMPLE.COM", "alice"),
                ("", "alice@example.com"),
            ] {
                assert!(!admits(&service, account, "alice", "OTHER.COM"), "{account:?}");
                // Names that look like the account with its realm.
                assert!(
                    !admits(&service, account, "alice@EXAMPLE.COM", "OTHER.COM"),
                    "{account:?}"
                );
                assert!(!admits(&service, account, "CORP\\alice", "OTHER.COM"), "{account:?}");
            }
            assert!(admits(&service, ("other.com", "alice"), "alice", "OTHER.COM"));
        }
    }

    #[test]
    fn a_policy_takes_other_kerberos_clients() {
        let mut authenticator = LoginAuthenticator::new("PROXY")
            .with_kerberos(service())
            .with_kerberos_policy(|client| client.domain.as_deref() == Some("OTHER.COM"));
        assert!(admitted(&mut authenticator, "bob", "OTHER.COM"));
        let mut authenticator = authenticator.clone();
        assert!(!admitted(&mut authenticator, "bob", "EXAMPLE.COM"));
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
        let header = match (high, low) {
            (0, 0..=0x7F) => vec![tag, low],
            (0, _) => vec![tag, 0x81, low],
            _ => vec![tag, 0x82, high, low],
        };
        [header.as_slice(), content].concat()
    }

    /// The list of mechanisms of a client that only knows NTLM.
    fn mechanisms() -> Vec<u8> {
        der(
            0x30,
            &[0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A],
        )
    }

    /// An SPNEGO `NegTokenInit` (RFC 4178 4.2.1).
    fn neg_token_init(token: &[u8]) -> Vec<u8> {
        let init = [der(0xA0, &mechanisms()), der(0xA2, &der(0x04, token))].concat();
        der(0x60, &[SPNEGO, &der(0xA0, &der(0x30, &init))].concat())
    }

    /// An SPNEGO `NegTokenResp` (RFC 4178 4.2.2), whose state is any DER value.
    fn neg_token_resp(state: &[u8], token: &[u8], mic: Option<&[u8]>) -> Vec<u8> {
        let mut resp = [der(0xA0, state), der(0xA2, &der(0x04, token))].concat();
        if let Some(mic) = mic {
            resp.extend(der(0xA3, &der(0x04, mic)));
        }
        der(0xA1, &der(0x30, &resp))
    }

    fn ntlm_step(client: &mut Ntlm, credentials: &mut Option<sspi::AuthIdentityBuffers>, token: Vec<u8>) -> Vec<u8> {
        let mut input = [SecurityBuffer::new(token, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = client
            .initialize_security_context()
            .with_credentials_handle(credentials)
            .with_context_requirements(sspi::ClientRequestFlags::ALLOCATE_MEMORY | sspi::ClientRequestFlags::INTEGRITY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = client
            .initialize_security_context_impl(&mut builder)
            .unwrap()
            .resolve_to_result()
            .unwrap()
            .status;
        if matches!(
            status,
            SecurityStatus::CompleteNeeded | SecurityStatus::CompleteAndContinue
        ) {
            client.complete_auth_token(&mut output).unwrap();
        }
        let [output] = output;
        output.buffer
    }

    /// Logs in over SPNEGO, with an NTLM client whose last message `wrap` puts in a token.
    fn spnego_login(
        authenticator: &mut LoginAuthenticator,
        (user, password): (&str, &str),
        wrap: impl Fn(&mut Ntlm, &[u8]) -> Vec<u8>,
    ) -> LoginDecision {
        let mut client = Ntlm::with_auth_identity(None, NtlmConfig::new(String::from("CLIENT")));
        let user = identity(user, None, password).unwrap();
        let mut credentials = client
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&user)
            .execute(&mut client)
            .unwrap()
            .credentials_handle;
        let negotiate = ntlm_step(&mut client, &mut credentials, Vec::new());
        let LoginDecision::SspiContinue(answer) = authenticator.sspi(&neg_token_init(&negotiate)) else {
            panic!("no challenge");
        };
        let challenge = answer.windows(8).position(|w| w == b"NTLMSSP\0").unwrap();
        let authenticate = ntlm_step(&mut client, &mut credentials, answer[challenge..].to_vec());
        let token = wrap(&mut client, &authenticate);
        authenticator.sspi(&token)
    }

    fn mech_list_mic(client: &mut Ntlm) -> Vec<u8> {
        let (mut list, mut mic) = (mechanisms(), vec![0; 16]);
        let mut message = [
            sspi::SecurityBufferRef::data_buf(&mut list),
            sspi::SecurityBufferRef::token_buf(&mut mic),
        ];
        client.make_signature(0, &mut message, 0).unwrap();
        mic
    }

    const ACCEPT_COMPLETED: &[u8] = &[0x0A, 0x01, 0x00];

    /// Whatever its name, a client has to prove its password, also when it leaves out what SPNEGO adds.
    #[test]
    fn no_name_replaces_the_password() {
        for name in ["/GUEST", "/guest", "guest", "alice"] {
            for password in ["wrong", "", "Alice-Passw0rd"] {
                let mut authenticator =
                    LoginAuthenticator::new("PROXY").with_windows_user("EXAMPLE", "alice", "Alice-Passw0rd");
                let decision = spnego_login(&mut authenticator, (name, password), |_, token| {
                    neg_token_resp(ACCEPT_COMPLETED, token, None)
                });
                assert!(
                    matches!(decision, LoginDecision::Reject(_)),
                    "{name} {password}: {decision:?}"
                );
                assert_eq!(authenticator.identity(), None);
            }
        }
    }

    /// The channel binding that counts is that of the message that logs in, not of another one in the same token.
    #[test]
    fn a_required_channel_binding_is_that_of_the_login() {
        let mut decoy = b"NTLMSSP\0\x03\0\0\0".to_vec();
        decoy.extend([0; 8]);
        decoy.extend([68, 0, 68, 0, 64, 0, 0, 0]);
        decoy.extend([0; 8]);
        decoy.extend([10, 0, 10, 0, 132, 0, 0, 0]);
        decoy.extend([0; 20 + 44]);
        decoy.extend([0x0A, 0, 16, 0]);
        decoy.extend([1; 16]);
        decoy.extend([0; 4]);
        decoy.extend(b"a\0l\0i\0c\0e\0");
        let states = [
            (ACCEPT_COMPLETED.to_vec(), false, true),
            (ACCEPT_COMPLETED.to_vec(), true, false),
            (der(0x04, &decoy), true, false),
        ];
        for (state, require, accepted) in states {
            let mut authenticator = LoginAuthenticator::new("PROXY")
                .with_windows_user("EXAMPLE", "alice", "Alice-Passw0rd")
                .with_channel_binding(b"certificate", require);
            let decision = spnego_login(&mut authenticator, ("alice", "Alice-Passw0rd"), |client, token| {
                let mic = mech_list_mic(client);
                neg_token_resp(&state, token, Some(&mic))
            });
            assert_eq!(
                matches!(decision, LoginDecision::AcceptWithToken(_)),
                accepted,
                "{decision:?}"
            );
        }
    }
}
