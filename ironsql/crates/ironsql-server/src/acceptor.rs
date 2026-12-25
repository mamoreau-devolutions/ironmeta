//! Sans-I/O server side of the connection sequence ([MS-TDS] 3.3.5): PRELOGIN, encryption, LOGIN7, federated
//! authentication and SSPI rounds, and the login response.

use std::collections::VecDeque;
use std::fmt;

use ironsql_core::{Decode as _, ReadCursor, WriteBuf, decode_exact, encode_vec};
use ironsql_pdu::TdsVersion;
use ironsql_pdu::login7::{FeatureExt, Login7, feature_id};
use ironsql_pdu::packet::PacketType;
use ironsql_pdu::prelogin::{Encryption, PreLogin, PreloginVersion};
use ironsql_pdu::session_recovery::SessionRecoveryFeature;
use ironsql_pdu::string::decode_utf16;
use ironsql_pdu::token::{
    Done, DoneStatus, EnvChange, FeatureAck, FedAuthInfo, LoginAck, RoutingInfo, ServerMessage, SessionStateEntry,
    encode_feature_ext_ack, encode_sspi, encode_state_set,
};
use ironsql_pdu::types::Collation;

use crate::{Error, Result};

/// Encryption offered by the server in PRELOGIN (TDS 7.x). TDS 8.0 strict connections are recognized by their
/// first byte (a TLS handshake instead of PRELOGIN) and are always encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerEncryption {
    /// No TLS (`ENCRYPT_NOT_SUP`).
    NotSupported,
    /// TLS available: login-only or full encryption, as the client asks (`ENCRYPT_OFF`).
    #[default]
    Off,
    /// Full encryption required (`ENCRYPT_REQ`).
    Required,
}

/// Encryption in effect for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedEncryption {
    None,
    LoginOnly,
    Full,
    Strict,
}

impl NegotiatedEncryption {
    /// `true` when requests and responses are encrypted, not just LOGIN7.
    pub fn covers_session(self) -> bool {
        matches!(self, Self::Strict | Self::Full)
    }
}

/// Server identity and login settings.
#[derive(Debug, Clone)]
pub struct AcceptorConfig {
    pub encryption: ServerEncryption,
    /// Server name in ERROR and INFO tokens.
    pub server_name: String,
    /// Product name and version in PRELOGIN and LOGINACK.
    pub prog_name: String,
    pub version: PreloginVersion,
    /// Largest packet size granted to clients. An encrypted connection gets 16,383 at most (16,368 with MARS), so that
    /// each packet fits in a TLS record ([`ironsql_pdu::packet::max_packet_size`]).
    pub max_packet_size: u32,
    /// Accept MARS when the client asks for it. Off by default. The Tokio [`Server`](crate::Server) then serves
    /// each [MC-SMP] session the client opens as a connection of its own, sharing the login, the session id and
    /// the transaction.
    pub mars: bool,
    /// `FEDAUTHREQUIRED` answered in PRELOGIN.
    pub fed_auth_required: bool,
    /// Federated authentication settings sent in FEDAUTHINFO, for clients that ask the server for them. Without an
    /// `sts_url`, the default, their logins are refused.
    pub fed_auth_info: FedAuthInfo,
    pub collation: Collation,
    /// Database used when the login names none.
    pub default_database: String,
    /// Language of the session when the login names none.
    pub default_language: String,
    /// Acknowledge the SESSIONRECOVERY feature, and accept recovery logins.
    pub session_recovery: bool,
    /// The session state sent to clients that ask for session recovery.
    pub initial_session_state: Vec<SessionStateEntry>,
    /// The features acknowledged to clients that ask for them, and with what data: a proxy gives what the server
    /// behind it acknowledged. `None` acknowledges all those this crate knows. Session recovery and federated
    /// authentication are not concerned.
    pub feature_acks: Option<Vec<FeatureAck>>,
}

impl Default for AcceptorConfig {
    fn default() -> Self {
        Self {
            encryption: ServerEncryption::Off,
            server_name: String::from("ironsql"),
            prog_name: String::from("Microsoft SQL Server"),
            version: PreloginVersion {
                major: 16,
                minor: 0,
                build: 1000,
                sub_build: 0,
            },
            max_packet_size: 32_767,
            mars: false,
            fed_auth_required: false,
            fed_auth_info: FedAuthInfo::default(),
            collation: Collation::default(),
            default_database: String::from("master"),
            default_language: String::from("us_english"),
            session_recovery: true,
            initial_session_state: vec![SessionStateEntry { id: 0, value: vec![0] }],
            feature_acks: None,
        }
    }
}

/// A message received from, or to send to, the client.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub ty: PacketType,
    pub payload: Vec<u8>,
}

/// Without the payload: that of LOGIN7 has credentials.
impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("ty", &self.ty)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// What a client proves its identity with.
#[derive(Clone, PartialEq, Eq)]
pub enum LoginCredentials {
    /// SQL Server authentication.
    SqlServer { username: String, password: String },
    /// A Microsoft Entra ID access token, sent in LOGIN7 or after FEDAUTHINFO.
    AccessToken(String),
    /// An SSPI token (the first one in LOGIN7, then from SSPI messages).
    Sspi(Vec<u8>),
}

impl fmt::Debug for LoginCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SqlServer { username, .. } => f
                .debug_struct("SqlServer")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::AccessToken(_) => f.write_str("AccessToken(<redacted>)"),
            Self::Sspi(token) => f.debug_tuple("Sspi").field(&token.len()).finish(),
        }
    }
}

/// A login to decide on: answer with [`ServerAcceptor::decide`].
#[derive(Debug, Clone)]
pub struct LoginRequest {
    pub login: Box<Login7>,
    pub credentials: LoginCredentials,
}

/// Decides on the logins of one connection, keeping state between the rounds of an SSPI exchange (answer
/// [`LoginDecision::SspiContinue`] until done). See [`Handler::authenticator`](crate::Handler::authenticator).
pub trait Authenticator {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision;

    /// Who the client proved to be, once a login was accepted: for a proxy that maps it to the credentials it logs
    /// in to the real server with. `None` when the authenticator does not say.
    fn identity(&self) -> Option<ClientIdentity> {
        None
    }
}

/// A client identity an [`Authenticator`] verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub method: AuthMethod,
    /// The login name (SQL Server authentication), or the account name (Windows authentication). `LoginAuthenticator`
    /// names a login and an NTLM client as its own list does, and a Kerberos client as its ticket does, whose case may be
    /// that the client chose: compare without it.
    pub name: String,
    /// The domain of the account, or the Kerberos realm; `None` for SQL Server authentication. For an NTLM account without a
    /// domain, it is what the client gave, if anything, which proves nothing.
    pub domain: Option<String>,
}

/// How a client proved its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    SqlServer,
    Ntlm,
    Kerberos,
}

impl<F: FnMut(&LoginRequest) -> LoginDecision> Authenticator for F {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision {
        self(request)
    }
}

/// The answer to a [`LoginRequest`].
#[derive(Clone, PartialEq, Eq)]
pub enum LoginDecision {
    Accept,
    /// Reject the login with this error (usually 18456, class 14), then close the connection.
    Reject(ServerMessage),
    /// Accept, but send the client to another server ([MS-TDS] 2.2.7.9 routing).
    Route(RoutingInfo),
    /// Continue SSPI authentication with this server token.
    SspiContinue(Vec<u8>),
    /// Accept, sending this last SSPI token (a Kerberos AP-REP, the end of SPNEGO) with the login response.
    AcceptWithToken(Vec<u8>),
}

/// With the sizes of the tokens only.
impl fmt::Debug for LoginDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => f.write_str("Accept"),
            Self::Reject(message) => f.debug_tuple("Reject").field(message).finish(),
            Self::Route(routing) => f.debug_tuple("Route").field(routing).finish(),
            Self::SspiContinue(token) => write!(f, "SspiContinue({} bytes)", token.len()),
            Self::AcceptWithToken(token) => write!(f, "AcceptWithToken({} bytes)", token.len()),
        }
    }
}

/// A completed login.
#[derive(Debug, Clone)]
pub struct LoginInfo {
    pub login: Box<Login7>,
    pub credentials: LoginCredentials,
    pub encryption: NegotiatedEncryption,
    pub packet_size: u32,
    pub database: String,
    pub language: String,
    pub tds_version: TdsVersion,
    pub mars: bool,
    /// Session recovery was negotiated: the server tracks and reports session state.
    pub session_recovery: bool,
    /// Column encryption (Always Encrypted) was negotiated: result sets carry a key table.
    pub column_encryption: bool,
    /// The session this login recovers, sent by the client (initial state, then the state to restore).
    pub recovered: Option<Box<SessionRecoveryFeature>>,
}

/// What the driver does next.
#[derive(Debug)]
pub enum Step {
    /// Read one whole message and pass it to the next [`ServerAcceptor::step`].
    Receive,
    /// Write a message.
    Send(Message),
    /// Run the server side of the TLS handshake, wrapped in PRELOGIN packets.
    TlsHandshake,
    /// Drop TLS and continue on the plain transport (login-only encryption): from now on nothing is encrypted. A driver
    /// that already did after the first packet of LOGIN7 ([`ServerAcceptor::tls_ends_after_first_packet`]) has nothing
    /// left to do.
    DisableTls,
    /// Decide on the login, then call [`ServerAcceptor::decide`].
    Authenticate(Box<LoginRequest>),
    /// Close the connection (after a rejected login or routing, or when the client must give up).
    Close,
    /// The client is logged in.
    Accepted(Box<LoginInfo>),
}

#[derive(Debug)]
enum State {
    WaitPrelogin,
    WaitLogin,
    WaitFedAuthToken(Box<Login7>),
    WaitSspi(Box<Login7>),
    WaitDecision(Box<LoginRequest>),
    Done,
}

/// The server side of a connection sequence.
#[derive(Debug)]
pub struct ServerAcceptor {
    config: AcceptorConfig,
    state: State,
    pending: VecDeque<Step>,
    encryption: NegotiatedEncryption,
    mars: bool,
}

impl ServerAcceptor {
    /// Starts a connection sequence. With `strict`, the driver has already completed the TLS handshake that starts a
    /// TDS 8.0 connection.
    pub fn new(config: AcceptorConfig, strict: bool) -> Self {
        Self {
            config,
            state: State::WaitPrelogin,
            pending: VecDeque::new(),
            encryption: if strict {
                NegotiatedEncryption::Strict
            } else {
                NegotiatedEncryption::None
            },
            mars: false,
        }
    }

    /// The settings. They may change until the login is accepted: a proxy that logs in to the real server first
    /// gives the client that server's database and collation.
    pub fn config_mut(&mut self) -> &mut AcceptorConfig {
        &mut self.config
    }

    /// Advances the sequence; `input` is the message read after [`Step::Receive`].
    pub fn step(&mut self, input: Option<Message>) -> Result<Step> {
        if let Some(message) = input {
            if !self.pending.is_empty() {
                return Err(Error::Protocol(String::from(
                    "message received while steps were pending",
                )));
            }
            self.on_message(message)?;
        }
        if let Some(step) = self.pending.pop_front() {
            return Ok(step);
        }
        match self.state {
            State::WaitDecision(_) => Err(Error::Protocol(String::from("the login decision is missing"))),
            State::Done => Err(Error::Protocol(String::from("the connection sequence is over"))),
            _ => Ok(Step::Receive),
        }
    }

    /// `true` when the message to receive is a LOGIN7 with login-only encryption: only its first packet is encrypted,
    /// and the driver drops TLS before reading the others, which are in clear text ([MS-TDS] 3.2.5.3).
    pub fn tls_ends_after_first_packet(&self) -> bool {
        self.encryption == NegotiatedEncryption::LoginOnly && matches!(self.state, State::WaitLogin)
    }

    /// Answers [`Step::Authenticate`].
    pub fn decide(&mut self, decision: LoginDecision) -> Result<()> {
        let State::WaitDecision(request) = core::mem::replace(&mut self.state, State::Done) else {
            return Err(Error::Protocol(String::from("no login decision was requested")));
        };
        let LoginRequest { login, credentials } = *request;
        let decision = match (decision, self.recovery_request(&login)) {
            (LoginDecision::Accept | LoginDecision::AcceptWithToken(_), Err(error)) => {
                LoginDecision::Reject(ServerMessage {
                    number: 18456,
                    state: 1,
                    class: 14,
                    message: format!("Login failed: invalid session recovery data ({error})."),
                    server: self.config.server_name.clone(),
                    procedure: String::new(),
                    line: 1,
                })
            }
            (decision, _) => decision,
        };
        match decision {
            LoginDecision::Accept | LoginDecision::AcceptWithToken(_) => {
                let token = match decision {
                    LoginDecision::AcceptWithToken(token) => token,
                    _ => Vec::new(),
                };
                let info = self.login_info(login, credentials);
                let mut payload = Vec::new();
                if !token.is_empty() {
                    let mut dst = WriteBuf::new();
                    encode_sspi(&mut dst, &token)?;
                    payload = dst.into_inner();
                }
                payload.extend(self.login_response(&info, None)?);
                self.send(PacketType::TabularResult, payload);
                self.pending.push_back(Step::Accepted(Box::new(info)));
            }
            LoginDecision::Route(routing) => {
                let info = self.login_info(login, credentials);
                let payload = self.login_response(&info, Some(routing))?;
                self.send(PacketType::TabularResult, payload);
                self.pending.push_back(Step::Close);
            }
            LoginDecision::Reject(message) => self.reject(&message)?,
            LoginDecision::SspiContinue(token) => {
                let mut dst = WriteBuf::new();
                encode_sspi(&mut dst, &token)?;
                self.send(PacketType::TabularResult, dst.into_inner());
                self.state = State::WaitSspi(login);
            }
        }
        Ok(())
    }

    fn reject(&mut self, message: &ServerMessage) -> Result<()> {
        let mut dst = WriteBuf::new();
        message.encode(&mut dst, false)?;
        Done {
            status: DoneStatus::ERROR,
            ..Done::default()
        }
        .encode(&mut dst);
        self.send(PacketType::TabularResult, dst.into_inner());
        self.pending.push_back(Step::Close);
        Ok(())
    }

    fn send(&mut self, ty: PacketType, payload: Vec<u8>) {
        self.pending.push_back(Step::Send(Message { ty, payload }));
    }

    fn on_message(&mut self, message: Message) -> Result<()> {
        match core::mem::replace(&mut self.state, State::Done) {
            State::WaitPrelogin => self.on_prelogin(&message),
            State::WaitLogin => self.on_login(&message),
            State::WaitFedAuthToken(login) => {
                expect(&message, PacketType::FedAuthToken)?;
                let token = fed_auth_token(&message.payload)?;
                self.authenticate(login, LoginCredentials::AccessToken(token));
                Ok(())
            }
            State::WaitSspi(login) => {
                expect(&message, PacketType::Sspi)?;
                self.authenticate(login, LoginCredentials::Sspi(message.payload));
                Ok(())
            }
            State::WaitDecision(_) | State::Done => Err(Error::Protocol(format!(
                "unexpected {:?} message during the login",
                message.ty
            ))),
        }
    }

    fn on_prelogin(&mut self, message: &Message) -> Result<()> {
        expect(message, PacketType::PreLogin)?;
        let client = decode_exact::<PreLogin>(&message.payload)?;
        let server = self.config.encryption;

        let (answer, negotiated) = match (server, client.encryption) {
            _ if self.encryption == NegotiatedEncryption::Strict => (Encryption::On, NegotiatedEncryption::Strict),
            (ServerEncryption::NotSupported, _) => (Encryption::NotSupported, NegotiatedEncryption::None),
            (ServerEncryption::Off, Encryption::Off) => (Encryption::Off, NegotiatedEncryption::LoginOnly),
            (ServerEncryption::Off, Encryption::NotSupported) => (Encryption::NotSupported, NegotiatedEncryption::None),
            (ServerEncryption::Off, Encryption::On | Encryption::Required) => {
                (Encryption::On, NegotiatedEncryption::Full)
            }
            (ServerEncryption::Required, Encryption::NotSupported) => {
                // The client cannot encrypt: it must give up ([MS-TDS] 2.2.6.5).
                (Encryption::Required, NegotiatedEncryption::None)
            }
            (ServerEncryption::Required, _) => (Encryption::Required, NegotiatedEncryption::Full),
        };
        let client_gives_up = (answer == Encryption::Required && client.encryption == Encryption::NotSupported)
            || (answer == Encryption::NotSupported
                && matches!(client.encryption, Encryption::On | Encryption::Required));
        self.encryption = negotiated;
        self.mars = self.config.mars && client.mars;

        let response = PreLogin {
            version: self.config.version,
            encryption: answer,
            client_cert: false,
            instance: Some(vec![0]),
            thread_id: None,
            mars: self.mars,
            trace_id: None,
            fed_auth_required: client.fed_auth_required.map(|_| self.config.fed_auth_required),
            nonce: None,
        };
        self.send(PacketType::TabularResult, encode_vec(&response)?);
        if client_gives_up {
            self.pending.push_back(Step::Close);
            return Ok(());
        }
        if matches!(negotiated, NegotiatedEncryption::LoginOnly | NegotiatedEncryption::Full) {
            self.pending.push_back(Step::TlsHandshake);
        }
        self.state = State::WaitLogin;
        Ok(())
    }

    fn on_login(&mut self, message: &Message) -> Result<()> {
        expect(message, PacketType::Login7)?;
        let login = Box::new(Login7::decode(&mut ReadCursor::new(&message.payload))?);
        if self.encryption == NegotiatedEncryption::LoginOnly {
            self.pending.push_back(Step::DisableTls);
        }

        let fed_auth = login
            .features
            .iter()
            .find_map(|feature| match feature {
                FeatureExt::Unknown { id, data } if *id == feature_id::FED_AUTH => Some(data),
                _ => None,
            })
            .cloned();
        if let Some(data) = fed_auth {
            match data.first().map(|options| options >> 1) {
                // Security token: FedAuthToken (L_VARBYTE, UTF-16), optional nonce.
                Some(0x01) => {
                    let mut cursor = ReadCursor::new(data.get(1..).unwrap_or_default());
                    let len = usize::try_from(cursor.read_u32()?).unwrap_or(usize::MAX);
                    let token = decode_utf16(cursor.read_slice(len)?)?;
                    self.authenticate(login, LoginCredentials::AccessToken(token));
                }
                // ADAL/MSAL: the client asks for the STS URL and SPN.
                Some(0x02) if self.config.fed_auth_info.sts_url.is_none() => {
                    let message = String::from("Login failed: Microsoft Entra ID authentication is not available.");
                    return self.reject(&ServerMessage {
                        number: 18456,
                        state: 1,
                        class: 14,
                        message,
                        server: self.config.server_name.clone(),
                        procedure: String::new(),
                        line: 1,
                    });
                }
                Some(0x02) => {
                    let mut dst = WriteBuf::new();
                    self.config.fed_auth_info.encode(&mut dst)?;
                    self.send(PacketType::TabularResult, dst.into_inner());
                    self.state = State::WaitFedAuthToken(login);
                }
                _ => {
                    return Err(Error::Protocol(String::from(
                        "unsupported federated authentication library",
                    )));
                }
            }
            return Ok(());
        }

        let credentials = if login.sspi.is_empty() {
            LoginCredentials::SqlServer {
                username: login.username.clone(),
                password: login.password.clone(),
            }
        } else {
            LoginCredentials::Sspi(login.sspi.clone())
        };
        self.authenticate(login, credentials);
        Ok(())
    }

    fn authenticate(&mut self, login: Box<Login7>, credentials: LoginCredentials) {
        let request = Box::new(LoginRequest { login, credentials });
        self.pending.push_back(Step::Authenticate(request.clone()));
        self.state = State::WaitDecision(request);
    }

    /// `Ok(None)` without session recovery, `Ok(Some(None))` for a new session, `Ok(Some(Some(_)))` for a
    /// recovery.
    #[expect(clippy::option_option, reason = "three outcomes, private")]
    fn recovery_request(&self, login: &Login7) -> Result<Option<Option<Box<SessionRecoveryFeature>>>> {
        if !self.config.session_recovery {
            return Ok(None);
        }
        let Some(data) = login.features.iter().find_map(|feature| match feature {
            FeatureExt::SessionRecovery(data) => Some(data),
            _ => None,
        }) else {
            return Ok(None);
        };
        if data.is_empty() {
            return Ok(Some(None));
        }
        let mut cursor = ReadCursor::new(data);
        let recovered = SessionRecoveryFeature::decode(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(Error::Protocol(String::from("trailing session recovery data")));
        }
        Ok(Some(Some(Box::new(recovered))))
    }

    fn login_info(&self, login: Box<Login7>, credentials: LoginCredentials) -> LoginInfo {
        let limit = ironsql_pdu::packet::max_packet_size(self.encryption.covers_session(), self.mars);
        // INVARIANT: `limit` is at most 32,767.
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        let packet_size = match login.packet_size {
            0 => 4096,
            requested => requested,
        }
        .min(limit)
        .min(self.config.max_packet_size)
        .max(512);
        // Validated in `decide`.
        let recovery = self.recovery_request(&login).ok().flatten();
        let recovered = recovery.clone().flatten();
        let restored = |pick: fn(&SessionRecoveryFeature) -> (&Option<String>, &Option<String>)| {
            recovered.as_deref().and_then(|r| {
                let (to_be, initial) = pick(r);
                to_be.clone().or_else(|| initial.clone())
            })
        };
        let database = restored(|r| (&r.to_be.database, &r.initial.database)).unwrap_or_else(|| {
            if login.database.is_empty() {
                self.config.default_database.clone()
            } else {
                login.database.clone()
            }
        });
        let language = restored(|r| (&r.to_be.language, &r.initial.language)).unwrap_or_else(|| {
            if login.language.is_empty() {
                self.config.default_language.clone()
            } else {
                login.language.clone()
            }
        });
        // TDS 8.0 clients may send 8.0 (to be ignored); answer with what they can read.
        let tds_version = if login.tds_version == TdsVersion::V8_0 || login.tds_version >= TdsVersion::V7_4 {
            TdsVersion::V7_4
        } else {
            login.tds_version
        };
        let column_encryption = feature_acks(&login, self.config.feature_acks.as_deref())
            .iter()
            .any(|ack| ack.id == feature_id::COLUMN_ENCRYPTION);
        LoginInfo {
            login,
            credentials,
            encryption: self.encryption,
            packet_size,
            database,
            language,
            tds_version,
            mars: self.mars,
            session_recovery: recovery.is_some(),
            column_encryption,
            recovered,
        }
    }

    /// ENVCHANGEs, INFO, LOGINACK, FEATUREEXTACK and DONE.
    fn login_response(&self, info: &LoginInfo, routing: Option<RoutingInfo>) -> Result<Vec<u8>> {
        let mut dst = WriteBuf::new();
        if routing.is_none() {
            EnvChange::Database {
                old: self.config.default_database.clone(),
                new: info.database.clone(),
            }
            .encode(&mut dst)?;
            ServerMessage {
                number: 5701,
                state: 2,
                class: 0,
                message: format!("Changed database context to '{}'.", info.database),
                server: self.config.server_name.clone(),
                procedure: String::new(),
                line: 1,
            }
            .encode(&mut dst, true)?;
            EnvChange::SqlCollation {
                old: None,
                new: Some(self.config.collation),
            }
            .encode(&mut dst)?;
            EnvChange::Language {
                old: String::new(),
                new: info.language.clone(),
            }
            .encode(&mut dst)?;
        }
        LoginAck {
            interface: 1,
            tds_version: info.tds_version,
            prog_name: self.config.prog_name.clone(),
            major: self.config.version.major,
            minor: self.config.version.minor,
            build: self.config.version.build,
        }
        .encode(&mut dst)?;
        if let Some(mut routing) = routing {
            // Enhanced Routing (with a database) only goes to a client that asked for it.
            let enhanced = info
                .login
                .features
                .iter()
                .any(|f| f.id() == feature_id::ENHANCED_ROUTING_SUPPORT);
            if !enhanced {
                routing.database = None;
            }
            EnvChange::Routing(routing).encode(&mut dst)?;
        } else {
            EnvChange::PacketSize {
                old: info.packet_size,
                new: info.packet_size,
            }
            .encode(&mut dst)?;
            let mut acks = feature_acks(&info.login, self.config.feature_acks.as_deref());
            if info.session_recovery {
                // The initial state of the session: for a recovery, the one the client sent.
                let initial = info
                    .recovered
                    .as_ref()
                    .map_or(&self.config.initial_session_state, |r| &r.initial.states);
                let mut data = WriteBuf::new();
                encode_state_set(&mut data, initial)?;
                acks.push(FeatureAck {
                    id: feature_id::SESSION_RECOVERY,
                    data: data.into_inner(),
                });
            }
            if !acks.is_empty() {
                encode_feature_ext_ack(&mut dst, &acks)?;
            }
        }
        Done::default().encode(&mut dst);
        Ok(dst.into_inner())
    }
}

/// Acknowledges the features this server understands, or those of `granted`.
fn feature_acks(login: &Login7, granted: Option<&[FeatureAck]>) -> Vec<FeatureAck> {
    login
        .features
        .iter()
        .filter_map(|feature| {
            let FeatureExt::Unknown { id, .. } = feature else {
                return None;
            };
            if let Some(granted) = granted
                && *id != feature_id::FED_AUTH
            {
                return granted.iter().find(|ack| ack.id == *id).cloned();
            }
            let data = match *id {
                feature_id::UTF8_SUPPORT | feature_id::JSON_SUPPORT | feature_id::VECTOR_SUPPORT => vec![1],
                feature_id::DATA_CLASSIFICATION => vec![1, 0],
                feature_id::FED_AUTH => Vec::new(),
                // Always Encrypted without enclaves.
                feature_id::COLUMN_ENCRYPTION => vec![1],
                feature_id::ENHANCED_ROUTING_SUPPORT | feature_id::USER_AGENT => vec![1],
                _ => return None,
            };
            Some(FeatureAck { id: *id, data })
        })
        .collect()
}

fn expect(message: &Message, ty: PacketType) -> Result<()> {
    if message.ty == ty {
        Ok(())
    } else {
        Err(Error::Protocol(format!(
            "expected a {ty:?} message, got {:?}",
            message.ty
        )))
    }
}

/// FEDAUTH_TOKEN ([MS-TDS] 2.2.6.3): DataLen, FedAuthToken (L_VARBYTE), optional nonce.
fn fed_auth_token(payload: &[u8]) -> Result<String> {
    let mut cursor = ReadCursor::new(payload);
    let _data_len = cursor.read_u32()?;
    let len = usize::try_from(cursor.read_u32()?).unwrap_or(usize::MAX);
    Ok(decode_utf16(cursor.read_slice(len)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The packet size granted for what the client asked, by encryption and MARS state.
    #[test]
    fn packet_size_fits_the_encryption() {
        for (client, strict, mars, max, requested, granted) in [
            (Encryption::NotSupported, false, false, 32_767, 32_767, 32_767),
            (Encryption::NotSupported, false, true, 32_767, 32_767, 32_767),
            // Login-only encryption: requests are not encrypted.
            (Encryption::Off, false, false, 32_767, 32_767, 32_767),
            (Encryption::On, false, false, 32_767, 32_767, 16_383),
            (Encryption::On, false, false, 32_767, 16_384, 16_383),
            (Encryption::On, false, true, 32_767, 16_383, 16_368),
            (Encryption::On, true, false, 32_767, 32_767, 16_383),
            (Encryption::On, true, true, 32_767, 32_767, 16_368),
            (Encryption::On, false, false, 8_000, 32_767, 8_000),
            (Encryption::On, false, false, 32_767, 0, 4_096),
            (Encryption::On, false, false, 32_767, 100, 512),
            // A setting below the smallest packet size.
            (Encryption::On, false, false, 100, 4_096, 512),
        ] {
            let case = format!("{client:?} strict={strict} mars={mars} {requested}");
            let config = AcceptorConfig {
                mars: true,
                max_packet_size: max,
                ..AcceptorConfig::default()
            };
            let mut acceptor = ServerAcceptor::new(config, strict);
            let prelogin = PreLogin {
                encryption: client,
                mars,
                ..PreLogin::default()
            };
            let mut input = Some(Message {
                ty: PacketType::PreLogin,
                payload: encode_vec(&prelogin).unwrap(),
            });
            let mut login = Some(Message {
                ty: PacketType::Login7,
                payload: encode_vec(&Login7 {
                    packet_size: requested,
                    ..Login7::default()
                })
                .unwrap(),
            });
            let info = loop {
                match acceptor.step(input.take()).unwrap() {
                    Step::Receive => input = login.take(),
                    Step::Authenticate(_) => acceptor.decide(LoginDecision::Accept).unwrap(),
                    Step::Accepted(info) => break info,
                    Step::Close => panic!("closed: {case}"),
                    Step::Send(_) | Step::TlsHandshake | Step::DisableTls => {}
                }
            };
            assert_eq!(info.packet_size, granted, "{case}");
        }
    }

    /// A client asks for a token where the server says: nowhere by default.
    #[test]
    fn entra_logins_need_an_authority() {
        let mut acceptor = ServerAcceptor::new(AcceptorConfig::default(), false);
        let mut messages = [
            (
                PacketType::PreLogin,
                encode_vec(&PreLogin {
                    encryption: Encryption::NotSupported,
                    ..PreLogin::default()
                }),
            ),
            (
                PacketType::Login7,
                encode_vec(&Login7 {
                    features: vec![FeatureExt::Unknown {
                        id: feature_id::FED_AUTH,
                        data: vec![0x02 << 1, 0x01],
                    }],
                    ..Login7::default()
                }),
            ),
        ]
        .into_iter()
        .map(|(ty, payload)| Message {
            ty,
            payload: payload.unwrap(),
        });
        let mut input = None;
        let mut sent = Vec::new();
        loop {
            match acceptor.step(input.take()).unwrap() {
                Step::Receive => input = Some(messages.next().unwrap()),
                Step::Send(message) => sent = message.payload,
                Step::Close => break,
                other => panic!("{other:?}"),
            }
        }
        // ERROR, not FEDAUTHINFO.
        assert_eq!(sent.first(), Some(&0xAA));
    }

    #[test]
    fn debug_hides_the_tokens_of_a_decision() {
        for decision in [
            LoginDecision::SspiContinue(vec![211, 212, 213]),
            LoginDecision::AcceptWithToken(vec![211, 212, 213]),
        ] {
            let text = format!("{decision:?}");
            assert!(text.contains("(3 bytes)") && !text.contains("211"), "{text}");
        }
    }
}
