//! Terminate and re-originate: the proxy is the server for the client and a client of the real server, with
//! credentials of its own (credential injection).

use core::future::Future;
use core::time::Duration;

use std::sync::Arc;

use ironsql_connector::relay::{
    Content, DEFAULT_MAX_MESSAGE_LEN, Direction, Message, MessageFilter, PendingReset, Verdict, decode_request,
};
use ironsql_connector::{ApplicationIntent, Config, Credentials, WindowsUser};
use ironsql_core::ReadCursor;
use ironsql_pdu::TdsVersion;
use ironsql_pdu::login7::{FeatureExt, Login7, TypeFlags, feature_id};
use ironsql_pdu::packet::PacketStatus;
use ironsql_pdu::session_recovery::SessionRecoveryFeature;
use ironsql_pdu::token::{ServerMessage, decode_state_set};
use ironsql_server::acceptor::{Message as AcceptorMessage, Step};
use ironsql_server::{
    AcceptorConfig, ClientIdentity, LoginDecision, LoginRequest, ServerAcceptor, ServerEncryption, ServerTlsConfig,
};
use ironsql_tokio::{EntraAuthenticator, RawConnection, Stream};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use crate::framing::{Conn, MessageReader, PacketWriter, Prefixed};
use crate::{Error, Result};

/// First byte of a TLS ClientHello: a TDS 8.0 client.
const TLS_HANDSHAKE: u8 = 0x16;

/// Settings of a terminating proxy.
#[derive(Clone)]
pub struct TerminateConfig {
    /// The proxy's identity towards clients: the encryption it offers (`Off`, `Required`...), its name. Session
    /// recovery passes through when `session_recovery` is set (the default) and the server supports it: the client's
    /// recovery login reaches the server, which restores the session. MARS and federated authentication are turned
    /// off: the proxy does not offer them.
    pub acceptor: AcceptorConfig,
    /// The proxy's certificate and key. Without them, the proxy offers no encryption, and clients that require it
    /// are turned away.
    pub tls: Option<ServerTlsConfig>,
    /// The server and the credentials the proxy logs in with (the injected credentials). The client's database,
    /// language, application name, read-only intent and packet size are applied on top. The current Windows user is that of
    /// the thread that starts to serve the client, unless [`Config::keep_current_user`] noted them before.
    pub upstream: Config,
    /// Hand server responses to the filter, buffered whole. When `false`, they stream through.
    pub filter_responses: bool,
    /// The largest message buffered from either side.
    pub max_message_len: usize,
    /// Picks the credentials the proxy logs in to the server with, from the identity the authenticator verified
    /// ([`Authenticator::identity`]) and the login: `None` turns the client away (error 18456). Without it, every
    /// client logs in with `upstream.credentials`. The database in the login is the one the session opens: that of the session
    /// when the client recovers one, even if its login names another.
    pub credentials_for: Option<CredentialsFor>,
    /// The client's transport is already encrypted: TDS 8.0 over a TLS tunnel that something else runs, such as
    /// Devolutions Gateway's `/jet/fwd/tls` WebSocket (`ironsql-async` with `transport_is_tls`). The client sends
    /// TDS directly, and the proxy takes it as a strict connection without a TLS handshake of its own. A client
    /// that starts with a TLS handshake anyway is still served.
    pub client_transport_is_tls: bool,
    /// Acquires Microsoft Entra ID tokens when the upstream credentials are `Credentials::Entra`
    /// (`Authentication=ActiveDirectory...`): the proxy logs in to the server with a token of the injected identity.
    pub entra: Option<EntraAuthenticator>,
    /// How long a client has to log in (two minutes by default; zero for no limit): the time the proxy waits for it,
    /// from the first byte of the connection to the login response. The login to the server is not counted, and has its
    /// own limit ([`Config::connect_timeout`]).
    pub login_timeout: Duration,
}

/// Default of [`TerminateConfig::login_timeout`].
const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(120);

/// The time a client has left to log in.
struct LoginTimer(Option<Instant>);

impl LoginTimer {
    fn new(timeout: Duration) -> Self {
        Self(
            (!timeout.is_zero())
                .then(|| Instant::now().checked_add(timeout))
                .flatten(),
        )
    }

    /// Runs an exchange with the client, up to the deadline.
    async fn within<T, E>(&self, exchange: impl Future<Output = core::result::Result<T, E>>) -> Result<T>
    where
        Error: From<E>,
    {
        let Some(deadline) = self.0 else {
            return Ok(exchange.await?);
        };
        match tokio::time::timeout_at(deadline, exchange).await {
            Ok(result) => Ok(result?),
            Err(_) => {
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the client did not log in in time").into())
            }
        }
    }

    /// Gives back the time spent since `started` on something else than the client.
    fn exclude(&mut self, started: Instant) {
        self.0 = self.0.and_then(|deadline| deadline.checked_add(started.elapsed()));
    }
}

/// See [`TerminateConfig::credentials_for`].
pub type CredentialsFor = Arc<dyn Fn(&ClientIdentity, &LoginRequest) -> Option<Credentials> + Send + Sync>;

impl TerminateConfig {
    pub fn new(upstream: Config) -> Self {
        Self {
            acceptor: AcceptorConfig::default(),
            tls: None,
            upstream,
            filter_responses: false,
            max_message_len: DEFAULT_MAX_MESSAGE_LEN,
            credentials_for: None,
            client_transport_is_tls: false,
            entra: None,
            login_timeout: DEFAULT_LOGIN_TIMEOUT,
        }
    }

    /// Logs in to the server with tokens from `authenticator` for `Credentials::Entra` upstream credentials.
    #[must_use]
    pub fn with_entra(mut self, authenticator: EntraAuthenticator) -> Self {
        self.entra = Some(authenticator);
        self
    }

    /// Maps each verified client to the credentials the proxy logs in with (see
    /// [`TerminateConfig::credentials_for`]).
    #[must_use]
    pub fn with_credentials_for(
        mut self,
        map: impl Fn(&ClientIdentity, &LoginRequest) -> Option<Credentials> + Send + Sync + 'static,
    ) -> Self {
        self.credentials_for = Some(Arc::new(map));
        self
    }

    pub fn with_tls(mut self, tls: ServerTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

impl core::fmt::Debug for TerminateConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TerminateConfig")
            .field("acceptor", &self.acceptor)
            .field("tls", &self.tls.is_some())
            .field("upstream", &self.upstream)
            .field("filter_responses", &self.filter_responses)
            .field("max_message_len", &self.max_message_len)
            .field("credentials_for", &self.credentials_for.is_some())
            .field("entra", &self.entra.is_some())
            .field("client_transport_is_tls", &self.client_transport_is_tls)
            .field("login_timeout", &self.login_timeout)
            .finish()
    }
}

/// Decides on a client's login to the proxy: SQL Server credentials it checks, an SSPI exchange it runs (answer
/// `SspiContinue` until done), or an access token it validates.
pub use ironsql_server::Authenticator;

/// Serves one client: authenticates it with `authenticator`, logs in to `config.upstream` (dialed here) with the
/// configured credentials, then relays its requests through `filter`. Returns the filter.
///
/// Set `TCP_NODELAY` on `client` if it is a TCP socket (it is set here on the connection to the server): each TDS packet
/// is a write of its own, and Nagle's algorithm would hold it back until the client acknowledges the one before.
pub async fn terminate<S, A, F>(client: S, config: &TerminateConfig, authenticator: A, filter: F) -> Result<F>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Authenticator,
    F: MessageFilter,
{
    // Boxed: the login and relay state is large.
    let entra = config.entra.clone();
    let connect = |config: Config, recovery: Option<Vec<u8>>| async move {
        RawConnection::connect_with_entra(config, recovery.as_deref(), entra.as_ref()).await
    };
    Box::pin(run(client, config, authenticator, filter, connect)).await
}

/// As [`terminate`], with the connection to the server opened by the caller (it is not dialed); the login to the
/// server runs over it. Set `TCP_NODELAY` on both streams if they are TCP sockets, as for [`terminate`].
pub async fn terminate_streams<S, U, A, F>(
    client: S,
    upstream: U,
    config: &TerminateConfig,
    authenticator: A,
    filter: F,
) -> Result<F>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: Stream,
    A: Authenticator,
    F: MessageFilter,
{
    let entra = config.entra.clone();
    let connect = |config: Config, recovery: Option<Vec<u8>>| async move {
        RawConnection::connect_over_with_entra(upstream, config, recovery.as_deref(), entra.as_ref()).await
    };
    Box::pin(run(client, config, authenticator, filter, connect)).await
}

async fn run<S, A, F, C, Fut>(
    client: S,
    config: &TerminateConfig,
    mut authenticator: A,
    mut filter: F,
    connect: C,
) -> Result<F>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Authenticator,
    F: MessageFilter,
    C: FnOnce(Config, Option<Vec<u8>>) -> Fut,
    Fut: Future<Output = ironsql_tokio::Result<RawConnection>>,
{
    // Before anything is waited for: the task may go on in another thread.
    let user = WindowsUser::current()?;
    let mut timer = LoginTimer::new(config.login_timeout);
    let Some((first, client)) = timer.within(Prefixed::new(client)).await? else {
        return Ok(filter);
    };
    let tls_config = || {
        config.tls.as_ref().ok_or_else(|| {
            Error::Config(String::from(
                "the client asks for TLS, and the proxy has no certificate",
            ))
        })
    };
    let strict = first == TLS_HANDSHAKE;
    let mut conn = if strict {
        Conn::Tls(Box::new(
            timer
                .within(ironsql_tls::server::accept(client, tls_config()?, false))
                .await?,
        ))
    } else {
        Conn::Plain(client)
    };

    let mut acceptor_config = config.acceptor.clone();
    if config.tls.is_none() {
        acceptor_config.encryption = ServerEncryption::NotSupported;
    }
    // Session recovery passes through: offered to the client once the server acknowledged it (see `adopt`).
    let session_recovery = acceptor_config.session_recovery;
    acceptor_config.session_recovery = false;
    acceptor_config.mars = false;
    acceptor_config.fed_auth_required = false;
    let mut acceptor = ServerAcceptor::new(acceptor_config, strict || config.client_transport_is_tls);
    // Before the login, messages are no larger than a LOGIN7 ([MS-TDS] 2.2.6.4).
    let mut reader = MessageReader::new(config.max_message_len.min(Login7::MAX_LENGTH));
    let mut writer = PacketWriter::new(ironsql_pdu::packet::DEFAULT_PACKET_SIZE);
    let mut connect = Some(connect);
    let mut upstream = None;
    let mut input = None;

    let info = loop {
        match acceptor.step(input.take())? {
            Step::Receive => {
                let message = if acceptor.tls_ends_after_first_packet() {
                    timer.within(Box::pin(reader.read_login_only(&mut conn))).await?
                } else {
                    timer.within(Box::pin(reader.read(&mut conn))).await?
                };
                let Some(message) = message else {
                    return Ok(filter);
                };
                input = Some(AcceptorMessage {
                    ty: message.ty,
                    payload: message.payload,
                });
            }
            Step::Send(message) => {
                timer
                    .within(writer.send(&mut conn, message.ty, &message.payload))
                    .await?;
            }
            Step::TlsHandshake => {
                let Conn::Plain(plain) = core::mem::replace(&mut conn, Conn::Closed) else {
                    return Err(Error::Config(String::from("TLS is already established")));
                };
                conn = Conn::Tls(Box::new(
                    timer
                        .within(ironsql_tls::server::accept(plain, tls_config()?, true))
                        .await?,
                ));
            }
            Step::DisableTls => conn.disable_tls()?,
            Step::Authenticate(mut request) => {
                let decision = authenticator.authenticate(&request);
                let recovery = session_recovery.then(|| client_recovery(&request.login)).flatten();
                let unsupported = why_unsupported(&request.login).or_else(|| {
                    recover_environment(&mut request.login, recovery.as_deref()?)
                        .err()
                        .map(|error| format!("invalid session recovery data ({error})"))
                });
                let decision = match (decision, unsupported) {
                    (LoginDecision::Accept | LoginDecision::AcceptWithToken(_), Some(reason)) => {
                        LoginDecision::Reject(login_failed(&config.acceptor, &reason))
                    }
                    (accepted @ (LoginDecision::Accept | LoginDecision::AcceptWithToken(_)), None) => {
                        let mut upstream_config = upstream_config(&config.upstream, &request);
                        let mapped = match &config.credentials_for {
                            None => true,
                            Some(map) => match authenticator.identity().and_then(|identity| map(&identity, &request)) {
                                Some(credentials) => {
                                    upstream_config.credentials = credentials;
                                    true
                                }
                                None => false,
                            },
                        };
                        if upstream_config.current_user.is_none() {
                            upstream_config.current_user.clone_from(&user);
                        }
                        let connect = connect
                            .take()
                            .ok_or_else(|| Error::Config(String::from("the login was decided twice")))?;
                        let connected = if mapped {
                            let started = Instant::now();
                            let connected = tokio::select! {
                                connected = connect(upstream_config, recovery) => Some(connected),
                                // Nobody waits for the login any more: it is abandoned.
                                left = reader.client_left(&mut conn) => {
                                    left?;
                                    return Ok(filter);
                                }
                            };
                            timer.exclude(started);
                            connected
                        } else {
                            None
                        };
                        match connected {
                            None => LoginDecision::Reject(login_failed(
                                &config.acceptor,
                                "no server credentials for this client",
                            )),
                            Some(Ok(connection)) => {
                                adopt(acceptor.config_mut(), &connection, session_recovery);
                                upstream = Some(connection);
                                accepted
                            }
                            Some(Err(error)) => {
                                tracing::debug!(%error, "login to the server failed");
                                LoginDecision::Reject(upstream_failure(&config.acceptor, &error))
                            }
                        }
                    }
                    (LoginDecision::Route(_), _) => {
                        return Err(Error::Config(String::from(
                            "a terminating proxy does not route clients",
                        )));
                    }
                    (other, _) => other,
                };
                acceptor.decide(decision)?;
            }
            Step::Close => {
                ironsql_server::close(&mut conn).await;
                return Ok(filter);
            }
            Step::Accepted(info) => break info,
        }
    };
    let Some(mut upstream) = upstream else {
        return Err(Error::Config(String::from(
            "the login was accepted without a server connection",
        )));
    };
    writer.packet_size = usize::try_from(info.packet_size).unwrap_or(writer.packet_size);
    reader.set_max_len(config.max_message_len);

    let mut response: Option<Vec<u8>> = None;
    let mut pending_reset = PendingReset::default();
    // A server that takes no more may have said why: that is still to be read.
    let mut refused: Option<Error> = None;
    let ended: Result<()> = Box::pin(async {
      loop {
        tokio::select! {
            message = reader.read(&mut conn), if refused.is_none() => {
                let Some(message) = message? else { return Ok(()) };
                if message.status.contains(PacketStatus::IGNORE) {
                    // Abandoned by the client: the server discards it and answers with a DONE_ERROR ([MS-TDS] 2.2.1.6).
                    // Passed on as such (IGNORE on its only packet), whatever it held: it must not run.
                    pending_reset.withheld(&Message {
                        ty: message.ty,
                        status: message.status,
                        payload: Vec::new(),
                    });
                    refused = upstream.send(message.ty, PacketStatus::IGNORE, &[]).await.err().map(Error::from);
                    continue;
                }
                let message = Message {
                    ty: message.ty,
                    status: message.status,
                    payload: message.payload,
                };
                let content = decode_request(&message);
                match filter.filter(Direction::ClientToServer, &message, &content) {
                    Verdict::Forward => {
                        let status = pending_reset.apply(message.ty, message.status);
                        refused = upstream.send(message.ty, status, &message.payload).await.err().map(Error::from);
                    }
                    Verdict::Rewrite(rewritten) => {
                        let status = pending_reset.apply(rewritten.ty, rewritten.status);
                        refused = upstream.send(rewritten.ty, status, &rewritten.payload).await.err().map(Error::from);
                    }
                    Verdict::Deny(error) => {
                        pending_reset.withheld(&message);
                        if !matches!(content, Content::Attention) {
                            let denied = Message::error_response(&error)?;
                            writer.send(&mut conn, denied.ty, &denied.payload).await?;
                        }
                    }
                    Verdict::Drop => pending_reset.withheld(&message),
                    Verdict::Disconnect => return Ok(()),
                }
            }
            packet = upstream.read_packet() => {
                let (header, payload) = packet.map_err(|error| refused.take().unwrap_or_else(|| error.into()))?;
                let last = header.is_end_of_message();
                if !config.filter_responses {
                    writer.send_part(&mut conn, header.ty, &payload, last).await?;
                    continue;
                }
                let buffered = response.get_or_insert_with(Vec::new);
                if buffered.len() + payload.len() > config.max_message_len {
                    return Err(Error::Config(String::from("server response larger than max_message_len")));
                }
                buffered.extend_from_slice(&payload);
                if !last {
                    continue;
                }
                let message = Message {
                    ty: header.ty,
                    status: PacketStatus::empty(),
                    payload: response.take().unwrap_or_default(),
                };
                let out = match filter.filter(Direction::ServerToClient, &message, &Content::Response) {
                    Verdict::Forward => Some(message),
                    Verdict::Rewrite(rewritten) => Some(rewritten),
                    Verdict::Deny(error) => Some(Message::error_response(&error)?),
                    Verdict::Drop => None,
                    Verdict::Disconnect => return Ok(()),
                };
                if let Some(out) = out {
                    writer.send(&mut conn, out.ty, &out.payload).await?;
                }
            }
        }
      }
    })
    .await;
    // What was written last still gets there, also when the other side failed.
    tokio::join!(ironsql_server::close(&mut conn), upstream.close());
    ended.map(|()| filter)
}

/// What the login asks for that the server would not get, and the client would not know.
fn why_unsupported(login: &Login7) -> Option<String> {
    // The server speaks TDS 7.4, whose responses pass as they are. Clients before 7.3 revision B misread them.
    if login.tds_version != TdsVersion::V8_0 && login.tds_version < TdsVersion::V7_3B {
        Some(format!(
            "the proxy needs TDS 7.3 or later, and the client has {}",
            login.tds_version
        ))
    } else if !login.change_password.is_empty() {
        Some(String::from("the proxy does not change passwords"))
    } else if !login.attach_db_file.is_empty() {
        Some(String::from("the proxy does not attach databases"))
    } else {
        None
    }
}

fn login_failed(acceptor: &AcceptorConfig, reason: &str) -> ServerMessage {
    ServerMessage {
        number: 18456,
        state: 1,
        class: 14,
        message: format!("Login failed: {reason}."),
        server: acceptor.server_name.clone(),
        procedure: String::new(),
        line: 1,
    }
}

/// The upstream login: the proxy's server and credentials, with the client's session choices.
fn upstream_config(base: &Config, request: &LoginRequest) -> Config {
    let mut config = base.clone();
    let login = &request.login;
    if !login.database.is_empty() {
        config.database = Some(login.database.clone());
    }
    if !login.language.is_empty() {
        config.language = Some(login.language.clone());
    }
    if !login.app_name.is_empty() {
        config.application_name.clone_from(&login.app_name);
    }
    if let Ok(size) = u32::try_from(ironsql_pdu::packet::MIN_PACKET_SIZE)
        && login.packet_size >= size
    {
        // The connector lowers it to what the encryption of the server side allows.
        config.packet_size = login.packet_size;
    }
    if login.type_flags.contains(TypeFlags::READ_ONLY_INTENT) {
        // An availability group routes the session to a readable secondary.
        config.application_intent = ApplicationIntent::ReadOnly;
    }
    config.mars = false;
    // Features change what the server sends (a key table in COLMETADATA, new data types, ...): the login asks for
    // those the client asked for, and `adopt` acknowledges those the server did.
    let asked = |id: u8| login.features.iter().find(|feature| feature.id() == id);
    config.features.utf8 &= asked(feature_id::UTF8_SUPPORT).is_some();
    config.features.json &= asked(feature_id::JSON_SUPPORT).is_some();
    config.features.vector &= asked(feature_id::VECTOR_SUPPORT).is_some();
    config.features.data_classification = asked(feature_id::DATA_CLASSIFICATION).is_some_and(|feature| {
        // The login asks for version 2, whose tokens a version 1 client does not know.
        matches!(feature, FeatureExt::DataClassification(2..))
            || matches!(feature, FeatureExt::Unknown { data, .. } if data.first().is_some_and(|&version| version >= 2))
    });
    // The keys are the client's: it decrypts.
    config.column_encryption = asked(feature_id::COLUMN_ENCRYPTION).map(|_| Default::default());
    // `client_recovery` gives the client's own request for session recovery.
    config.features.session_recovery = false;
    config.connect_retry_count = 0;
    config
}

/// The `SESSIONRECOVERY` data of the client's login (empty for a new session): passed on to the server, which
/// restores the client's session.
fn client_recovery(login: &Login7) -> Option<Vec<u8>> {
    login.features.iter().find_map(|feature| match feature {
        FeatureExt::SessionRecovery(data) => Some(data.clone()),
        _ => None,
    })
}

/// The server gives a recovered session the database and the language of `recovery` in place of those of the login: `login`
/// then has them too, for what decides on it.
fn recover_environment(login: &mut Login7, recovery: &[u8]) -> ironsql_core::DecodeResult<()> {
    if recovery.is_empty() {
        return Ok(());
    }
    let SessionRecoveryFeature { initial, to_be } = SessionRecoveryFeature::decode(&mut ReadCursor::new(recovery))?;
    if let Some(database) = to_be.database.or(initial.database) {
        login.database = database;
    }
    if let Some(language) = to_be.language.or(initial.language) {
        login.language = language;
    }
    Ok(())
}

/// Gives the client the session the server opened: database, language, collation and features. The packet size is each side's
/// own: messages are split again on their way through, and the two may differ in encryption, which limits it
/// ([`ironsql_pdu::packet::max_packet_size`]).
fn adopt(acceptor: &mut AcceptorConfig, connection: &RawConnection, session_recovery: bool) {
    let info = connection.connection_info();
    acceptor.feature_acks = Some(info.features.clone());
    // The server acknowledged session recovery: the client gets the server's initial session state, and its
    // recovery logins are passed on.
    if session_recovery && let Some(data) = info.feature(feature_id::SESSION_RECOVERY) {
        match decode_state_set(&mut ReadCursor::new(data)) {
            Ok(states) => {
                acceptor.session_recovery = true;
                acceptor.initial_session_state = states;
            }
            Err(error) => tracing::debug!(%error, "the server's session recovery acknowledgement is malformed"),
        }
    }
    if let Some(database) = &info.database {
        acceptor.default_database.clone_from(database);
    }
    if let Some(language) = &info.language {
        acceptor.default_language.clone_from(language);
    }
    if let Some(collation) = info.collation {
        acceptor.collation = collation;
    }
}

/// The error a client gets when the proxy cannot log in to the server. The server's errors name the account of the proxy,
/// which is no business of the client; only those about the database, which it chose, are passed on.
fn upstream_failure(acceptor: &AcceptorConfig, error: &ironsql_tokio::Error) -> ServerMessage {
    let message = match error.server_message() {
        // 4060: cannot open the database; 4063 and 4064: nor the default one.
        Some(server) if matches!(server.number, 4060 | 4063 | 4064) => server.message.clone(),
        Some(_) => String::from("Login failed: the server refused the login of the proxy."),
        None => String::from("Login failed: the proxy could not reach the server."),
    };
    ServerMessage {
        number: 18456,
        state: 1,
        class: 14,
        message,
        server: acceptor.server_name.clone(),
        procedure: String::new(),
        line: 1,
    }
}

#[cfg(test)]
mod tests {
    use ironsql_pdu::packet::PacketType;

    use super::*;

    #[test]
    fn packet_type_is_tabular_for_errors() {
        let error = ServerMessage {
            number: 50000,
            state: 1,
            class: 16,
            message: String::from("denied"),
            server: String::new(),
            procedure: String::new(),
            line: 1,
        };
        assert_eq!(Message::error_response(&error).unwrap().ty, PacketType::TabularResult);
    }
}
