//! The connection sequence: PRELOGIN, TLS, LOGIN7, authentication and LOGINACK ([MS-TDS] 3.2.5).

use crate::network::{AsyncNetworkClient, Blocking, now};
use std::sync::Arc;

use ironsql_core::{ReadCursor, decode_exact, encode_vec};
use ironsql_pdu::TdsVersion;
use ironsql_pdu::login7::{FeatureExt, FedAuth, Login7, TypeFlags, feature_id};
use ironsql_pdu::packet::{DEFAULT_PACKET_SIZE, PacketType};
use ironsql_pdu::prelogin::{Encryption, PreLogin, PreloginVersion};
use ironsql_pdu::string::utf16_bytes;
use ironsql_pdu::token::{
    EnvChange, FeatureAck, FedAuthInfo, LoginAck, RoutingInfo, ServerMessage, SessionState, Token, TokenDecoder,
};
use ironsql_pdu::types::Collation;
use sspi::network_client::NetworkClient;

use crate::config::{ApplicationIntent, Config, Credentials, EncryptionMode};
use crate::sspi_auth::{KdcClient, SspiSession};
use crate::{ConnectorError, ConnectorResult, WindowsUser};

/// A message to send to the server.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    pub ty: PacketType,
    pub payload: Vec<u8>,
    /// Stop using TLS once the first packet of this message is sent (login-only encryption): "the first TDS packet of
    /// the Login message MUST be encrypted", and "all other TDS packets sent or received MUST be in plaintext"
    /// ([MS-TDS] 3.2.5.3). SQL Server resets a connection that encrypts the others too.
    pub then_disable_tls: bool,
}

/// Without the payload: that of LOGIN7 has credentials.
impl core::fmt::Debug for OutgoingMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutgoingMessage")
            .field("ty", &self.ty)
            .field("payload_len", &self.payload.len())
            .field("then_disable_tls", &self.then_disable_tls)
            .finish()
    }
}

/// What the I/O driver must do next.
#[derive(Debug)]
pub enum Step {
    /// Send the message, then call [`ClientConnector::step`] with no input.
    Send(OutgoingMessage),
    /// Read one whole message (all packets up to EOM) and pass its payload to [`ClientConnector::step`].
    Receive,
    /// Perform the TLS handshake, then call [`ClientConnector::tls_established`].
    ///
    /// With `prelogin_wrapped`, TLS records are carried in PRELOGIN (0x12) packets during the handshake
    /// (TDS 7.x). Otherwise TLS starts on the raw TCP stream (TDS 8.0, ALPN `tds/8.0`).
    TlsHandshake { prelogin_wrapped: bool },
    /// The server asks for a federated authentication token: acquire one for the given STS URL and SPN, then
    /// call [`ClientConnector::provide_fed_auth_token`].
    FedAuthTokenRequired(FedAuthInfo),
    /// The login completed. When [`ConnectionResult::routing`] is set, the client must reconnect there.
    Connected(Box<ConnectionResult>),
}

/// How the connection ended up being encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedEncryption {
    /// TDS 8.0: TLS for everything, established before PRELOGIN.
    Strict,
    /// TLS for the whole connection, negotiated in PRELOGIN.
    Full,
    /// TLS only for the LOGIN7 message.
    LoginOnly,
    /// No TLS at all.
    None,
}

impl NegotiatedEncryption {
    /// `true` when requests and responses are encrypted, not just LOGIN7.
    pub fn covers_session(self) -> bool {
        matches!(self, Self::Strict | Self::Full)
    }
}

/// Login outcome.
#[derive(Debug, Clone)]
pub struct ConnectionResult {
    pub login_ack: LoginAck,
    pub server_version: PreloginVersion,
    pub encryption: NegotiatedEncryption,
    /// Negotiated packet size, within `max_packet_size`.
    pub packet_size: u32,
    /// The largest packet the connection may send, whatever size the server sets: what fits in a TLS record on an
    /// encrypted connection ([`ironsql_pdu::packet::max_packet_size`]).
    pub max_packet_size: u32,
    pub database: Option<String>,
    pub language: Option<String>,
    pub collation: Option<Collation>,
    /// Feature extension acknowledgements.
    pub features: Vec<FeatureAck>,
    /// Informational messages sent during login.
    pub messages: Vec<ServerMessage>,
    /// Routing request: reconnect to this server.
    pub routing: Option<RoutingInfo>,
    /// Session state sent during login, when session recovery was requested.
    pub session_state: Option<SessionState>,
    /// Multiple Active Result Sets were requested and the server accepted them: requests go through [MC-SMP]
    /// sessions once the login completes.
    pub mars: bool,
    /// The server's TLS certificate (DER), when the driver reported it: its SHA-256 is what
    /// [`Config::server_certificate_sha256`](crate::Config::server_certificate_sha256) pins.
    pub server_certificate: Option<Vec<u8>>,
    /// The Windows user who logged in, for a login as the current user.
    pub windows_user: Option<WindowsUser>,
}

impl ConnectionResult {
    /// `false` when the login was for the current Windows user, and the calling thread now runs as another one: the
    /// connection is not theirs.
    pub fn belongs_to_current_user(&self) -> bool {
        self.windows_user.as_ref().is_none_or(WindowsUser::is_current)
    }

    /// As [`ConnectionResult::belongs_to_current_user`], for `user`, who was the current one at some point.
    pub fn belongs_to(&self, user: Option<&WindowsUser>) -> bool {
        self.windows_user.is_none() || self.windows_user.as_ref() == user
    }

    /// The acknowledgement data of a feature, if the server acknowledged it.
    pub fn feature(&self, id: u8) -> Option<&[u8]> {
        self.features.iter().find(|f| f.id == id).map(|f| f.data.as_slice())
    }

    /// `true` when the server accepted UTF-8 support.
    pub fn utf8_enabled(&self) -> bool {
        self.feature(feature_id::UTF8_SUPPORT)
            .is_some_and(|d| d.first().copied().unwrap_or(0) != 0)
    }

    /// The data classification version acknowledged by the server (0 when disabled).
    pub fn data_classification_version(&self) -> u8 {
        self.feature(feature_id::DATA_CLASSIFICATION)
            .and_then(|d| d.first().copied())
            .unwrap_or(0)
    }

    /// The column encryption (Always Encrypted) version acknowledged by the server (0 when not negotiated).
    pub fn column_encryption_version(&self) -> u8 {
        self.feature(feature_id::COLUMN_ENCRYPTION)
            .and_then(|d| d.first().copied())
            .unwrap_or(0)
    }

    /// The packet size to use once the server set it to `size` (ENVCHANGE): no larger than
    /// [`max_packet_size`](Self::max_packet_size), and `None` when `size` is not valid.
    pub fn effective_packet_size(&self, size: u32) -> Option<usize> {
        effective_packet_size(size, self.max_packet_size)
    }

    /// Effective TDS version for the session.
    pub fn tds_version(&self) -> TdsVersion {
        self.login_ack.tds_version
    }
}

/// Applies the limit of the connection to the packet size the server set.
///
/// [MS-TDS] 2.2.3 wants every packet of a request but the last to be exactly as large as the size the server set, so
/// smaller packets break that rule. But the login never asks for more than the limit, so only a server that ignores
/// the request gets there, and packets of the size it set would each span two TLS records: SQL Server resets the
/// connection or misreads the request. Requests of one packet stay correct either way.
fn effective_packet_size(size: u32, max: u32) -> Option<usize> {
    let valid = ironsql_pdu::packet::valid_packet_size(size)?;
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    if valid > max {
        tracing::warn!(size, max, "the server set a packet size larger than a TLS record holds");
    }
    Some(valid.min(max))
}

#[derive(Debug)]
enum State {
    Start,
    WaitStrictTls,
    SendPreLogin,
    WaitPreLogin,
    WaitTls,
    SendLogin,
    WaitLoginResponse,
    WaitFedAuthToken,
    SendFedAuthToken(FedAuthMessage),
    Connected,
}

/// A FEDAUTH_TOKEN message, whose `Debug` output is its size.
struct FedAuthMessage(Vec<u8>);

impl core::fmt::Debug for FedAuthMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// Sans-I/O client connector.
///
/// The driver calls [`step`](Self::step) in a loop and carries out each returned [`Step`].
pub struct ClientConnector {
    config: Config,
    host: String,
    /// Canonical (fully qualified) name of `host`, for the default SPN.
    canonical_host: Option<String>,
    /// `None` over a named pipe.
    port: Option<u16>,
    state: State,
    network: Arc<dyn NetworkClient>,
    sspi: Option<SspiSession>,
    server_prelogin: Option<PreLogin>,
    encryption: NegotiatedEncryption,
    /// The caller's transport is TLS itself.
    transport_is_tls: bool,
    channel_binding: Option<Vec<u8>>,
    decoder: TokenDecoder,
    accumulated: Accumulated,
    /// SESSIONRECOVERY data of the session to recover.
    recovery: Option<Vec<u8>>,
}

/// Largest message the server may answer with during the login (PRELOGIN, FEDAUTHINFO, SSPI and login
/// responses are a few kilobytes): a driver reads no more before giving up, so that a server cannot make it buffer
/// without bound.
pub const MAX_LOGIN_RESPONSE_LEN: usize = 4 * 1024 * 1024;

#[derive(Debug, Default)]
struct Accumulated {
    login_ack: Option<LoginAck>,
    packet_size: Option<u32>,
    database: Option<String>,
    language: Option<String>,
    collation: Option<Collation>,
    features: Vec<FeatureAck>,
    messages: Vec<ServerMessage>,
    routing: Option<RoutingInfo>,
    session_state: Option<SessionState>,
}

impl core::fmt::Debug for ClientConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientConnector")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("state", &self.state)
            .field("encryption", &self.encryption)
            .finish_non_exhaustive()
    }
}

impl ClientConnector {
    /// Creates a connector for the server at `host:port` (the port already resolved, e.g. through SQL Browser).
    pub fn new(config: Config, host: impl Into<String>, port: u16) -> Self {
        Self {
            config,
            host: host.into(),
            canonical_host: None,
            port: Some(port),
            state: State::Start,
            network: Arc::new(KdcClient),
            sspi: None,
            server_prelogin: None,
            encryption: NegotiatedEncryption::None,
            transport_is_tls: false,
            channel_binding: None,
            decoder: TokenDecoder::new(TdsVersion::V7_4),
            accumulated: Accumulated::default(),
            recovery: None,
        }
    }

    /// Logs in to recover the session of a dead connection, with the data of its [`SessionRecovery`]
    /// ([`SessionRecovery::feature_data`]).
    ///
    /// [`SessionRecovery`]: crate::SessionRecovery
    /// [`SessionRecovery::feature_data`]: crate::SessionRecovery::feature_data
    #[must_use]
    pub fn with_session_recovery(mut self, data: Vec<u8>) -> Self {
        self.recovery = Some(data);
        self
    }

    /// Sets the canonical (fully qualified) name of the server, resolved by the driver through DNS. The default
    /// SPN, `MSSQLSvc/<host>:<port>`, uses it instead of the name as given, like other Windows clients do.
    pub fn with_canonical_host(mut self, canonical_host: impl Into<String>) -> Self {
        self.canonical_host = Some(canonical_host.into());
        self
    }

    /// Tells that the transport is already TLS, run by the caller: packets are kept within a TLS record even if the
    /// connection negotiates no encryption of its own.
    #[must_use]
    pub fn with_tls_transport(mut self, transport_is_tls: bool) -> Self {
        self.transport_is_tls = transport_is_tls;
        self
    }

    /// Tells that the server is reached through a named pipe: the default SPN has the instance instead of the port.
    #[must_use]
    pub fn with_named_pipe(mut self) -> Self {
        self.port = None;
        self
    }

    /// MARS was requested and the server accepted it.
    fn mars(&self) -> bool {
        self.config.mars && self.server_prelogin.as_ref().is_some_and(|p| p.mars)
    }

    /// The largest packet size to ask for and to use, once PRELOGIN settled encryption and MARS.
    fn max_packet_size(&self) -> u32 {
        let encrypted = self.transport_is_tls || self.encryption.covers_session();
        // INVARIANT: at most MAX_PACKET_SIZE (32,767).
        u32::try_from(ironsql_pdu::packet::max_packet_size(encrypted, self.mars())).unwrap_or(u32::MAX)
    }

    /// `true` when the connection needs an SPN derived from the host name (SSPI without an explicit SPN).
    pub fn needs_canonical_host(&self) -> bool {
        matches!(&self.config.credentials, Credentials::Sspi(sspi) if sspi.spn.is_none())
    }

    /// Replaces the network client used to reach the KDC (Kerberos).
    #[must_use]
    pub fn with_network_client(mut self, network: Arc<dyn NetworkClient>) -> Self {
        self.network = network;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// `true` when the next steps may block on network I/O to a KDC (SSPI authentication). The answer to PRELOGIN is one: when
    /// no TLS handshake follows it, the login does.
    pub fn may_block(&self) -> bool {
        matches!(self.config.credentials, Credentials::Sspi(_))
            && matches!(
                self.state,
                State::WaitPreLogin | State::SendLogin | State::WaitLoginResponse
            )
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.state, State::Connected)
    }

    /// Advances the connection sequence. `input` is the payload of the message read after [`Step::Receive`].
    ///
    /// Kerberos may talk to the KDC with the connector's blocking network client ([`ClientConnector::may_block`]);
    /// [`ClientConnector::step_async`] sends those requests without blocking.
    pub fn step(&mut self, input: Option<&[u8]>) -> ConnectorResult<Step> {
        let network = Arc::clone(&self.network);
        let blocking = Blocking(network.as_ref());
        now(self.step_with(input, &blocking)).unwrap_or(Err(ConnectorError::InvalidState(
            "a blocking network request did not complete",
        )))
    }

    /// As [`ClientConnector::step`], with the KDC requests of Kerberos sent through `network` (an HTTP client on a
    /// runtime, `fetch` in a browser): nothing blocks, except the system security library ([`crate::SspiBackend::System`]).
    pub async fn step_async(
        &mut self,
        input: Option<&[u8]>,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<Step> {
        self.step_with(input, network).await
    }

    async fn step_with(&mut self, input: Option<&[u8]>, network: &dyn AsyncNetworkClient) -> ConnectorResult<Step> {
        let state = core::mem::replace(&mut self.state, State::Connected);
        let (next, step) = match (state, input) {
            (State::Start, None) => {
                if self.config.encryption == EncryptionMode::Strict {
                    (
                        State::WaitStrictTls,
                        Step::TlsHandshake {
                            prelogin_wrapped: false,
                        },
                    )
                } else {
                    self.send_prelogin()?
                }
            }
            (State::SendPreLogin, None) => self.send_prelogin()?,
            (State::WaitPreLogin, Some(payload)) => self.on_prelogin_response(payload, network).await?,
            (State::SendLogin, None) => self.send_login(network).await?,
            (State::WaitLoginResponse, Some(payload)) => self.on_login_response(payload, network).await?,
            (State::SendFedAuthToken(FedAuthMessage(payload)), None) => (
                State::WaitLoginResponse,
                Step::Send(OutgoingMessage {
                    ty: PacketType::FedAuthToken,
                    payload,
                    then_disable_tls: false,
                }),
            ),
            (state @ (State::WaitPreLogin | State::WaitLoginResponse), None) => (state, Step::Receive),
            (state, _) => {
                self.state = state;
                return Err(ConnectorError::InvalidState("unexpected step for the current state"));
            }
        };
        self.state = next;
        Ok(step)
    }

    /// Reports that the TLS handshake completed.
    ///
    /// `certificate_hash` is the `tls-server-end-point` hash of the server certificate (RFC 5929), used as the
    /// channel binding for SSPI when enabled.
    pub fn tls_established(&mut self, certificate_hash: Option<Vec<u8>>) -> ConnectorResult<()> {
        self.channel_binding = certificate_hash;
        self.state = match self.state {
            State::WaitStrictTls => {
                self.encryption = NegotiatedEncryption::Strict;
                State::SendPreLogin
            }
            State::WaitTls => State::SendLogin,
            _ => return Err(ConnectorError::InvalidState("TLS handshake was not requested")),
        };
        Ok(())
    }

    /// Provides the access token requested with [`Step::FedAuthTokenRequired`].
    pub fn provide_fed_auth_token(&mut self, token: &str) -> ConnectorResult<()> {
        if !matches!(self.state, State::WaitFedAuthToken) {
            return Err(ConnectorError::InvalidState(
                "no federated authentication token was requested",
            ));
        }

        let token = utf16_bytes(token);
        let nonce = self.server_prelogin.as_ref().and_then(|p| p.nonce);
        let token_len = u32::try_from(token.len())
            .map_err(|_| ConnectorError::config("federated authentication token too long"))?;
        let data_len = token_len
            .saturating_add(4)
            .saturating_add(if nonce.is_some() { 32 } else { 0 });

        // FEDAUTH_TOKEN ([MS-TDS] 2.2.6.3): DataLen, then FedAuthToken as L_VARBYTE, then the optional nonce.
        let mut payload = Vec::with_capacity(8 + token.len() + 32);
        payload.extend_from_slice(&data_len.to_le_bytes());
        payload.extend_from_slice(&token_len.to_le_bytes());
        payload.extend_from_slice(&token);
        if let Some(nonce) = nonce {
            payload.extend_from_slice(&nonce);
        }

        self.state = State::SendFedAuthToken(FedAuthMessage(payload));
        Ok(())
    }

    /// The encryption to negotiate: the configured one, but full encryption at least when a Microsoft Entra ID token is
    /// to be sent, as SqlClient does. Login-only encryption covers the first packet of LOGIN7: a token is often larger,
    /// or sent later in a message of its own, and whoever reads it can log in with it.
    fn encryption_mode(&self) -> ConnectorResult<EncryptionMode> {
        if self.transport_is_tls || !self.config.credentials.is_federated() {
            return Ok(self.config.encryption);
        }
        match self.config.encryption {
            EncryptionMode::Off => Ok(EncryptionMode::On),
            EncryptionMode::NotSupported => Err(ConnectorError::Encryption(
                "a Microsoft Entra ID token is not sent without encryption",
            )),
            mode @ (EncryptionMode::On | EncryptionMode::Strict) => Ok(mode),
        }
    }

    fn send_prelogin(&mut self) -> ConnectorResult<(State, Step)> {
        let encryption = match self.encryption_mode()? {
            // In strict mode TLS is already up; the value is ignored by the server.
            EncryptionMode::Strict | EncryptionMode::On => Encryption::On,
            EncryptionMode::Off => Encryption::Off,
            EncryptionMode::NotSupported => Encryption::NotSupported,
        };

        let instance = self.config.instance.as_ref().map(|name| {
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            bytes
        });

        let prelogin = PreLogin {
            version: client_version(),
            encryption,
            instance,
            thread_id: Some(process_id()),
            fed_auth_required: self.config.credentials.is_federated().then_some(true),
            mars: self.config.mars,
            ..PreLogin::default()
        };

        let payload = encode_vec(&prelogin)?;
        Ok((
            State::WaitPreLogin,
            Step::Send(OutgoingMessage {
                ty: PacketType::PreLogin,
                payload,
                then_disable_tls: false,
            }),
        ))
    }

    async fn on_prelogin_response(
        &mut self,
        payload: &[u8],
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<(State, Step)> {
        let response: PreLogin = decode_exact(payload)?;
        tracing::debug!(version = %response.version, encryption = ?response.encryption, "PRELOGIN response");

        if response.instance_mismatch() {
            return Err(ConnectorError::protocol("the server is not the requested instance"));
        }

        let negotiated = if self.encryption == NegotiatedEncryption::Strict {
            NegotiatedEncryption::Strict
        } else {
            negotiate_encryption(self.encryption_mode()?, response.encryption)?
        };
        self.encryption = negotiated;
        self.server_prelogin = Some(response);

        match negotiated {
            NegotiatedEncryption::Full | NegotiatedEncryption::LoginOnly => {
                Ok((State::WaitTls, Step::TlsHandshake { prelogin_wrapped: true }))
            }
            NegotiatedEncryption::Strict | NegotiatedEncryption::None => self.send_login(network).await,
        }
    }

    /// SPNs to try, in order: the configured one, or `MSSQLSvc/<host>:<port>` then, for a named instance,
    /// `MSSQLSvc/<host>:<instance>` (registered instead of the port when the instance uses dynamic ports). Over a
    /// named pipe, there is no port: `MSSQLSvc/<host>:<instance>`, or `MSSQLSvc/<host>` for the default instance.
    fn default_spns(&self, credentials: &crate::SspiCredentials) -> Vec<String> {
        if let Some(spn) = &credentials.spn {
            return vec![spn.clone()];
        }
        let host = self.canonical_host.as_ref().unwrap_or(&self.host);
        let by_port = self.port.map(|port| format!("MSSQLSvc/{host}:{port}"));
        let by_instance = match &self.config.instance {
            Some(instance) => Some(format!("MSSQLSvc/{host}:{instance}")),
            None if self.port.is_none() => Some(format!("MSSQLSvc/{host}")),
            None => None,
        };
        by_port.into_iter().chain(by_instance).collect()
    }

    async fn send_login(&mut self, network: &dyn AsyncNetworkClient) -> ConnectorResult<(State, Step)> {
        let config = &self.config;
        let mut login = Login7 {
            tds_version: if self.encryption == NegotiatedEncryption::Strict {
                TdsVersion::V8_0
            } else {
                TdsVersion::V7_4
            },
            packet_size: config.packet_size.min(self.max_packet_size()),
            client_pid: process_id(),
            hostname: config.workstation_id.clone(),
            app_name: config.application_name.clone(),
            server_name: self.host.clone(),
            language: config.language.clone().unwrap_or_default(),
            database: config.database.clone().unwrap_or_default(),
            ..Login7::default()
        };

        if config.application_intent == ApplicationIntent::ReadOnly {
            login.type_flags |= TypeFlags::READ_ONLY_INTENT;
        }

        let echo = self
            .server_prelogin
            .as_ref()
            .and_then(|p| p.fed_auth_required)
            .unwrap_or(false);

        match &config.credentials {
            Credentials::SqlServer { username, password } => {
                login.username.clone_from(username);
                login.password.clone_from(password);
            }
            Credentials::Sspi(credentials) => {
                let mut spns = self.default_spns(credentials).into_iter().peekable();
                loop {
                    let Some(spn) = spns.next() else {
                        return Err(ConnectorError::InvalidState("no SPN to authenticate to"));
                    };
                    let start = || {
                        SspiSession::new(
                            credentials,
                            spn.clone(),
                            &config.workstation_id,
                            Arc::clone(&self.network),
                        )
                    };
                    let mut session = match config.windows_user() {
                        Some(user) => user.run(start)??,
                        None => start()?,
                    };
                    if credentials.channel_binding
                        && let Some(hash) = &self.channel_binding
                    {
                        session.set_channel_binding(hash);
                    }
                    match session.step_async(None, network).await {
                        Ok(output) => {
                            login.sspi = output.token;
                            self.sspi = Some(session);
                            break;
                        }
                        // Kerberos fails locally (the KDC has no such principal), so another form can be tried.
                        Err(error) if error.is_unknown_target() && spns.peek().is_some() => {
                            tracing::debug!(%spn, %error, "SPN unknown to the KDC, trying the next form");
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            Credentials::AccessToken(token) => {
                login.features.push(FeatureExt::FedAuth(FedAuth::SecurityToken {
                    echo,
                    token: utf16_bytes(token),
                    nonce: self.server_prelogin.as_ref().and_then(|p| p.nonce),
                }));
            }
            Credentials::FederatedAuthentication { .. } | Credentials::Entra(_) => {
                if let Some(workflow) = self.config.credentials.fed_auth_workflow() {
                    login.features.push(FeatureExt::FedAuth(FedAuth::Adal {
                        echo,
                        workflow: workflow as u8,
                    }));
                }
            }
        }

        let features = config.features;
        if let Some(data) = &self.recovery {
            login.features.push(FeatureExt::SessionRecovery(data.clone()));
        } else if features.session_recovery || config.connect_retry_count > 0 {
            login.features.push(FeatureExt::SessionRecovery(Vec::new()));
        }
        if features.utf8 {
            login.features.push(FeatureExt::Utf8Support);
        }
        if features.data_classification {
            login.features.push(FeatureExt::DataClassification(2));
        }
        if features.json {
            login.features.push(FeatureExt::JsonSupport(1));
        }
        if features.vector {
            login.features.push(FeatureExt::VectorSupport(1));
        }
        if config.column_encryption.is_some() {
            // Version 1: column encryption without enclave computations.
            login.features.push(FeatureExt::ColumnEncryption(1));
        }
        if features.enhanced_routing {
            login.features.push(FeatureExt::EnhancedRoutingSupport);
        }
        if features.user_agent {
            // The server ignores the extension when the value holds characters outside its allowed set.
            login.features.push(FeatureExt::UserAgent(user_agent()));
        }

        if self.encryption == NegotiatedEncryption::LoginOnly
            && !login.password.is_empty()
            && login.password_end() > DEFAULT_PACKET_SIZE - ironsql_pdu::packet::HEADER_SIZE
        {
            return Err(ConnectorError::config(
                "the workstation id, user name and password are too long for the encrypted packet of a login-only \
                 encryption",
            ));
        }

        let payload = encode_vec(&login)?;
        Ok((
            State::WaitLoginResponse,
            Step::Send(OutgoingMessage {
                ty: PacketType::Login7,
                payload,
                then_disable_tls: self.encryption == NegotiatedEncryption::LoginOnly,
            }),
        ))
    }

    async fn on_login_response(
        &mut self,
        payload: &[u8],
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<(State, Step)> {
        let mut src = ReadCursor::new(payload);
        let mut errors = Vec::new();
        let mut sspi_token = None;
        let mut fed_auth_info = None;

        while !src.is_empty() {
            match self.decoder.decode(&mut src)? {
                Token::LoginAck(ack) => {
                    tracing::debug!(server = %ack.prog_name, version = %ack.tds_version, "LOGINACK");
                    self.decoder.set_version(ack.tds_version);
                    self.accumulated.login_ack = Some(ack);
                }
                Token::EnvChange(change) => self.on_env_change(change)?,
                Token::Info(message) => self.accumulated.messages.push(message),
                Token::Error(message) => errors.push(message),
                Token::FeatureExtAck(acks) => {
                    if let Some(ack) = acks.iter().find(|a| a.id == feature_id::DATA_CLASSIFICATION)
                        && let Some(version) = ack.data.first()
                    {
                        self.decoder.set_data_classification_version(*version);
                    }
                    if acks.iter().any(|a| a.id == feature_id::COLUMN_ENCRYPTION) {
                        self.decoder.set_column_encryption(true);
                    }
                    self.accumulated.features.extend(acks);
                }
                Token::FedAuthInfo(info) => fed_auth_info = Some(info),
                Token::Sspi(token) => sspi_token = Some(token),
                Token::SessionState(state) => self.accumulated.session_state = Some(state),
                Token::Done(done) if done.has_error() && self.accumulated.login_ack.is_none() => {
                    tracing::debug!(?done, "login DONE with error");
                }
                other => tracing::trace!(?other, "ignoring token during login"),
            }
        }

        if self.accumulated.login_ack.is_some() {
            if let (Some(token), Some(session)) = (sspi_token, self.sspi.as_mut()) {
                // Final mutual authentication token.
                if let Err(error) = session.step_async(Some(&token), network).await {
                    tracing::warn!(%error, "SSPI mutual authentication token rejected");
                }
            }
            return Ok((State::Connected, Step::Connected(Box::new(self.take_result()?))));
        }

        if let Some(error) = errors.into_iter().next() {
            return Err(ConnectorError::Login(error));
        }

        if let Some(info) = fed_auth_info {
            if self.config.credentials.fed_auth_workflow().is_none() {
                return Err(ConnectorError::protocol("unexpected FEDAUTHINFO"));
            }
            return Ok((State::WaitFedAuthToken, Step::FedAuthTokenRequired(info)));
        }

        if let Some(token) = sspi_token {
            let session = self
                .sspi
                .as_mut()
                .ok_or_else(|| ConnectorError::protocol("unexpected SSPI token"))?;
            let output = session.step_async(Some(&token), network).await?;
            if output.token.is_empty() {
                // The server sent its final token (such as a Kerberos AP-REP) on its own; LOGINACK follows without
                // anything from the client. An empty SSPI message would make the server drop the connection.
                return Ok((State::WaitLoginResponse, Step::Receive));
            }
            return Ok((
                State::WaitLoginResponse,
                Step::Send(OutgoingMessage {
                    ty: PacketType::Sspi,
                    payload: output.token,
                    then_disable_tls: false,
                }),
            ));
        }

        Err(ConnectorError::protocol("login response without LOGINACK"))
    }

    fn on_env_change(&mut self, change: EnvChange) -> ConnectorResult<()> {
        tracing::debug!(?change, "ENVCHANGE during login");
        let acc = &mut self.accumulated;
        match change {
            EnvChange::PacketSize { new, .. } => {
                if ironsql_pdu::packet::valid_packet_size(new).is_none() {
                    return Err(ConnectorError::protocol(format!(
                        "the server set a packet size of {new} bytes"
                    )));
                }
                acc.packet_size = Some(new);
            }
            EnvChange::Database { new, .. } => acc.database = Some(new),
            EnvChange::Language { new, .. } => acc.language = Some(new),
            EnvChange::SqlCollation { new, .. } => acc.collation = new,
            EnvChange::Routing(info) => acc.routing = Some(info),
            _ => {}
        }
        Ok(())
    }

    fn take_result(&mut self) -> ConnectorResult<ConnectionResult> {
        let mars = self.mars();
        let max_packet_size = self.max_packet_size();
        let requested = self.config.packet_size.min(max_packet_size);
        let packet_size = effective_packet_size(self.accumulated.packet_size.unwrap_or(requested), max_packet_size)
            .unwrap_or(DEFAULT_PACKET_SIZE);
        let acc = core::mem::take(&mut self.accumulated);
        let login_ack = acc
            .login_ack
            .ok_or(ConnectorError::InvalidState("login not acknowledged"))?;
        let enhanced_routing = acc
            .features
            .iter()
            .all(|f| f.id != feature_id::ENHANCED_ROUTING_SUPPORT || f.data != [0]);
        Ok(ConnectionResult {
            login_ack,
            server_version: self.server_prelogin.as_ref().map(|p| p.version).unwrap_or_default(),
            encryption: self.encryption,
            packet_size: u32::try_from(packet_size).unwrap_or(max_packet_size),
            max_packet_size,
            database: acc.database,
            language: acc.language,
            collation: acc.collation,
            features: acc.features,
            messages: acc.messages,
            // A server that turned Enhanced Routing off is not followed to another database ([MS-TDS] 2.2.7.11).
            routing: acc
                .routing
                .filter(|routing| routing.database.is_none() || enhanced_routing),
            session_state: acc.session_state,
            mars,
            server_certificate: None,
            windows_user: self.sspi.as_ref().and_then(SspiSession::windows_user),
        })
    }
}

/// The `USERAGENT` value: letters, digits and `.+_-|` only ([MS-TDS] 2.2.6.4), at most 256 characters.
fn user_agent() -> String {
    let agent = format!(
        "ironsql|{}|{}|{}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    agent
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " .+_-|".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(256)
        .collect()
}

/// Encryption negotiation table of [MS-TDS] 2.2.6.5 (`ENCRYPTION`).
fn negotiate_encryption(client: EncryptionMode, server: Encryption) -> ConnectorResult<NegotiatedEncryption> {
    use NegotiatedEncryption as N;

    match (client, server) {
        (EncryptionMode::Strict, _) => Ok(N::Strict),
        (EncryptionMode::On, Encryption::Off | Encryption::On | Encryption::Required) => Ok(N::Full),
        (EncryptionMode::On, Encryption::NotSupported) => Err(ConnectorError::Encryption(
            "encryption is required but the server does not support it",
        )),
        (EncryptionMode::Off, Encryption::Off) => Ok(N::LoginOnly),
        (EncryptionMode::Off, Encryption::On | Encryption::Required) => Ok(N::Full),
        (EncryptionMode::Off | EncryptionMode::NotSupported, Encryption::NotSupported) => Ok(N::None),
        (EncryptionMode::NotSupported, Encryption::Off) => Ok(N::None),
        (EncryptionMode::NotSupported, Encryption::On | Encryption::Required) => {
            Err(ConnectorError::Encryption("the server requires encryption"))
        }
    }
}

fn client_version() -> PreloginVersion {
    let parse = |s: &str| s.parse::<u16>().unwrap_or(0);
    PreloginVersion {
        major: u8::try_from(parse(env!("CARGO_PKG_VERSION_MAJOR"))).unwrap_or(0),
        minor: u8::try_from(parse(env!("CARGO_PKG_VERSION_MINOR"))).unwrap_or(0),
        build: parse(env!("CARGO_PKG_VERSION_PATCH")),
        sub_build: 0,
    }
}

/// The process id sent in PRELOGIN and LOGIN7; a browser has none.
fn process_id() -> u32 {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        0
    }
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        std::process::id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spn_forms() {
        let sspi = |spn: Option<&str>| crate::SspiCredentials {
            spn: spn.map(str::to_owned),
            ..crate::SspiCredentials::default()
        };
        let mut config = Config::new();
        config.set_server(r"db\SALES").unwrap();
        let connector =
            ClientConnector::new(config, String::from("db"), 49152).with_canonical_host(String::from("db.example.com"));
        assert_eq!(
            connector.default_spns(&sspi(None)),
            ["MSSQLSvc/db.example.com:49152", "MSSQLSvc/db.example.com:SALES"]
        );
        assert_eq!(connector.default_spns(&sspi(Some("HOST/db"))), ["HOST/db"]);

        let connector = ClientConnector::new(Config::new(), String::from("db"), 1433);
        assert_eq!(connector.default_spns(&sspi(None)), ["MSSQLSvc/db:1433"]);
        assert_eq!(connector.with_named_pipe().default_spns(&sspi(None)), ["MSSQLSvc/db"]);

        let mut config = Config::new();
        config.set_server(r"np:db\SALES").unwrap();
        let connector = ClientConnector::new(config, String::from("db"), 1433).with_named_pipe();
        assert_eq!(connector.default_spns(&sspi(None)), ["MSSQLSvc/db:SALES"]);
    }

    #[test]
    fn encryption_table() {
        assert_eq!(
            negotiate_encryption(EncryptionMode::Off, Encryption::Off).ok(),
            Some(NegotiatedEncryption::LoginOnly)
        );
        assert_eq!(
            negotiate_encryption(EncryptionMode::Off, Encryption::Required).ok(),
            Some(NegotiatedEncryption::Full)
        );
        assert!(negotiate_encryption(EncryptionMode::On, Encryption::NotSupported).is_err());
        assert!(negotiate_encryption(EncryptionMode::NotSupported, Encryption::Required).is_err());
    }

    #[test]
    fn starts_with_prelogin() {
        let mut connector = ClientConnector::new(Config::default(), "localhost", 1433);
        let Ok(Step::Send(message)) = connector.step(None) else {
            panic!("expected PRELOGIN");
        };
        assert_eq!(message.ty, PacketType::PreLogin);
        assert!(matches!(connector.step(None), Ok(Step::Receive)));
    }

    #[test]
    fn strict_starts_with_tls() {
        let config = Config {
            encryption: EncryptionMode::Strict,
            ..Config::default()
        };
        let mut connector = ClientConnector::new(config, "localhost", 1433);
        assert!(matches!(
            connector.step(None),
            Ok(Step::TlsHandshake {
                prelogin_wrapped: false
            })
        ));
        connector.tls_established(None).expect("TLS was requested");
        let Ok(Step::Send(message)) = connector.step(None) else {
            panic!("expected PRELOGIN");
        };
        assert_eq!(message.ty, PacketType::PreLogin);
    }

    /// Tells when it is asked for something.
    #[derive(Debug, Default)]
    struct Kdc(core::sync::atomic::AtomicBool);

    impl NetworkClient for Kdc {
        fn send(&self, _request: &sspi::NetworkRequest) -> sspi::Result<Vec<u8>> {
            self.0.store(true, core::sync::atomic::Ordering::Relaxed);
            Err(sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, "no KDC"))
        }
    }

    /// Whatever the encryption, the step that talks to the KDC says so: a driver runs it where it holds nothing up.
    #[test]
    fn says_that_kerberos_may_block() {
        for encryption in [EncryptionMode::NotSupported, EncryptionMode::On, EncryptionMode::Strict] {
            let config = Config {
                encryption,
                credentials: Credentials::Sspi(crate::SspiCredentials {
                    package: crate::SspiPackage::Kerberos,
                    backend: crate::SspiBackend::Portable,
                    username: String::from("alice@EXAMPLE.COM"),
                    password: String::from("Alice-Passw0rd"),
                    kdc_url: Some(String::from("tcp://kdc.example.com")),
                    ..crate::SspiCredentials::default()
                }),
                ..Config::default()
            };
            let kdc = Arc::new(Kdc::default());
            let network = Arc::clone(&kdc);
            let mut connector = ClientConnector::new(config, "db.example.com", 1433).with_network_client(network);
            let prelogin = encode_vec(&PreLogin {
                encryption: match encryption {
                    EncryptionMode::NotSupported => Encryption::NotSupported,
                    _ => Encryption::On,
                },
                ..PreLogin::default()
            })
            .unwrap();
            let mut input = None;
            loop {
                let may_block = connector.may_block();
                let step = connector.step(input.take());
                if kdc.0.load(core::sync::atomic::Ordering::Relaxed) {
                    assert!(step.is_err());
                    assert!(may_block, "{encryption:?}");
                    break;
                }
                match step.unwrap() {
                    Step::TlsHandshake { .. } => connector.tls_established(None).unwrap(),
                    Step::Receive => input = Some(prelogin.as_slice()),
                    Step::Send(_) => {}
                    other => panic!("{encryption:?}: {other:?}"),
                }
            }
        }
    }

    /// Runs a SQL Server login without encryption up to the login response, and returns the connector's answer to
    /// `response`.
    fn login_with_response(response: &[u8]) -> ConnectorResult<Step> {
        let config = Config {
            encryption: EncryptionMode::NotSupported,
            ..Config::default()
        };
        let mut connector = ClientConnector::new(config, "localhost", 1433);
        assert!(matches!(connector.step(None), Ok(Step::Send(_))));
        assert!(matches!(connector.step(None), Ok(Step::Receive)));
        let prelogin = encode_vec(&PreLogin {
            encryption: Encryption::NotSupported,
            ..PreLogin::default()
        })
        .unwrap();
        let Ok(Step::Send(login)) = connector.step(Some(&prelogin)) else {
            panic!("expected LOGIN7");
        };
        assert_eq!(login.ty, PacketType::Login7);
        assert!(matches!(connector.step(None), Ok(Step::Receive)));
        connector.step(Some(response))
    }

    /// The packet size asked for in LOGIN7, and used once the server grants `granted` (or says nothing).
    #[test]
    fn packet_size_fits_the_encryption() {
        use EncryptionMode::{NotSupported, Off, On, Strict};

        for (mode, mars, over_tls, requested, granted, asked, used) in [
            (NotSupported, false, false, 32_767, None, 32_767, 32_767),
            (NotSupported, true, false, 32_767, Some(32_767), 32_767, 32_767),
            (NotSupported, false, true, 32_767, Some(32_767), 16_383, 16_383),
            (Off, false, false, 32_767, Some(32_576), 32_767, 32_576),
            (On, false, false, 32_767, None, 16_383, 16_383),
            (On, false, false, 16_384, Some(16_384), 16_383, 16_383),
            (On, false, false, 16_383, Some(16_192), 16_383, 16_192),
            (On, true, false, 32_767, Some(32_767), 16_368, 16_368),
            (On, true, false, 8_000, Some(8_000), 8_000, 8_000),
            (Strict, false, false, 32_767, Some(16_384), 16_383, 16_383),
            (Strict, true, false, 16_383, None, 16_368, 16_368),
            // Not a packet size: the server's default.
            (On, false, false, 0, None, 0, 4_096),
        ] {
            let case = format!("{mode:?} mars={mars} over_tls={over_tls} {requested} {granted:?}");
            let config = Config {
                encryption: mode,
                mars,
                packet_size: requested,
                ..Config::default()
            };
            let mut connector = ClientConnector::new(config, "localhost", 1433).with_tls_transport(over_tls);
            if mode == Strict {
                assert!(matches!(connector.step(None), Ok(Step::TlsHandshake { .. })));
                connector.tls_established(None).unwrap();
            }
            assert!(matches!(connector.step(None), Ok(Step::Send(_))));
            let prelogin = encode_vec(&PreLogin {
                encryption: match mode {
                    NotSupported => Encryption::NotSupported,
                    Off => Encryption::Off,
                    On | Strict => Encryption::On,
                },
                mars,
                ..PreLogin::default()
            })
            .unwrap();
            let mut step = connector.step(Some(&prelogin)).unwrap();
            if matches!(step, Step::TlsHandshake { .. }) {
                connector.tls_established(None).unwrap();
                step = connector.step(None).unwrap();
            }
            let Step::Send(message) = step else {
                panic!("expected LOGIN7: {case}");
            };
            let login: Login7 = decode_exact(&message.payload).unwrap();
            assert_eq!(login.packet_size, asked, "{case}");

            let Ok(Step::Connected(result)) = connector.step(Some(&login_response(granted))) else {
                panic!("the login is accepted: {case}");
            };
            assert_eq!(result.packet_size, used, "{case}");
            // A later change is limited the same way.
            assert_eq!(
                result.effective_packet_size(32_767),
                usize::try_from(result.max_packet_size).ok(),
                "{case}"
            );
            assert_eq!(result.effective_packet_size(4_096), Some(4_096), "{case}");
            assert_eq!(result.effective_packet_size(0), None, "{case}");
        }
    }

    fn login_response(packet_size: impl Into<Option<u32>>) -> Vec<u8> {
        let mut dst = ironsql_core::WriteBuf::new();
        LoginAck {
            interface: 1,
            tds_version: TdsVersion::V7_4,
            prog_name: String::from("Microsoft SQL Server"),
            major: 16,
            minor: 0,
            build: 1000,
        }
        .encode(&mut dst)
        .unwrap();
        if let Some(new) = packet_size.into() {
            EnvChange::PacketSize { old: 4096, new }.encode(&mut dst).unwrap();
        }
        ironsql_pdu::token::Done::default().encode(&mut dst);
        dst.into_inner()
    }

    #[test]
    fn packet_size_out_of_bounds_is_refused() {
        // A packet size the client cannot frame packets with (0 divides by zero, below 8 underflows, above 32767
        // does not fit the header).
        for size in [0, 8, 511, 32_768, u32::MAX] {
            assert!(
                login_with_response(&login_response(size)).is_err(),
                "packet size {size}"
            );
        }
        let Ok(Step::Connected(result)) = login_with_response(&login_response(8000)) else {
            panic!("expected a connection");
        };
        assert_eq!(result.packet_size, 8000);
    }

    #[test]
    fn debug_hides_the_federated_token() {
        let mut connector = ClientConnector::new(Config::default(), "db", 1433);
        connector.state = State::WaitFedAuthToken;
        connector.provide_fed_auth_token("secret").unwrap();
        let text = format!("{connector:?}");
        // As UTF-16.
        assert!(!text.contains("115, 0, 101, 0, 99, 0"), "{text}");
        assert!(text.contains("SendFedAuthToken"), "{text}");
    }
}
