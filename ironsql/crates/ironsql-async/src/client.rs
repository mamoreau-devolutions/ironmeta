//! The client: connection sequence and requests over any futures stream.

use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use futures_util::io::AsyncWriteExt as _;
use ironsql_connector::column_encryption::{
    ParameterEncryption, describe_parameter_encryption, executesql_statement, plaintext_columns,
};
use ironsql_connector::config::DEFAULT_PORT;
use ironsql_connector::entra::AuthenticationParameters;
use ironsql_connector::network::{AsyncNetworkClient, LocalBoxFuture};
use ironsql_connector::{
    ClientConnector, Config, ConnectionResult, Credentials, EncryptionMode, SessionRecovery, Step,
};
use ironsql_core::{ReadCursor, encode_vec};
use ironsql_pdu::headers::{AllHeaders, QueryNotification};
use ironsql_pdu::packet::{PacketStatus, PacketType};
use ironsql_pdu::params::{ToSql, sp_executesql};
use ironsql_pdu::row::Row;
use ironsql_pdu::rpc::{RpcCall, RpcRequest};
use ironsql_pdu::sql_batch::SqlBatch;
use ironsql_pdu::tm::{IsolationLevel, TmRequest, TransactionManagerRequest};
use ironsql_pdu::token::{ColumnMetadata, DoneStatus, EnvChange, ReturnValue, ServerMessage, Token, TokenDecoder};
use ironsql_pdu::types::SqlValue;

use crate::framed::PreloginFramed;
use crate::mars::Mux;
use crate::tls::{TlsConnector, TlsOptions};
use crate::transport::{BoxStream, PacketIo, Stream, Transport};
use crate::{Error, Result};

/// How to connect, beyond the [`Config`].
#[derive(Default, Clone, Copy)]
pub struct ConnectOptions<'a> {
    /// Runs TLS handshakes; needed unless encryption is off (`Encrypt=NotSupported`) or the transport is TLS.
    pub tls: Option<&'a dyn TlsConnector>,
    /// Sends Kerberos requests to the KDC without blocking (`fetch` to a KDC proxy in a browser). Without it, the
    /// connector's blocking client is used, which a browser does not have. Windows' own library blocks either way
    /// (`SspiBackend::System`, also by default for the current user): it finds the KDC by itself.
    pub network: Option<&'a dyn AsyncNetworkClient>,
    /// The stream already is TLS to the server, such as a Devolutions Gateway `/jet/fwd/tls` WebSocket: with
    /// strict encryption (TDS 8.0, TLS before PRELOGIN), the client sends TDS on it directly. Whatever runs that TLS
    /// must put each write of the client in a TLS record of its own: SQL Server reads one TDS packet per record. The
    /// client writes one packet at a time, and keeps them small enough.
    pub transport_is_tls: bool,
    /// A trusted certificate (PEM or DER) for the server: its CA, or its own certificate.
    pub ca_certificate: Option<&'a [u8]>,
    /// Acquires the Microsoft Entra ID token of a `Credentials::Entra` login (`Authentication=ActiveDirectory...`)
    /// once the server named its authority and resource.
    pub token_source: Option<&'a dyn TokenSource>,
}

/// Acquires Microsoft Entra ID tokens, such as a page's MSAL.js: SqlClient's `SqlAuthenticationProvider`.
pub trait TokenSource {
    fn token(&self, parameters: AuthenticationParameters) -> LocalBoxFuture<'_, Result<String>>;
}

impl core::fmt::Debug for ConnectOptions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("tls", &self.tls.is_some())
            .field("network", &self.network.is_some())
            .field("transport_is_tls", &self.transport_is_tls)
            .field("ca_certificate", &self.ca_certificate.is_some())
            .field("token_source", &self.token_source.is_some())
            .finish()
    }
}

/// A result set.
#[derive(Debug, Clone)]
pub struct ResultSet {
    pub columns: Arc<[ColumnMetadata]>,
    pub rows: Vec<Row>,
}

/// Everything a request returned, read to its end.
#[derive(Debug, Clone, Default)]
pub struct Results {
    pub result_sets: Vec<ResultSet>,
    /// Rows affected, for each statement that reported a count.
    pub row_counts: Vec<u64>,
    /// The return status of the last procedure called.
    pub return_status: Option<i32>,
    /// Output parameters.
    pub output: Vec<ReturnValue>,
    /// Informational messages (PRINT, warnings).
    pub messages: Vec<ServerMessage>,
}

impl Results {
    /// The rows of the first result set.
    pub fn into_rows(self) -> Vec<Row> {
        self.result_sets
            .into_iter()
            .next()
            .map(|set| set.rows)
            .unwrap_or_default()
    }

    /// The first row of the first result set.
    pub fn into_row(self) -> Option<Row> {
        self.into_rows().into_iter().next()
    }

    /// The total number of rows affected.
    pub fn total(&self) -> u64 {
        self.row_counts.iter().sum()
    }
}

/// A connection to SQL Server over a futures stream: any runtime, any transport, WebAssembly. Nothing is spawned,
/// and there are no timers: wrap calls in the caller's timeouts.
pub struct Client {
    pub(crate) io: PacketIo,
    info: ConnectionResult,
    config: Config,
    pub(crate) decoder: TokenDecoder,
    /// The transaction descriptor, shared by the MARS sessions of a connection (they share its transaction).
    transaction: Rc<Cell<u64>>,
    /// The multiplexed connection, when MARS is enabled.
    mux: Option<Mux>,
    database: Option<String>,
    notification: Option<QueryNotification>,
    /// What `sp_describe_parameter_encryption` said about the parameters of the next request.
    parameter_encryption: Option<ParameterEncryption>,
    /// The response being read.
    reader: Reader,
    /// An attention was sent and its acknowledgement is not yet read.
    attention_pending: bool,
    /// Counts requests, so that a [`DetachedStream`] attaches only to its own response.
    requests: u64,
    /// A bulk load was started and not finished: the next request abandons it first.
    pub(crate) writing: Option<PacketType>,
    /// Prepared statements on this connection: statement id → (handle, parameter declarations).
    pub(crate) prepared: HashMap<u64, (i32, String)>,
    /// The `sp_prepexec` of the next request, whose handle its response carries.
    pub(crate) next_prepare: Option<(u64, String)>,
    /// The `sp_prepexec` of the response being read.
    pending_prepare: Option<(u64, String)>,
    /// The next request resets the session state (`RESETCONNECTION`).
    reset_pending: bool,
    /// Session state to restore on a new connection, when the server supports session recovery.
    recovery: Option<SessionRecovery>,
    /// The server closed the connection while it was idle (seen by [`Client::check_alive`]): nothing was lost.
    closed_idle: bool,
    reconnections: u32,
    /// Opens new connections to recover the session automatically (see [`Client::set_reconnector`]).
    reconnector: Option<Rc<dyn Reconnector>>,
}

/// Opens connections for automatic session recovery ([`Client::set_reconnector`]), as `ConnectRetryCount` does in
/// SqlClient: a request that finds the connection closed while idle gets a new one, with the session restored.
pub trait Reconnector {
    /// Opens a stream to the same server, or through the same gateway route (a new WebSocket, say). It may wait
    /// first: between attempts, [`Config::connect_retry_interval`] is what the connection string asked for. A TCP socket
    /// should have `TCP_NODELAY` set (see [`Client::connect`]).
    fn open(&self) -> LocalBoxFuture<'_, io::Result<BoxStream>>;

    /// The options of the handshake on that stream.
    fn options(&self) -> ConnectOptions<'_>;
}

/// The response being read: received bytes not decoded yet.
#[derive(Debug, Default)]
struct Reader {
    buf: Vec<u8>,
    pos: usize,
    /// The last packet of the response was read.
    eom: bool,
    /// A response is being read (a stream was dropped before its end, say): it is read to its end before the next
    /// request.
    active: bool,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("host", &self.config.host)
            .field("database", &self.database)
            .field("transaction", &self.transaction.get())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Logs in over `stream`, which the caller connected to the server (or to a gateway that forwards to it).
    /// `config.host` and `config.port` name the server for TLS and SPNs. Routing is not followed: it is
    /// [`Error::Routed`] (see [`Client::connect_following`]).
    ///
    /// Each TDS packet is a write of its own. On a TCP socket, set `TCP_NODELAY`: with Nagle's algorithm, the packets of a
    /// request wait for the server's delayed acknowledgements.
    pub async fn connect<S: Stream + 'static>(
        stream: S,
        mut config: Config,
        options: ConnectOptions<'_>,
    ) -> Result<Self> {
        config.keep_current_user()?;
        let (mut io, info) = handshake(Box::new(stream), &config, options, None).await?;
        let decoder = decoder_for(&info);
        // With MARS, SMP starts once the login completes ([MC-SMP] 2.1).
        let mux = if info.mars {
            let mux = Mux::start(core::mem::replace(&mut io.transport, Transport::Closed));
            io.transport = Transport::Mars(mux.open()?);
            Some(mux)
        } else {
            None
        };
        Ok(Self {
            io,
            database: info.database.clone(),
            recovery: mux.is_none().then(|| SessionRecovery::from_login(&info)).flatten(),
            info,
            config,
            decoder,
            transaction: Rc::new(Cell::new(0)),
            mux,
            notification: None,
            parameter_encryption: None,
            reader: Reader::default(),
            attention_pending: false,
            requests: 0,
            writing: None,
            prepared: HashMap::new(),
            next_prepare: None,
            pending_prepare: None,
            reset_pending: false,
            closed_idle: false,
            reconnections: 0,
            reconnector: None,
        })
    }
}

/// The token decoder for what the login negotiated.
fn decoder_for(info: &ConnectionResult) -> TokenDecoder {
    let mut decoder = TokenDecoder::new(info.tds_version());
    decoder.set_data_classification_version(info.data_classification_version());
    decoder.set_column_encryption(info.column_encryption_version() > 0);
    decoder
}

/// PRELOGIN, TLS and LOGIN7 over `stream`, with the SESSIONRECOVERY data of a recovery login when given.
async fn handshake(
    stream: BoxStream,
    config: &Config,
    options: ConnectOptions<'_>,
    recovery: Option<&[u8]>,
) -> Result<(PacketIo, ConnectionResult)> {
    {
        let port = config.port.unwrap_or(DEFAULT_PORT);
        let tls_options = TlsOptions {
            server_name: config.tls_server_name().to_owned(),
            trust_server_certificate: config.accepts_any_certificate(),
            ca_certificate: options.ca_certificate.map(<[u8]>::to_vec),
            pinned_sha256: config.server_certificate_sha256,
            alpn_tds8: config.encryption == EncryptionMode::Strict,
            prelogin_wrapped: false,
        };
        let mut connector = ClientConnector::new(config.clone(), config.host.clone(), port)
            .with_tls_transport(options.transport_is_tls);
        if let Some(data) = recovery {
            connector = connector.with_session_recovery(data.to_vec());
        }
        let mut io = PacketIo::new(stream);
        let mut input: Option<Vec<u8>> = None;
        let mut server_certificate = None;
        let info = loop {
            let step = match options.network {
                Some(network) => connector.step_async(input.take().as_deref(), network).await?,
                None => connector.step(input.take().as_deref())?,
            };
            match step {
                Step::Send(message) => {
                    if message.then_disable_tls {
                        io.send_then_disable_tls(message.ty, &message.payload).await?;
                    } else {
                        io.send(message.ty, &message.payload, PacketStatus::empty()).await?;
                    }
                }
                Step::Receive => {
                    input = Some(
                        io.read_message(ironsql_connector::connector::MAX_LOGIN_RESPONSE_LEN)
                            .await?,
                    )
                }
                Step::TlsHandshake { prelogin_wrapped } => {
                    if !prelogin_wrapped && options.transport_is_tls {
                        if config.server_certificate_sha256.is_some() {
                            // The transport's TLS (a gateway's) is not ours to check.
                            return Err(Error::Usage(String::from(
                                "a pinned server certificate cannot be checked over a transport that already is TLS",
                            )));
                        }
                        connector.tls_established(None)?;
                        continue;
                    }
                    let connector_tls = options.tls.ok_or_else(|| {
                        Error::Usage(String::from(
                            "the connection needs TLS: give a TlsConnector, or turn encryption off",
                        ))
                    })?;
                    let Transport::Plain(plain) = core::mem::replace(&mut io.transport, Transport::Closed) else {
                        return Err(Error::Protocol(String::from("TLS is already established")));
                    };
                    let options = TlsOptions {
                        prelogin_wrapped,
                        ..tls_options.clone()
                    };
                    let tls = connector_tls
                        .connect(PreloginFramed::new(plain, prelogin_wrapped), &options)
                        .await?;
                    server_certificate = tls.peer_certificate();
                    io.transport = Transport::Tls(tls);
                    // Extended Protection: the certificate's `tls-server-end-point` binding, used when the
                    // configuration asks for channel binding.
                    let binding = server_certificate
                        .as_deref()
                        .map(ironsql_connector::certificate::tls_server_end_point);
                    connector.tls_established(binding)?;
                }
                Step::FedAuthTokenRequired(info) => {
                    let (Credentials::Entra(credentials), Some(source)) = (&config.credentials, options.token_source)
                    else {
                        return Err(Error::Usage(String::from(
                            "the server asks for a Microsoft Entra ID token: use an access token, or \
                             Authentication=ActiveDirectory... with a token source",
                        )));
                    };
                    let parameters = AuthenticationParameters::new(credentials, &info, config);
                    let token = source.token(parameters).await?;
                    connector.provide_fed_auth_token(&token)?;
                }
                Step::Connected(mut result) => {
                    result.server_certificate = server_certificate.take();
                    break *result;
                }
            }
        };
        if let Some(routing) = info.routing {
            let _ = io.transport.close().await;
            return Err(Error::Routed(routing));
        }
        io.packet_size = usize::try_from(info.packet_size).unwrap_or(io.packet_size);
        Ok((io, info))
    }
}

impl Client {
    /// Connects with `open`, which opens a stream to the server `config` names (its host and port), and follows the
    /// server's routing redirections, up to `config.max_redirections`: each opens a stream to the server routed to.
    /// Through a gateway, `open` gets the gateway's route to that server. It should set `TCP_NODELAY` on a TCP socket (see
    /// [`Client::connect`]).
    pub async fn connect_following<S, F, Fut>(
        mut config: Config,
        options: ConnectOptions<'_>,
        mut open: F,
    ) -> Result<Self>
    where
        S: Stream + 'static,
        F: FnMut(&Config) -> Fut,
        Fut: Future<Output = Result<S>>,
    {
        config.keep_current_user()?;
        let mut redirections = 0u8;
        loop {
            let stream = open(&config).await?;
            match Self::connect(stream, config.clone(), options).await {
                Err(Error::Routed(routing)) => {
                    redirections += 1;
                    if redirections > config.max_redirections {
                        return Err(Error::Protocol(String::from("too many routing redirections")));
                    }
                    config.follow_routing(&routing);
                }
                result => return result,
            }
        }
    }

    /// Login information: server version, negotiated encryption, packet size, features.
    pub fn connection_info(&self) -> &ConnectionResult {
        &self.info
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The current database, as last reported by the server.
    pub fn database(&self) -> Option<&str> {
        self.database.as_deref()
    }

    /// `true` while the transport is encrypted by this client.
    pub fn is_encrypted(&self) -> bool {
        self.io.transport.is_tls()
    }

    /// The current transaction descriptor (0 outside of a transaction).
    pub fn transaction_descriptor(&self) -> u64 {
        self.transaction.get()
    }

    /// `true` when the connection runs MARS (`MultipleActiveResultSets=true`, and the server agreed).
    pub fn is_mars(&self) -> bool {
        self.mux.is_some()
    }

    /// Whether somebody has another session of the connection, which goes on without this one.
    pub(crate) fn is_shared(&self) -> bool {
        self.mux.as_ref().is_some_and(Mux::is_shared)
    }

    /// Opens another session on this MARS connection: a `Client` that runs its own requests while other sessions
    /// read theirs, in the same transaction. Nothing runs in the background: a session's bytes move while one
    /// of the connection's sessions is polled. The connection closes with its last session.
    pub fn new_session(&self) -> Result<Self> {
        let mux = self.mux.as_ref().ok_or_else(|| {
            Error::Usage(String::from(
                "MARS is not enabled on this connection: set MultipleActiveResultSets=true",
            ))
        })?;
        let io = PacketIo::with_transport(Transport::Mars(mux.open()?), self.io.packet_size);
        let mut decoder = TokenDecoder::new(self.info.tds_version());
        decoder.set_data_classification_version(self.info.data_classification_version());
        decoder.set_column_encryption(self.info.column_encryption_version() > 0);
        Ok(Self {
            io,
            info: self.info.clone(),
            config: self.config.clone(),
            decoder,
            transaction: Rc::clone(&self.transaction),
            mux: Some(mux.clone()),
            database: self.database.clone(),
            notification: None,
            parameter_encryption: None,
            reader: Reader::default(),
            attention_pending: false,
            requests: 0,
            writing: None,
            prepared: HashMap::new(),
            next_prepare: None,
            pending_prepare: None,
            reset_pending: false,
            recovery: None,
            closed_idle: false,
            reconnections: 0,
            reconnector: None,
        })
    }

    /// Runs a batch without parameters, which may hold several statements and return several result sets.
    pub async fn simple_query(&mut self, sql: &str) -> Result<Results> {
        self.simple_query_stream(sql).await?.into_results().await
    }

    /// Like [`Client::simple_query`], but the response is read as it arrives: see [`QueryStream`].
    pub async fn simple_query_stream(&mut self, sql: &str) -> Result<QueryStream<'_>> {
        self.prepare_request().await?;
        let payload = encode_vec(&SqlBatch {
            headers: self.request_headers(),
            sql: sql.into(),
        })?;
        self.start(PacketType::SqlBatch, &payload).await
    }

    /// Like [`Client::query`], but the response is read as it arrives: see [`QueryStream`].
    pub async fn query_stream(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<QueryStream<'_>> {
        if params.is_empty() {
            return self.simple_query_stream(sql).await;
        }
        let mut call = sp_executesql(sql, params);
        self.encrypt_parameters(&mut call).await?;
        self.rpc_stream(call).await
    }

    /// Like [`Client::rpc`], but the response is read as it arrives: see [`QueryStream`].
    pub async fn rpc_stream(&mut self, call: RpcCall<'_>) -> Result<QueryStream<'_>> {
        self.prepare_request().await?;
        let payload = encode_vec(&RpcRequest {
            headers: self.request_headers(),
            calls: vec![call],
        })?;
        self.start(PacketType::Rpc, &payload).await
    }

    /// Runs a query; parameters are referenced as `@P1`, `@P2`, ... and sent with `sp_executesql`.
    pub async fn query(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<Results> {
        if params.is_empty() {
            return self.simple_query(sql).await;
        }
        let mut call = sp_executesql(sql, params);
        self.encrypt_parameters(&mut call).await?;
        self.rpc(call).await
    }

    /// Always Encrypted: asks the server which parameters of an `sp_executesql` call target encrypted columns
    /// (`sp_describe_parameter_encryption`) and encrypts them. Nothing happens without column encryption.
    pub async fn encrypt_parameters(&mut self, call: &mut RpcCall<'_>) -> Result<()> {
        let Some(encryption) = self.config.column_encryption.clone() else {
            return Ok(());
        };
        if self.info.column_encryption_version() == 0 {
            return Ok(());
        }
        let Some((sql, declarations)) = executesql_statement(call) else {
            return Ok(());
        };
        let notification = self.notification.take();
        let described = self.rpc(describe_parameter_encryption(&sql, &declarations)).await;
        self.notification = notification;
        let described = described?;
        let rows = |index: usize| -> Vec<Vec<SqlValue>> {
            described
                .result_sets
                .get(index)
                .map(|set| set.rows.iter().map(|row| row.values().to_vec()).collect())
                .unwrap_or_default()
        };
        let plan = ParameterEncryption::from_results(&rows(0), &rows(1))?;
        encryption.encrypt_parameters(call, &plan)?;
        // Kept for the response: encrypted output parameters are decrypted with the keys it names.
        self.parameter_encryption = Some(plan);
        Ok(())
    }

    /// Runs statements and returns the total number of rows affected.
    pub async fn execute(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<u64> {
        Ok(self.query(sql, params).await?.total())
    }

    /// Calls a stored procedure (or a system procedure by id).
    pub async fn rpc(&mut self, call: RpcCall<'_>) -> Result<Results> {
        self.rpc_stream(call).await?.into_results().await
    }

    pub async fn begin_transaction(&mut self, isolation_level: IsolationLevel) -> Result<()> {
        self.transaction_request(TmRequest::BeginXact {
            isolation_level,
            name: String::new(),
        })
        .await
    }

    pub async fn commit(&mut self) -> Result<()> {
        self.transaction_request(TmRequest::CommitXact {
            name: String::new(),
            begin_after: None,
        })
        .await
    }

    /// Sets a savepoint in the current transaction.
    pub async fn save_transaction(&mut self, name: &str) -> Result<()> {
        self.transaction_request(TmRequest::SaveXact { name: name.to_owned() })
            .await
    }

    /// Rolls back to a savepoint; the transaction goes on.
    pub async fn rollback_to(&mut self, name: &str) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: name.to_owned(),
            begin_after: None,
        })
        .await
    }

    pub async fn rollback(&mut self) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: String::new(),
            begin_after: None,
        })
        .await
    }

    async fn transaction_request(&mut self, request: TmRequest) -> Result<()> {
        self.prepare_request().await?;
        let payload = encode_vec(&TransactionManagerRequest {
            headers: self.headers(),
            request,
        })?;
        self.start(PacketType::TransactionManager, &payload)
            .await?
            .into_results()
            .await
            .map(|_| ())
    }

    /// Resets the session state (like `sp_reset_connection`) with the next request, as connection pools do:
    /// temporary tables, `SET` options, an open transaction and prepared statements are gone. Statements
    /// prepared on the connection are prepared again when they next run.
    pub fn reset_connection(&mut self) {
        self.reset_pending = true;
        self.prepared.clear();
        self.next_prepare = None;
        // The reset ends any transaction, so the next request must not name it.
        self.transaction.set(0);
    }

    /// Whether the connection holds locks until it is reset or closed: in a transaction, or in a bulk insert that was
    /// given up.
    pub(crate) fn holds_locks(&self) -> bool {
        self.transaction_descriptor() != 0 || self.writing.is_some()
    }

    /// Clears what a pooled connection's user set on it, so that the next one does not get it: the session is reset,
    /// and nothing is left for "the next request".
    pub(crate) fn recycle(&mut self) {
        self.reset_connection();
        self.notification = None;
        self.parameter_encryption = None;
    }

    /// `true` once the connection can no longer be used: an I/O, framing or decoding error happened, or a request
    /// was abandoned while it was being written. Such a connection must be dropped.
    pub fn is_broken(&self) -> bool {
        self.io.is_broken()
    }

    /// `true` while a response has not been read to its end (a dropped stream, or a cancellation not yet
    /// acknowledged), or a bulk load was left unfinished.
    pub(crate) fn has_pending_response(&self) -> bool {
        self.reader.active || self.attention_pending || self.writing.is_some()
    }

    /// Checks, without waiting, that the connection still works: `false` once it is broken, or when the server
    /// closed it while it was idle (a restart, a failover, a killed session, an idle timeout on the way). A
    /// connection closed while idle lost nothing, and [`Client::recover`] can replace it.
    ///
    /// The check reads nothing it would have to keep: it looks for the end of the stream, which an idle connection
    /// only receives when it is closed.
    pub fn check_alive(&mut self) -> bool {
        if self.has_pending_response() {
            // Data is expected: reading the response tells.
            return !self.is_broken();
        }
        if self.is_broken() {
            return false;
        }
        if self.io.poll_idle() {
            return true;
        }
        self.closed_idle = true;
        false
    }

    /// How many times the connection was replaced with its session restored ([`Client::recover`]).
    pub fn reconnections(&self) -> u32 {
        self.reconnections
    }

    /// `true` when [`Client::recover`] can restore the session on a new connection: the server closed this one
    /// while it was idle ([`Client::check_alive`]) or it still works, the server supports session recovery and
    /// marked the session state recoverable, and no transaction is open. MARS connections are not recovered. One of
    /// the current Windows user logs in again as the user it was opened for.
    ///
    /// A connection that failed while in use is not: the end of its last response, which may have changed the
    /// session, could be missing.
    pub fn is_recoverable(&self) -> bool {
        self.mux.is_none()
            && (!self.is_broken() || self.closed_idle)
            && !self.has_pending_response()
            && self.transaction.get() == 0
            && self.recovery.as_ref().is_some_and(SessionRecovery::is_recoverable)
    }

    /// Replaces the connection with one over `stream`, which the caller opened to the same server (or through the
    /// same gateway route), and restores the session on it ([MS-TDS] 2.2.6.4 session recovery): the database,
    /// language, collation and SET options come back, temporary tables and session variables of the server
    /// side too while the server keeps them. Prepared statements are prepared again when next used.
    ///
    /// Nothing is retried, and nothing is sent again: a request that failed is the caller's to repeat. Retries
    /// and the delay between them are the caller's ([`Config::connect_retry_count`] and
    /// [`Config::connect_retry_interval`] say what the connection string asked for).
    pub async fn recover<S: Stream + 'static>(&mut self, stream: S, options: ConnectOptions<'_>) -> Result<()> {
        if !self.is_recoverable() {
            return Err(Error::Usage(String::from(
                "the session cannot be recovered: see Client::is_recoverable",
            )));
        }
        let Some(recovery) = self.recovery.as_mut() else {
            return Err(Error::Closed);
        };
        if self.reset_pending {
            // The reset was not sent: the new session starts as the first one did.
            recovery.reset();
        }
        let data = recovery
            .feature_data()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let (io, info) = handshake(Box::new(stream), &self.config, options, Some(&data)).await?;
        if info.tds_version() != self.info.tds_version() {
            // [MS-TDS] 2.2.6.4: the recovered connection keeps the TDS version.
            return Err(Error::Protocol(String::from(
                "the server recovered the session with another TDS version",
            )));
        }
        if info.encryption != self.info.encryption {
            return Err(Error::Protocol(String::from(
                "the server recovered the session with another encryption",
            )));
        }
        if info
            .feature(ironsql_pdu::login7::feature_id::SESSION_RECOVERY)
            .is_none()
        {
            // A session of its own: that is what a reset asks for, but the database and the settings of this one are lost.
            if !self.reset_pending {
                return Err(Error::Protocol(String::from("the server did not recover the session")));
            }
            self.recovery = None;
        }
        let old = core::mem::replace(&mut self.io, io);
        drop(old);
        self.decoder = decoder_for(&info);
        self.reader = Reader::default();
        self.attention_pending = false;
        self.database = info.database.clone();
        self.info = info;
        self.reset_pending = false;
        self.closed_idle = false;
        self.writing = None;
        self.prepared.clear();
        self.next_prepare = None;
        self.pending_prepare = None;
        self.reconnections += 1;
        Ok(())
    }

    /// Recovers the session automatically when a request finds the connection closed while idle: with a
    /// `reconnector`, each request first checks the connection ([`Client::check_alive`]); when the server closed it
    /// (a restart, a failover, a killed session, an idle timeout on the way) and the session is recoverable
    /// ([`Client::is_recoverable`]), the client opens a new one and restores the session ([`Client::recover`]),
    /// up to [`Config::connect_retry_count`] times, before sending the request. A connection that fails during a
    /// request is not replaced: the request's error is returned. [`Client::reconnections`] counts recoveries.
    pub fn set_reconnector(&mut self, reconnector: impl Reconnector + 'static) {
        self.reconnector = Some(Rc::new(reconnector));
    }

    /// Makes the connection ready for a request: replaces one closed while idle, and finishes reading the previous
    /// response. The request is encoded after that, as both may change the transaction it must name and the
    /// statements that are prepared.
    pub(crate) async fn prepare_request(&mut self) -> Result<()> {
        self.reconnect_if_closed().await?;
        if self.is_broken() {
            // The next bytes on the wire belong to an earlier message.
            return Err(Error::Closed);
        }
        self.finish_response().await?;
        if self.reset_pending {
            // What the previous response brought since `reset_connection` ends with the reset too.
            self.prepared.clear();
            self.transaction.set(0);
        }
        Ok(())
    }

    /// Before a request: replaces a connection the server closed while idle (see [`Client::set_reconnector`]).
    async fn reconnect_if_closed(&mut self) -> Result<()> {
        let Some(reconnector) = self.reconnector.clone() else {
            return Ok(());
        };
        if self.has_pending_response() || self.check_alive() || !self.is_recoverable() {
            return Ok(());
        }
        let mut last = Error::Closed;
        for attempt in 0..self.config.connect_retry_count {
            tracing::debug!(attempt, "the connection was closed while idle: recovering the session");
            match reconnector.open().await {
                Ok(stream) => match self.recover(stream, reconnector.options()).await {
                    Ok(()) => return Ok(()),
                    Err(error) => last = error,
                },
                Err(error) => last = Error::Io(error),
            }
        }
        Err(last)
    }

    /// Ends what a previous user left: cancels a response not read to its end, abandons an unfinished bulk load.
    pub(crate) async fn settle(&mut self) -> Result<()> {
        if self.reader.active && self.writing.is_none() {
            self.cancel_response().await?;
        }
        self.finish_response().await
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<()> {
        self.io.transport.close().await?;
        Ok(())
    }

    fn headers(&self) -> AllHeaders {
        AllHeaders::with_transaction(self.transaction.get())
    }

    /// Subscribes the next query or procedure call to a query notification ([MS-TDS] 2.2.5.3.1): SQL Server sends a
    /// message to the Service Broker service of `notification.ssb_deployment` when the results of its queries
    /// change.
    pub fn subscribe_next(&mut self, notification: QueryNotification) {
        self.notification = Some(notification);
    }

    /// The headers of a query or procedure call: with the query notification subscription, if one is pending.
    pub(crate) fn request_headers(&mut self) -> AllHeaders {
        AllHeaders {
            query_notification: self.notification.take(),
            ..self.headers()
        }
    }

    /// Sends a request; its response is read through the returned stream.
    pub(crate) async fn start(&mut self, ty: PacketType, payload: &[u8]) -> Result<QueryStream<'_>> {
        let status = if core::mem::take(&mut self.reset_pending) {
            PacketStatus::RESET_CONNECTION
        } else {
            PacketStatus::empty()
        };
        self.io.send(ty, payload, status).await?;
        Ok(self.response())
    }

    /// The stream of the response to the request just sent.
    pub(crate) fn response(&mut self) -> QueryStream<'_> {
        let plan = self.parameter_encryption.take();
        self.pending_prepare = self.next_prepare.take();
        let preparing = self.pending_prepare.is_some();
        self.reader = Reader {
            active: true,
            ..Reader::default()
        };
        self.requests += 1;
        let request = self.requests;
        QueryStream {
            client: self,
            state: DetachedStream {
                request,
                plan,
                columns: None,
                error: None,
                preparing,
            },
        }
    }

    /// The next token of the response being read; `None` at its end.
    async fn next_token(&mut self) -> Result<Option<Token>> {
        loop {
            let reader = &mut self.reader;
            if !reader.active {
                return Ok(None);
            }
            if reader.pos < reader.buf.len() {
                let mut cursor = ReadCursor::new(&reader.buf[reader.pos..]);
                match self.decoder.decode(&mut cursor) {
                    Ok(token) => {
                        reader.pos += cursor.pos();
                        self.track(&token);
                        return Ok(Some(token));
                    }
                    Err(e) if e.is_incomplete() && !reader.eom => {}
                    Err(e) => {
                        reader.active = false;
                        // The rest of the stream cannot be framed any more.
                        self.io.set_broken();
                        return Err(e.into());
                    }
                }
            } else if reader.eom {
                reader.active = false;
                return Ok(None);
            }
            if reader.pos > 0 {
                reader.buf.drain(..reader.pos);
                reader.pos = 0;
            }
            let header = self.io.read_packet(&mut self.reader.buf).await?;
            self.reader.eom = header.is_end_of_message();
        }
    }

    /// Reads the rest of a response a dropped stream left (its session changes still count).
    pub(crate) async fn finish_response(&mut self) -> Result<()> {
        if let Some(ty) = self.writing.take() {
            // A bulk insert dropped before `finalize`: its message is abandoned ([MS-TDS] 2.2.1.6), and the server
            // answers with a DONE_ERROR.
            self.io
                .send_part(ty, &[], PacketStatus::END_OF_MESSAGE | PacketStatus::IGNORE)
                .await?;
            let _ = self.response();
        }
        if self.attention_pending {
            return self.wait_attention_ack().await;
        }
        while self.next_token().await?.is_some() {}
        Ok(())
    }

    /// Cancels the request being answered ([MS-TDS] 2.2.1.7, attention): the server stops, and its response ends
    /// with an acknowledgement, which is read here with what came before it.
    async fn cancel_response(&mut self) -> Result<()> {
        if !self.reader.active && !self.attention_pending {
            return Ok(());
        }
        if !self.attention_pending {
            self.io.send(PacketType::Attention, &[], PacketStatus::empty()).await?;
            // Remembered, as this future may be dropped before the acknowledgement.
            self.attention_pending = true;
        }
        self.wait_attention_ack().await
    }

    async fn wait_attention_ack(&mut self) -> Result<()> {
        while self.attention_pending {
            // The acknowledgement (see `track`) may come in a message of its own after the end of the response.
            if self.next_token().await?.is_none() {
                self.reader = Reader {
                    active: true,
                    ..Reader::default()
                };
            }
        }
        Ok(())
    }

    /// Session changes a token announces, and the handle of a statement being prepared.
    fn track(&mut self, token: &Token) {
        if let Some(recovery) = &mut self.recovery {
            recovery.on_token(token);
        }
        if let Token::Error(message) = token
            && message.class >= 20
        {
            // The server ends the connection after a fatal error: it is not to be recovered.
            self.io.set_broken();
        }
        if let Token::Done(done) | Token::DoneProc(done) | Token::DoneInProc(done) = token
            && done.status.contains(DoneStatus::ATTN)
        {
            // The acknowledgement of an attention: it ends the response.
            self.attention_pending = false;
            self.reader.active = false;
        }
        if let Token::ReturnValue(value) = token
            && value.name.eq_ignore_ascii_case(crate::prepared::HANDLE_PARAM)
            && let Some((statement, declarations)) = self.pending_prepare.take()
            && let SqlValue::Int(handle) = value.value
        {
            self.prepared.insert(statement, (handle, declarations));
        }
        if let Token::EnvChange(change) = token {
            match change {
                EnvChange::BeginTransaction(descriptor) => self.transaction.set(*descriptor),
                EnvChange::CommitTransaction(_)
                | EnvChange::RollbackTransaction(_)
                | EnvChange::TransactionEnded(_)
                | EnvChange::DefectTransaction(_) => self.transaction.set(0),
                EnvChange::Database { new, .. } => self.database = Some(new.clone()),
                // A reset returns the session to the first login's state (`info` is a recovery login's after a
                // recovery), without a database change of its own.
                EnvChange::ResetConnectionAck => {
                    self.database = match &self.recovery {
                        Some(recovery) => recovery.initial_database().map(str::to_owned),
                        None => self.info.database.clone(),
                    }
                }
                EnvChange::PacketSize { new, .. } => match self.info.effective_packet_size(*new) {
                    Some(size) => self.io.packet_size = size,
                    // Packets out of bounds could not be framed: the current size stays.
                    None => tracing::debug!(size = new, "ignoring an invalid packet size"),
                },
                _ => {}
            }
        }
    }
}

/// One part of a response, as it arrives.
#[derive(Debug, Clone)]
pub enum QueryItem {
    /// The columns of the result set that starts.
    Metadata(Arc<[ColumnMetadata]>),
    Row(Row),
    /// The end of a statement, with the number of rows it affected when the server reports one.
    Done(Option<u64>),
    /// An informational message (PRINT, warnings).
    Message(ServerMessage),
    /// The return status of a procedure.
    ReturnStatus(i32),
    /// An output parameter.
    Output(Box<ReturnValue>),
}

/// The response to a request, read as it arrives: large results need not be held in memory, and a request can be
/// cancelled. Dropping the stream before its end is fine: the rest of the response is read (and discarded) before
/// the next request, without a timer, so cancel a request that should not run to its end.
///
/// The first error the server reported is returned once the response is over, after what came with it.
#[derive(Debug)]
pub struct QueryStream<'a> {
    client: &'a mut Client,
    state: DetachedStream,
}

/// A [`QueryStream`] apart from its client, for bindings that cannot hold a borrow across calls (JavaScript): its
/// response keeps being read through the client by [`DetachedStream::attach`]. A request made in between reads the
/// rest of the response, as for a dropped stream, and the stream no longer attaches.
#[derive(Debug)]
pub struct DetachedStream {
    /// The request whose response this is.
    request: u64,
    /// What `sp_describe_parameter_encryption` said, to decrypt output parameters.
    plan: Option<ParameterEncryption>,
    /// The columns of the current result set, decrypted when they are encrypted (Always Encrypted).
    columns: Option<Arc<[ColumnMetadata]>>,
    error: Option<ServerMessage>,
    /// The request prepares a statement: the handle it returns is not an output of the caller's.
    preparing: bool,
}

impl DetachedStream {
    /// The stream again, on the client it came from; an error when another request was made since.
    pub fn attach(self, client: &mut Client) -> Result<QueryStream<'_>> {
        if client.requests != self.request {
            return Err(Error::Usage(String::from(
                "the stream's response was discarded by a later request",
            )));
        }
        Ok(QueryStream { client, state: self })
    }
}

impl QueryStream<'_> {
    /// The stream's state, to attach again later: see [`DetachedStream`].
    pub fn detach(self) -> DetachedStream {
        self.state
    }

    /// The next item; `None` at the end of the response, or the first server error then.
    ///
    /// Cancel safe: a timeout may drop the returned future (what was read is kept for the next call), and then
    /// [`QueryStream::cancel`] stops the request. SQL Server may hold rows in its output buffer while a statement
    /// runs, so a timeout can fire before the first row.
    pub async fn next(&mut self) -> Result<Option<QueryItem>> {
        while let Some(token) = self.client.next_token().await? {
            let item = match token {
                Token::ColMetaData(columns) => {
                    let columns = plaintext_columns(&columns);
                    self.state.columns = Some(Arc::clone(&columns));
                    QueryItem::Metadata(columns)
                }
                Token::Row(mut values) => {
                    let Some(columns) = &self.state.columns else { continue };
                    if let Some(encryption) = &self.client.config.column_encryption {
                        encryption.decrypt_row(columns, &mut values)?;
                    }
                    QueryItem::Row(Row::new(Arc::clone(columns), values))
                }
                Token::Done(done) | Token::DoneProc(done) | Token::DoneInProc(done) => {
                    QueryItem::Done(done.status.contains(DoneStatus::COUNT).then_some(done.row_count))
                }
                Token::Error(message) => {
                    if self.state.error.is_none() {
                        self.state.error = Some(message);
                    }
                    continue;
                }
                Token::Info(message) => QueryItem::Message(message),
                Token::ReturnStatus(status) => QueryItem::ReturnStatus(status),
                Token::ReturnValue(_) if self.state.preparing && is_handle(&token) => continue,
                Token::ReturnValue(mut value) => {
                    if let Some(encryption) = &self.client.config.column_encryption {
                        encryption.decrypt_return_value(&mut value, self.state.plan.as_ref())?;
                    }
                    QueryItem::Output(value)
                }
                _ => continue,
            };
            return Ok(Some(item));
        }
        match self.state.error.take() {
            Some(error) => Err(Error::Server(error)),
            None => Ok(None),
        }
    }

    /// The next row of the current or a later result set, skipping the other items.
    pub async fn next_row(&mut self) -> Result<Option<Row>> {
        while let Some(item) = self.next().await? {
            if let QueryItem::Row(row) = item {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    /// Reads the rest of the response into [`Results`].
    pub async fn into_results(mut self) -> Result<Results> {
        let mut results = Results::default();
        let mut current: Option<ResultSet> = None;
        while let Some(item) = self.next().await? {
            match item {
                QueryItem::Metadata(columns) => {
                    results.result_sets.extend(current.take());
                    current = Some(ResultSet {
                        columns,
                        rows: Vec::new(),
                    });
                }
                QueryItem::Row(row) => {
                    if let Some(set) = current.as_mut() {
                        set.rows.push(row);
                    }
                }
                QueryItem::Done(count) => results.row_counts.extend(count),
                QueryItem::Message(message) => results.messages.push(message),
                QueryItem::ReturnStatus(status) => results.return_status = Some(status),
                QueryItem::Output(value) => results.output.push(*value),
            }
        }
        results.result_sets.extend(current);
        Ok(results)
    }

    /// Cancels the request (an attention): the server stops sending, and what it sent before is discarded. The
    /// connection is ready for the next request.
    pub async fn cancel(self) -> Result<()> {
        self.client.cancel_response().await
    }
}

fn is_handle(token: &Token) -> bool {
    matches!(token, Token::ReturnValue(value) if value.name.eq_ignore_ascii_case(crate::prepared::HANDLE_PARAM))
}
