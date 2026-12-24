//! The asynchronous client.

use core::future::Future;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ironsql_connector::certificate::CertificateValidation;
use ironsql_connector::column_encryption::{
    ColumnEncryption, ParameterEncryption, describe_parameter_encryption, executesql_statement,
};
use ironsql_connector::config::{DEFAULT_PORT, SqlTransport};
use ironsql_connector::{
    ClientConnector, Config, ConnectionResult, Credentials, EncryptionMode, SessionRecovery, SspiCredentials, Step,
};
use ironsql_core::{ReadCursor, encode_vec};
use ironsql_pdu::headers::{AllHeaders, QueryNotification};
use ironsql_pdu::login7::feature_id;
use ironsql_pdu::packet::{PacketStatus, PacketType};
use ironsql_pdu::rpc::{ProcId, RpcCall, RpcParam, RpcProc, RpcRequest};
use ironsql_pdu::sql_batch::SqlBatch;
use ironsql_pdu::tm::{IsolationLevel, TmRequest, TransactionManagerRequest};
use ironsql_pdu::token::{DoneStatus, EnvChange, FedAuthInfo, Token, TokenDecoder};
use ironsql_pdu::types::SqlValue;
use tokio::io::AsyncWriteExt as _;

use crate::clock::ConnectClock;
use crate::mars::Mux;
use crate::params::{ToSql, sp_executesql};
use crate::prepared::{PendingPrepare, PreparedHandle};
use crate::stream::{ExecuteResult, QueryItem, QueryStream};
use crate::transport::{BoxedStream, PacketIo, Stream, Transport};
use crate::{Error, Result, browser, net, pipe};

/// Reads the token stream of the current response, packet by packet.
#[derive(Debug, Default)]
struct ResponseReader {
    buf: Vec<u8>,
    pos: usize,
    /// The last packet of the current message was read.
    eom: bool,
    /// A response is expected or being read.
    active: bool,
}

impl ResponseReader {
    fn start(&mut self) {
        self.buf.clear();
        self.pos = 0;
        self.eom = false;
        self.active = true;
    }
}

/// How long the server has to acknowledge an attention by default, as in SqlClient ([MS-TDS] 3.2.2, note 74).
const DEFAULT_CANCEL_TIMEOUT: Duration = Duration::from_secs(5);

/// The timeouts of a connection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeouts {
    command: Option<Duration>,
    cancel: Option<Duration>,
}

/// A connection to SQL Server.
#[derive(Debug)]
pub struct Client {
    io: PacketIo,
    pub(crate) decoder: TokenDecoder,
    reader: ResponseReader,
    info: ConnectionResult,
    config: Config,
    /// The configuration before any routing: a reconnection starts from the server the caller named, which may route
    /// elsewhere by then.
    unrouted: Arc<Config>,
    /// Transaction descriptor, shared by the MARS sessions of a connection (they share its transaction).
    transaction: Arc<AtomicU64>,
    database: Option<String>,
    reset_pending: bool,
    command_timeout: Option<Duration>,
    cancel_timeout: Option<Duration>,
    /// An attention was sent and its acknowledgement is not yet read.
    attention_pending: bool,
    /// Statements prepared on this connection, by statement id.
    prepared: HashMap<u64, PreparedHandle>,
    /// The `sp_prepexec` of the current response, whose handle is not read yet.
    pending_prepare: Option<PendingPrepare>,
    /// What `sp_describe_parameter_encryption` said about the parameters of the next request.
    parameter_encryption: Option<ParameterEncryption>,
    /// The multiplexed connection, when MARS is enabled.
    mux: Option<Mux>,
    /// An I/O, framing or decoding error left the connection unusable.
    broken: bool,
    /// A message is being written: if that is abandoned (the future dropped), the stream is out of step.
    writing: bool,
    /// A streamed message (a bulk load) stopped between whole packets, or the server waits for its first one: the next
    /// request abandons it (IGNORE).
    pub(crate) unfinished: Option<PacketType>,
    /// Session state to restore on a new connection, when the server supports session recovery.
    recovery: Option<SessionRecovery>,
    reconnections: u32,
    /// The query notification subscription for the next query or procedure call.
    notification: Option<QueryNotification>,
}

/// Token provider used when the configuration does not need one.
pub(crate) fn no_token_provider(_: FedAuthInfo) -> core::future::Ready<Result<String>> {
    core::future::ready(Err(Error::Usage(String::from(
        "the server asked for a federated authentication token: use Client::connect_with_token_provider",
    ))))
}

impl Client {
    /// Connects and logs in.
    pub async fn connect(config: Config) -> Result<Self> {
        Self::connect_with_token_provider(config, no_token_provider).await
    }

    /// Connects from an ADO.NET-style connection string.
    pub async fn connect_str(connection_string: &str) -> Result<Self> {
        Self::connect(Config::from_connection_string(connection_string)?).await
    }

    /// Connects and logs in, acquiring Microsoft Entra ID tokens with `token_provider` when the server asks
    /// for one (`Credentials::FederatedAuthentication`). The provider receives the STS URL and SPN.
    pub async fn connect_with_token_provider<F, Fut>(config: Config, mut token_provider: F) -> Result<Self>
    where
        F: FnMut(FedAuthInfo) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        let timeout = config.connect_timeout;
        ConnectClock::run(timeout, |clock| Self::connect_inner(config, &mut token_provider, clock)).await
    }

    async fn connect_inner<F, Fut>(mut config: Config, token_provider: &mut F, clock: Arc<ConnectClock>) -> Result<Self>
    where
        F: FnMut(FedAuthInfo) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        config.keep_current_user()?;
        let unrouted = Arc::new(config.clone());
        let (io, info, config) = establish(config, token_provider, None, &clock).await?;
        Self::from_established(io, info, config, unrouted)
    }

    /// Connects and logs in over a stream the caller opened, such as a WebSocket to a gateway that forwards to
    /// the server, or a tunnel: `config.host` and `config.port` only name the server (for TLS, SPNs). Routing is
    /// not followed (the routed server would need a stream of its own), and a connection lost while idle is not
    /// replaced (`ConnectRetryCount` is ignored).
    pub async fn connect_over<S: Stream>(stream: S, config: Config) -> Result<Self> {
        Self::connect_over_with_token_provider(stream, config, no_token_provider).await
    }

    /// Connects with `Authentication=ActiveDirectory...` credentials, acquiring the token the server asks for
    /// through `authenticator` (which caches it). Other credentials connect as [`Client::connect`] does.
    pub async fn connect_with_entra(config: Config, authenticator: &crate::EntraAuthenticator) -> Result<Self> {
        if !matches!(config.credentials, Credentials::Entra(_)) {
            return Self::connect(config).await;
        }
        let token_provider = crate::entra::token_callback(&config, Some(authenticator));
        Self::connect_with_token_provider(config, token_provider).await
    }

    /// [`Client::connect_over`] with a Microsoft Entra ID token provider (see
    /// [`Client::connect_with_token_provider`]).
    pub async fn connect_over_with_token_provider<S, F, Fut>(
        stream: S,
        mut config: Config,
        mut token_provider: F,
    ) -> Result<Self>
    where
        S: Stream,
        F: FnMut(FedAuthInfo) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        config.connect_retry_count = 0;
        let stream = BoxedStream::new(stream);
        let (server, provider) = (&config, &mut token_provider);
        let (io, info) = ConnectClock::run(config.connect_timeout, |clock| async move {
            handshake_over(stream, server, provider, None, &clock).await
        })
        .await?;
        let unrouted = Arc::new(config.clone());
        Self::from_established(io, info, config, unrouted)
    }

    fn from_established(
        mut io: PacketIo,
        info: ConnectionResult,
        config: Config,
        unrouted: Arc<Config>,
    ) -> Result<Self> {
        let mux = if info.mars {
            // SMP starts once the login completes ([MS-TDS] 3.2.5.7).
            let mux = Mux::start(core::mem::replace(&mut io.transport, Transport::Closed));
            io.transport = Transport::Mars(mux.open()?);
            Some(mux)
        } else {
            None
        };
        let mut decoder = TokenDecoder::new(info.tds_version());
        decoder.set_data_classification_version(info.data_classification_version());
        decoder.set_column_encryption(info.column_encryption_version() > 0);
        // MARS sessions share the connection: they are not recovered.
        let recovery = mux.is_none().then(|| SessionRecovery::from_login(&info)).flatten();
        Ok(Self {
            io,
            decoder,
            reader: ResponseReader::default(),
            database: info.database.clone(),
            info,
            config,
            unrouted,
            transaction: Arc::new(AtomicU64::new(0)),
            reset_pending: false,
            command_timeout: None,
            cancel_timeout: Some(DEFAULT_CANCEL_TIMEOUT),
            attention_pending: false,
            prepared: HashMap::new(),
            pending_prepare: None,
            parameter_encryption: None,
            mux,
            broken: false,
            writing: false,
            unfinished: None,
            recovery,
            reconnections: 0,
            notification: None,
        })
    }

    /// How many times the connection was found dead and replaced, with its session restored.
    pub fn reconnections(&self) -> u32 {
        self.reconnections
    }

    /// `true` when a dead connection would be replaced before the next request, with its session restored:
    /// reconnection is on (`ConnectRetryCount`), the server supports session recovery and marked the session
    /// state recoverable, and no transaction is open. MARS connections are not recovered. One of
    /// the current Windows user logs in again as the user it was opened for.
    pub fn is_recoverable(&self) -> bool {
        self.mux.is_none()
            && self.config.connect_retry_count > 0
            && self.transaction.load(Ordering::Relaxed) == 0
            // The token callback is not kept.
            && self.config.credentials.fed_auth_workflow().is_none()
            && self.recovery.as_ref().is_some_and(SessionRecovery::is_recoverable)
    }

    /// Before a request: when the connection was closed while idle, opens a new one and restores the session
    /// on it, if [`Client::is_recoverable`]. The request has not been sent, so it cannot run twice.
    ///
    /// A connection that failed while in use (an error the caller saw) is not recovered: the end of its last
    /// response, which may change the session, could be missing.
    pub(crate) async fn ensure_connected(&mut self) -> Result<()> {
        if self.mux.is_some() || self.config.connect_retry_count == 0 || self.broken || self.has_pending_response() {
            return Ok(());
        }
        if self.io.poll_idle() {
            return Ok(());
        }
        self.broken = true;
        if !self.is_recoverable() {
            return Err(Error::Closed);
        }
        self.recover().await
    }

    async fn recover(&mut self) -> Result<()> {
        let Some(recovery) = self.recovery.as_mut() else {
            return Err(Error::Closed);
        };
        if self.reset_pending {
            // The reset was not sent: the new session starts as the first one did.
            recovery.reset();
        }
        let data = recovery.feature_data()?;
        let mut last_error = Error::Closed;
        for attempt in 0..self.config.connect_retry_count {
            if attempt > 0 {
                tokio::time::sleep(self.config.connect_retry_interval).await;
            }
            tracing::debug!(attempt, host = %self.unrouted.host, "reconnecting to recover the session");
            let mut token_provider = no_token_provider;
            let (config, provider, data) = (Config::clone(&self.unrouted), &mut token_provider, &data);
            let established = ConnectClock::run(self.config.connect_timeout, |clock| async move {
                establish(config, provider, Some(data), &clock).await
            })
            .await;
            let (io, info, config) = match established {
                Ok(established) => established,
                Err(error) => {
                    tracing::debug!(%error, "reconnection failed");
                    last_error = error;
                    continue;
                }
            };
            if info.tds_version() != self.info.tds_version() {
                // [MS-TDS] 2.2.6.4: the recovered connection must keep the TDS version.
                return Err(Error::Protocol(String::from(
                    "the server recovered the session with another TDS version",
                )));
            }
            if info.encryption != self.info.encryption {
                return Err(Error::Protocol(String::from(
                    "the server recovered the session with another encryption",
                )));
            }
            if info.feature(feature_id::SESSION_RECOVERY).is_none() {
                // A session of its own: that is what a reset asks for, but the database and the settings of this one are lost.
                if !self.reset_pending {
                    return Err(Error::Protocol(String::from("the server did not recover the session")));
                }
                self.recovery = None;
            }
            let mut decoder = TokenDecoder::new(info.tds_version());
            decoder.set_data_classification_version(info.data_classification_version());
            decoder.set_column_encryption(info.column_encryption_version() > 0);
            self.io = io;
            self.decoder = decoder;
            self.reader = ResponseReader::default();
            self.database = info.database.clone();
            self.info = info;
            self.config = config;
            self.reset_pending = false;
            self.attention_pending = false;
            // Prepared statement handles do not survive: statements are prepared again.
            self.prepared.clear();
            self.pending_prepare = None;
            self.broken = false;
            self.writing = false;
            self.unfinished = None;
            self.reconnections += 1;
            tracing::info!(reconnections = self.reconnections, "connection recovered");
            return Ok(());
        }
        Err(last_error)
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

    /// `true` while the transport is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.io.transport.is_tls()
    }

    /// The current transaction descriptor (0 outside of a transaction).
    pub fn transaction_descriptor(&self) -> u64 {
        self.transaction.load(Ordering::Relaxed)
    }

    pub fn in_transaction(&self) -> bool {
        self.transaction_descriptor() != 0
    }

    /// `true` when Multiple Active Result Sets are enabled (`MultipleActiveResultSets=true`, accepted by the
    /// server): [`Client::new_session`] can then open more sessions on this connection.
    pub fn is_mars(&self) -> bool {
        self.mux.is_some()
    }

    /// Whether the connection holds locks until it is reset or closed: in a transaction, or in a bulk insert that was
    /// given up.
    pub(crate) fn holds_locks(&self) -> bool {
        self.transaction_descriptor() != 0 || self.unfinished.is_some()
    }

    /// Whether somebody has another session of the connection, which goes on without this one.
    pub(crate) fn is_shared(&self) -> bool {
        self.mux.as_ref().is_some_and(Mux::is_shared)
    }

    /// Opens another session on this MARS connection: a `Client` that runs its own requests while other sessions
    /// have theirs in flight. Sessions share the server process (`    pub(crate) fn recycle(&mut self, timeoutsSPID`), temporary tables and the
    /// transaction; each has its own database context and SET options for the duration of its batches.
    ///
    /// The session is closed when the returned client is closed or dropped; the connection stays open while
    /// any of its sessions does.
    pub fn new_session(&self) -> Result<Client> {
        let mux = self.mux.as_ref().ok_or_else(|| {
            Error::Usage(String::from(
                "MARS is not enabled on this connection: set MultipleActiveResultSets=true",
            ))
        })?;
        let mut decoder = TokenDecoder::new(self.info.tds_version());
        decoder.set_data_classification_version(self.info.data_classification_version());
        decoder.set_column_encryption(self.info.column_encryption_version() > 0);
        Ok(Client {
            io: PacketIo::with_transport(Transport::Mars(mux.open()?), self.io.packet_size),
            decoder,
            reader: ResponseReader::default(),
            info: self.info.clone(),
            config: self.config.clone(),
            unrouted: Arc::clone(&self.unrouted),
            transaction: Arc::clone(&self.transaction),
            database: self.database.clone(),
            reset_pending: false,
            command_timeout: self.command_timeout,
            cancel_timeout: self.cancel_timeout,
            attention_pending: false,
            prepared: HashMap::new(),
            pending_prepare: None,
            parameter_encryption: None,
            mux: Some(mux.clone()),
            broken: false,
            writing: false,
            unfinished: None,
            recovery: None,
            reconnections: 0,
            notification: None,
        })
    }

    /// Maximum time to send a request (or each part of a bulk insert), and to wait for each part of a response. On expiry
    /// the request is cancelled; one that is not all sent cannot be, and the connection is closed.
    pub fn set_command_timeout(&mut self, timeout: Option<Duration>) {
        self.command_timeout = timeout;
    }

    pub fn command_timeout(&self) -> Option<Duration> {
        self.command_timeout
    }

    /// Maximum time to wait for the server to acknowledge a cancelled request ([MS-TDS] 3.2.2, the cancel timer), 5
    /// seconds by default. On expiry the connection is closed and the cancellation fails with [`Error::Timeout`].
    /// `None` waits forever.
    pub fn set_cancel_timeout(&mut self, timeout: Option<Duration>) {
        self.cancel_timeout = timeout;
    }

    pub fn cancel_timeout(&self) -> Option<Duration> {
        self.cancel_timeout
    }

    /// Resets the session state (like `sp_reset_connection`) with the next request, as connection pools do.
    /// Statements prepared on the connection are released by the reset and prepared again when they next run.
    pub fn reset_connection(&mut self) {
        self.reset_pending = true;
        self.prepared.clear();
        // The reset ends any transaction, so the next request must not name it.
        self.transaction.store(0, Ordering::Relaxed);
    }

    pub(crate) fn timeouts(&self) -> Timeouts {
        Timeouts {
            command: self.command_timeout,
            cancel: self.cancel_timeout,
        }
    }

    /// Clears what a pooled connection's user set on it, so that the next one does not get it: the session is reset,
    /// the timeouts are those the connection was opened with, and nothing is left for "the next request".
    pub(crate) fn recycle(&mut self, timeouts: Timeouts) {
        self.reset_connection();
        self.command_timeout = timeouts.command;
        self.cancel_timeout = timeouts.cancel;
        self.notification = None;
        self.parameter_encryption = None;
    }

    /// `true` while a response has not been read to its end (a dropped `QueryStream`, or a cancellation not
    /// yet acknowledged).
    pub(crate) fn has_pending_response(&self) -> bool {
        self.reader.active || self.attention_pending
    }

    /// Subscribes the next query or procedure call to a query notification ([MS-TDS] 2.2.5.3.1): SQL Server sends a
    /// message to the Service Broker service of `notification.ssb_deployment` (`service=Name;local database=Db`)
    /// when the results of its queries change, until `notification.timeout` (milliseconds) passes. The queries must
    /// meet SQL Server's rules for notifications (two-part table names, explicit columns, `ANSI_NULLS` on, ...).
    pub fn subscribe_next(&mut self, notification: QueryNotification) {
        self.notification = Some(notification);
    }

    /// Runs a batch without parameters. The batch may contain several statements and return several result sets.
    pub async fn simple_query(&mut self, sql: &str) -> Result<QueryStream<'_>> {
        self.prepare_request().await?;
        let payload = encode_vec(&SqlBatch {
            headers: self.request_headers(),
            sql: sql.into(),
        })?;
        self.send_request(PacketType::SqlBatch, &payload).await?;
        Ok(QueryStream::new(self))
    }

    /// Runs a query; parameters are referenced as `@P1`, `@P2`, ... and sent with `sp_executesql`.
    pub async fn query(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<QueryStream<'_>> {
        if params.is_empty() {
            return self.simple_query(sql).await;
        }
        let mut call = sp_executesql(sql, params);
        self.encrypt_parameters(&mut call).await?;
        self.rpc(call).await
    }

    /// Always Encrypted: asks the server which parameters of an `sp_executesql` call target encrypted columns
    /// (`sp_describe_parameter_encryption`) and encrypts them. [`Client::query`] and [`Client::execute`] do it;
    /// call it for an `sp_executesql` [`RpcCall`] of your own. Nothing happens without column encryption.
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
        let described = self.describe_parameter_encryption(&sql, &declarations).await;
        self.notification = notification;
        let plan = described?;
        encryption.encrypt_parameters(call, &plan)?;
        // Kept for the response: encrypted output parameters are decrypted with the keys it names.
        self.parameter_encryption = Some(plan);
        Ok(())
    }

    /// Encrypts the parameters of a prepared statement that target encrypted columns, as
    /// [`Client::encrypt_parameters`] does for `sp_executesql`.
    pub(crate) async fn encrypt_statement_parameters(
        &mut self,
        sql: &str,
        declarations: &str,
        params: Vec<RpcParam>,
    ) -> Result<Vec<RpcParam>> {
        let Some(encryption) = self.config.column_encryption.clone() else {
            return Ok(params);
        };
        if self.info.column_encryption_version() == 0 || params.is_empty() {
            return Ok(params);
        }
        let notification = self.notification.take();
        let described = self.describe_parameter_encryption(sql, declarations).await;
        self.notification = notification;
        let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecute));
        call.params = params;
        let plan = described?;
        encryption.encrypt_parameters(&mut call, &plan)?;
        self.parameter_encryption = Some(plan);
        Ok(call.params)
    }

    async fn describe_parameter_encryption(&mut self, sql: &str, declarations: &str) -> Result<ParameterEncryption> {
        let mut stream = self.rpc(describe_parameter_encryption(sql, declarations)).await?;
        let mut sets: Vec<Vec<Vec<SqlValue>>> = Vec::new();
        while let Some(item) = stream.try_next().await? {
            match item {
                QueryItem::Metadata(_) => sets.push(Vec::new()),
                QueryItem::Row(row) => {
                    if let Some(set) = sets.last_mut() {
                        set.push(row.into_values());
                    }
                }
                _ => {}
            }
        }
        let empty = Vec::new();
        Ok(ParameterEncryption::from_results(
            sets.first().unwrap_or(&empty),
            sets.get(1).unwrap_or(&empty),
        )?)
    }

    pub(crate) fn column_encryption(&self) -> Option<&ColumnEncryption> {
        self.config.column_encryption.as_ref()
    }

    /// Runs statements and returns the number of rows affected by each.
    pub async fn execute(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<ExecuteResult> {
        self.query(sql, params).await?.into_execute_result().await
    }

    /// Calls a stored procedure (or a system procedure by id).
    pub async fn rpc(&mut self, call: RpcCall<'_>) -> Result<QueryStream<'_>> {
        self.rpc_batch(vec![call]).await
    }

    /// Sends several procedure calls in one request.
    pub async fn rpc_batch(&mut self, calls: Vec<RpcCall<'_>>) -> Result<QueryStream<'_>> {
        self.rpc_batch_preparing(calls, None).await
    }

    /// Sends procedure calls, one of which may be a `sp_prepexec` whose handle the response carries.
    pub(crate) async fn rpc_batch_preparing(
        &mut self,
        calls: Vec<RpcCall<'_>>,
        pending: Option<PendingPrepare>,
    ) -> Result<QueryStream<'_>> {
        self.prepare_request().await?;
        let payload = encode_vec(&RpcRequest {
            headers: self.request_headers(),
            calls,
        })?;
        self.send_request(PacketType::Rpc, &payload).await?;
        self.pending_prepare = pending;
        let plan = self.parameter_encryption.take();
        Ok(QueryStream::new(self).with_parameter_encryption(plan))
    }

    pub(crate) fn prepared_handle(&self, statement: u64) -> Option<&PreparedHandle> {
        self.prepared.get(&statement)
    }

    pub(crate) fn forget_prepared(&mut self, statement: u64) -> Option<PreparedHandle> {
        self.prepared.remove(&statement)
    }

    /// Starts a transaction with a transaction manager request.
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

    pub async fn rollback(&mut self) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: String::new(),
            begin_after: None,
        })
        .await
    }

    /// Creates a savepoint in the current transaction.
    pub async fn save_transaction(&mut self, name: &str) -> Result<()> {
        self.transaction_request(TmRequest::SaveXact { name: name.to_owned() })
            .await
    }

    /// Rolls back to a savepoint.
    pub async fn rollback_to(&mut self, name: &str) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: name.to_owned(),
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
        self.send_request(PacketType::TransactionManager, &payload).await?;
        QueryStream::new(self).into_execute_result().await.map(|_| ())
    }

    /// `true` once the connection can no longer be used: an I/O, framing or decoding error happened, or a request
    /// was abandoned while it was being written. Such a connection must be dropped.
    pub fn is_broken(&self) -> bool {
        self.broken || self.writing
    }

    /// Records whether `result` leaves the connection unusable.
    fn track<T>(&mut self, result: Result<T>) -> Result<T> {
        if let Err(error) = &result
            && matches!(
                error,
                Error::Io(_) | Error::Closed | Error::Decode(_) | Error::Protocol(_)
            )
        {
            self.broken = true;
        }
        result
    }

    /// Closes the connection when a message could not be sent in time: part of it may be on the wire.
    fn close_if_timed_out(&mut self, sent: &Result<()>) {
        if matches!(sent, Err(Error::Timeout)) {
            self.broken = true;
            self.io.transport = Transport::Closed;
        }
    }

    /// Checks, without waiting, that the server has not closed an idle connection.
    pub(crate) fn check_idle_alive(&mut self) -> bool {
        if self.is_broken() {
            return false;
        }
        if self.has_pending_response() {
            // Data is expected: the caller cancels the response, which tells.
            return true;
        }
        let alive = self.io.poll_idle();
        if !alive {
            self.broken = true;
        }
        alive
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<()> {
        self.io.transport.shutdown().await?;
        Ok(())
    }

    pub(crate) fn headers(&self) -> AllHeaders {
        AllHeaders::with_transaction(self.transaction_descriptor())
    }

    /// The headers of a query or procedure call: with the query notification subscription, if one is pending.
    fn request_headers(&mut self) -> AllHeaders {
        AllHeaders {
            query_notification: self.notification.take(),
            ..self.headers()
        }
    }

    pub(crate) fn packet_size(&self) -> usize {
        self.io.packet_size
    }

    /// Makes the connection ready for a request: finishes reading the previous response, and replaces a connection
    /// closed while idle. The request is encoded after that, as both may change the transaction it must name and
    /// the statements that are prepared.
    pub(crate) async fn prepare_request(&mut self) -> Result<()> {
        if self.is_broken() {
            // The next bytes on the wire belong to an earlier message.
            return Err(Error::Closed);
        }
        self.finish_response().await?;
        self.ensure_connected().await?;
        if self.reset_pending {
            // What the previous response brought since `reset_connection` ends with the reset too.
            self.prepared.clear();
            self.transaction.store(0, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Sends a request message, encoded after [`Client::prepare_request`].
    async fn send_request(&mut self, ty: PacketType, payload: &[u8]) -> Result<()> {
        self.pending_prepare = None;
        let status = if core::mem::take(&mut self.reset_pending) {
            PacketStatus::RESET_CONNECTION
        } else {
            PacketStatus::empty()
        };
        self.writing = true;
        let sent = within(self.command_timeout, self.io.send(ty, payload, status)).await;
        self.writing = false;
        self.close_if_timed_out(&sent);
        self.track(sent)?;
        self.reader.start();
        Ok(())
    }

    /// Sends the start of a message (packets without EOM) for streamed requests such as bulk load.
    pub(crate) async fn send_partial(&mut self, ty: PacketType, payload: &[u8], last: bool) -> Result<()> {
        self.writing = true;
        let sent = within(self.command_timeout, self.io.send_packets(ty, payload, last)).await;
        self.writing = false;
        self.close_if_timed_out(&sent);
        self.track(sent)?;
        // A streamed message stays incomplete until its last packet: between whole packets it can be abandoned.
        self.unfinished = (!last).then_some(ty);
        if last {
            self.reader.start();
        }
        Ok(())
    }

    /// Reads the rest of an unfinished response (one whose stream was dropped). Past the command timeout, the
    /// response is cancelled instead.
    pub(crate) async fn finish_response(&mut self) -> Result<()> {
        if let Some(ty) = self.unfinished.take() {
            // A bulk insert dropped before `finalize`: the server inserts none of it.
            self.writing = true;
            let sent = within(self.command_timeout, self.io.send_ignore(ty)).await;
            self.writing = false;
            self.close_if_timed_out(&sent);
            self.track(sent)?;
            self.reader.start();
        }
        if self.attention_pending {
            return self.cancel().await;
        }
        let Some(timeout) = self.command_timeout.filter(|_| self.reader.active) else {
            while self.next_token().await?.is_some() {}
            return Ok(());
        };
        let drained = tokio::time::timeout(timeout, async {
            while self.next_token().await?.is_some() {}
            Ok::<_, Error>(())
        })
        .await;
        match drained {
            Ok(result) => result,
            Err(_) => self.cancel().await,
        }
    }

    /// Sends an attention signal and waits for the server to acknowledge it, up to the cancel timeout.
    pub(crate) async fn cancel(&mut self) -> Result<()> {
        if !self.reader.active && !self.attention_pending {
            return Ok(());
        }
        let Some(timeout) = self.cancel_timeout else {
            return self.send_attention().await;
        };
        match tokio::time::timeout(timeout, self.send_attention()).await {
            Ok(result) => result,
            Err(_) => {
                // [MS-TDS] 3.2.6: the connection must be closed.
                self.broken = true;
                self.io.transport = Transport::Closed;
                Err(Error::Timeout)
            }
        }
    }

    async fn send_attention(&mut self) -> Result<()> {
        if !self.attention_pending {
            self.writing = true;
            let sent = self.io.send(PacketType::Attention, &[], PacketStatus::empty()).await;
            self.writing = false;
            self.track(sent)?;
            self.attention_pending = true;
        }
        self.wait_attention_ack().await
    }

    async fn wait_attention_ack(&mut self) -> Result<()> {
        while self.attention_pending {
            // The acknowledgement (see `on_token`) may come in a message of its own.
            if self.next_token().await?.is_none() {
                self.reader.start();
            }
        }
        Ok(())
    }

    /// Reads the next token of the current response, or `None` at its end.
    ///
    /// Cancel safe: bytes read are kept in the reader buffer.
    pub(crate) async fn next_token(&mut self) -> Result<Option<Token>> {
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
                        if self.on_token(&token) {
                            return Ok(Some(token));
                        }
                        continue;
                    }
                    Err(e) if e.is_incomplete() && !reader.eom => {}
                    Err(e) => {
                        reader.active = false;
                        self.broken = true;
                        return Err(e.into());
                    }
                }
            } else if reader.eom {
                reader.active = false;
                return Ok(None);
            }
            self.fill().await?;
        }
    }

    /// Reads packets until the buffer at least doubles or the message ends.
    async fn fill(&mut self) -> Result<()> {
        let reader = &mut self.reader;
        if reader.pos > 0 {
            reader.buf.drain(..reader.pos);
            reader.pos = 0;
        }
        let target = (reader.buf.len() * 2).max(reader.buf.len() + 1);
        while reader.buf.len() < target && !reader.eom {
            let header = match self.io.read_packet(&mut reader.buf).await {
                Ok(header) => header,
                Err(error) => {
                    self.broken = true;
                    return Err(error);
                }
            };
            if header.is_end_of_message() {
                reader.eom = true;
            }
        }
        Ok(())
    }

    /// Tracks session state from a token; returns `false` for tokens consumed by the client (the handle of a
    /// `sp_prepexec`).
    fn on_token(&mut self, token: &Token) -> bool {
        if let Some(recovery) = &mut self.recovery {
            recovery.on_token(token);
        }
        if let Token::Error(message) = token
            && message.class >= 20
        {
            // The server ends the connection after a fatal error; it is not to be recovered.
            self.broken = true;
        }
        if let Token::Done(done) | Token::DoneProc(done) | Token::DoneInProc(done) = token
            && done.status.contains(DoneStatus::ATTN)
        {
            // The acknowledgement of an attention, whoever reads it: it ends the response.
            self.attention_pending = false;
            self.reader.active = false;
        }
        if let Token::ReturnValue(value) = token
            && let Some(pending) = &self.pending_prepare
            && let Some(prepared) = pending.handle_from(value)
        {
            self.pending_prepare = None;
            if let Some((statement, handle)) = prepared {
                self.prepared.insert(statement, handle);
            }
            return false;
        }
        if let Token::EnvChange(change) = token {
            match change {
                EnvChange::BeginTransaction(descriptor) => self.transaction.store(*descriptor, Ordering::Relaxed),
                EnvChange::CommitTransaction(_)
                | EnvChange::RollbackTransaction(_)
                | EnvChange::TransactionEnded(_)
                | EnvChange::DefectTransaction(_) => self.transaction.store(0, Ordering::Relaxed),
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
        true
    }
}

/// Runs an exchange within `timeout`, if there is one.
async fn within<T>(timeout: Option<Duration>, exchange: impl Future<Output = Result<T>>) -> Result<T> {
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, exchange)
            .await
            .unwrap_or(Err(Error::Timeout)),
        None => exchange.await,
    }
}

/// Connects to the server, or else to its failover partner, and logs in. Returns the configuration of the server
/// finally reached.
pub(crate) async fn establish<F, Fut>(
    mut config: Config,
    token_provider: &mut F,
    recovery: Option<&[u8]>,
    clock: &Arc<ConnectClock>,
) -> Result<(PacketIo, ConnectionResult, Config)>
where
    F: FnMut(FedAuthInfo) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    config.keep_current_user()?;
    let Some(partner) = config.failover_partner.take().filter(|partner| !partner.is_empty()) else {
        return connect_to(config, token_provider, recovery, clock).await;
    };
    let mut partner_config = config.clone();
    partner_config.set_server(&partner)?;

    // A server that is off does not even refuse: its partner needs time too.
    let half = config.connect_timeout / 2;
    let provider = &mut *token_provider;
    let first = clock
        .run_part(half, |clock| async move {
            connect_to(config, provider, recovery, &clock).await
        })
        .await;
    match first {
        Err(error) if is_for_the_partner(&error) => {
            tracing::debug!(%error, host = %partner_config.host, "trying the failover partner");
            connect_to(partner_config, token_provider, recovery, clock).await
        }
        other => other,
    }
}

/// Whether the failover partner may do better: the server was not reached, or lost, or does not serve the database now.
fn is_for_the_partner(error: &Error) -> bool {
    /// "The database is acting as a mirror database."
    const DATABASE_IS_MIRROR: i32 = 954;
    match error {
        // Not a certificate that was refused.
        Error::Io(error) => !matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
        ),
        Error::Timeout | Error::Closed => true,
        error => error.code() == Some(DATABASE_IS_MIRROR),
    }
}

/// Connects and logs in, following routing redirections.
async fn connect_to<F, Fut>(
    mut config: Config,
    token_provider: &mut F,
    recovery: Option<&[u8]>,
    clock: &Arc<ConnectClock>,
) -> Result<(PacketIo, ConnectionResult, Config)>
where
    F: FnMut(FedAuthInfo) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let mut redirections = 0u8;
    loop {
        let (stream, port) = open(&config).await?;
        let (io, info) = handshake(stream, config.clone(), port, token_provider, recovery, clock).await?;

        let Some(routing) = &info.routing else {
            return Ok((io, info, config));
        };
        redirections += 1;
        if redirections > config.max_redirections {
            return Err(Error::Protocol(String::from("too many routing redirections")));
        }
        tracing::debug!(host = %routing.host, port = routing.port, "routed by the server");
        config.follow_routing(routing);
    }
}

/// Connects to the server. The port is `None` over a named pipe.
async fn open(config: &Config) -> Result<(BoxedStream, Option<u16>)> {
    let local_pipe = cfg!(windows)
        && config.transport == SqlTransport::Auto
        && config.port.is_none()
        && pipe::is_local(&config.host);
    if config.transport == SqlTransport::NamedPipe || local_pipe {
        tracing::debug!(host = %config.host, pipe = config.effective_pipe_name(), "connecting");
        match pipe::connect(config).await {
            Ok(pipe) => return Ok((pipe, None)),
            Err(error) if local_pipe => tracing::debug!(%error, "no named pipe, trying TCP"),
            Err(error) => return Err(error.into()),
        }
    }

    let port = match (config.port, &config.instance) {
        (Some(port), _) => port,
        (None, Some(instance)) => {
            browser::resolve_instance_port(&config.host, instance, Duration::from_secs(5)).await?
        }
        (None, None) => DEFAULT_PORT,
    };
    tracing::debug!(host = %config.host, port, "connecting");
    let stream = net::connect(&config.host, port, config.multi_subnet_failover).await?;
    Ok((stream, Some(port)))
}

/// Runs the connection sequence over a stream the caller opened; routing is an error.
pub(crate) async fn handshake_over<F, Fut>(
    stream: BoxedStream,
    config: &Config,
    token_provider: &mut F,
    recovery: Option<&[u8]>,
    clock: &Arc<ConnectClock>,
) -> Result<(PacketIo, ConnectionResult)>
where
    F: FnMut(FedAuthInfo) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let port = (config.transport != SqlTransport::NamedPipe).then(|| config.port.unwrap_or(DEFAULT_PORT));
    let (io, info) = handshake(stream, config.clone(), port, token_provider, recovery, clock).await?;
    if let Some(routing) = &info.routing {
        return Err(Error::Protocol(format!(
            "the server routes the client to {}:{}, which needs a connection of its own",
            routing.host, routing.port
        )));
    }
    Ok((io, info))
}

/// Runs the connection sequence over a fresh stream.
pub(crate) async fn handshake<F, Fut>(
    tcp: BoxedStream,
    mut config: Config,
    port: Option<u16>,
    token_provider: &mut F,
    recovery: Option<&[u8]>,
    clock: &Arc<ConnectClock>,
) -> Result<(PacketIo, ConnectionResult)>
where
    F: FnMut(FedAuthInfo) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    config.keep_current_user()?;
    let ca_certificate = match &config.server_certificate {
        Some(path) => Some(tokio::fs::read(path).await?),
        None => None,
    };
    let tls_options = ironsql_tls::TlsOptions {
        server_name: config.tls_server_name().to_owned(),
        trust_server_certificate: config.accepts_any_certificate(),
        ca_certificate,
        exclude_system_roots: false,
        alpn_tds8: config.encryption == EncryptionMode::Strict,
        pinned_sha256: config.server_certificate_sha256,
        certificate_validation: config.certificate_validation.clone().map(|validation| {
            let clock = Arc::clone(clock);
            CertificateValidation::new(move |certificate| {
                let (clock, validation) = (Arc::clone(&clock), validation.clone());
                async move { clock.stopped(validation.ask(certificate)).await }
            })
        }),
    };

    let (kdc_proxy_ca, kdc_proxy_exclude_system_roots) = match &config.credentials {
        Credentials::Sspi(SspiCredentials {
            kdc_proxy_certificate,
            kdc_proxy_exclude_system_roots,
            ..
        }) => {
            let ca = match kdc_proxy_certificate {
                Some(path) => Some(tokio::fs::read(path).await?),
                None => None,
            };
            (ca, *kdc_proxy_exclude_system_roots)
        }
        _ => (None, false),
    };

    let host = config.host.clone();
    let mut connector =
        ClientConnector::new(config, host.clone(), port.unwrap_or(DEFAULT_PORT)).with_network_client(Arc::new(
            crate::kdc_proxy::KdcNetworkClient::new(kdc_proxy_ca, kdc_proxy_exclude_system_roots),
        ));
    if port.is_none() {
        connector = connector.with_named_pipe();
    }
    if let Some(data) = recovery {
        connector = connector.with_session_recovery(data.to_vec());
    }
    if connector.needs_canonical_host()
        && let Some(canonical) = crate::dns::canonical_host_name(&host).await
    {
        connector = connector.with_canonical_host(canonical);
    }
    let mut io = PacketIo::new(tcp);
    let mut input: Option<Vec<u8>> = None;
    let mut server_certificate: Option<Vec<u8>> = None;

    loop {
        let step = if connector.may_block() {
            // SSPI may talk to a KDC with blocking I/O.
            let data = input.take();
            let (returned, step) = tokio::task::spawn_blocking(move || {
                let step = connector.step(data.as_deref());
                (connector, step)
            })
            .await
            .map_err(|e| Error::Protocol(format!("authentication task failed: {e}")))?;
            connector = returned;
            step?
        } else {
            let data = input.take();
            connector.step(data.as_deref())?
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
                let (_, payload) = io
                    .read_message(ironsql_connector::connector::MAX_LOGIN_RESPONSE_LEN)
                    .await?;
                input = Some(payload);
            }
            Step::TlsHandshake { prelogin_wrapped } => {
                let (hash, certificate) = io.transport.upgrade(&tls_options, prelogin_wrapped).await?;
                server_certificate = certificate;
                connector.tls_established(hash)?;
            }
            Step::FedAuthTokenRequired(info) => {
                let token = token_provider(info).await?;
                connector.provide_fed_auth_token(&token)?;
            }
            Step::Connected(mut result) => {
                result.server_certificate = server_certificate.take();
                io.packet_size = usize::try_from(result.packet_size).unwrap_or(io.packet_size);
                tracing::debug!(
                    server = %result.login_ack.version_string(),
                    encryption = ?result.encryption,
                    packet_size = result.packet_size,
                    "logged in"
                );
                return Ok((io, *result));
            }
        }
    }
}
