//! The client: connection sequence and requests over any futures stream.

use std::sync::Arc;

use futures_util::io::AsyncWriteExt as _;
use ironsql_connector::column_encryption::{
    ParameterEncryption, describe_parameter_encryption, executesql_statement, plaintext_columns,
};
use ironsql_connector::config::DEFAULT_PORT;
use ironsql_connector::network::AsyncNetworkClient;
use ironsql_connector::{ClientConnector, Config, ConnectionResult, EncryptionMode, Step};
use ironsql_core::{ReadCursor, encode_vec};
use ironsql_pdu::headers::{AllHeaders, QueryNotification};
use ironsql_pdu::packet::{PacketStatus, PacketType};
use ironsql_pdu::params::{ToSql, sp_executesql};
use ironsql_pdu::row::Row;
use ironsql_pdu::rpc::{RpcCall, RpcRequest};
use ironsql_pdu::sql_batch::SqlBatch;
use ironsql_pdu::tm::{IsolationLevel, TmRequest, TransactionManagerRequest};
use ironsql_pdu::token::{ColumnMetadata, DoneStatus, EnvChange, ReturnValue, ServerMessage, Token, TokenDecoder};

use crate::framed::PreloginFramed;
use crate::tls::{TlsConnector, TlsOptions};
use crate::transport::{PacketIo, Stream, Transport};
use crate::{Error, Result};

/// How to connect, beyond the [`Config`].
#[derive(Default, Clone, Copy)]
pub struct ConnectOptions<'a> {
    /// Runs TLS handshakes; needed unless encryption is off (`Encrypt=NotSupported`) or the transport is TLS.
    pub tls: Option<&'a dyn TlsConnector>,
    /// Sends Kerberos requests to the KDC without blocking (`fetch` to a KDC proxy in a browser). Without it, the
    /// connector's blocking client is used, which a browser does not have.
    pub network: Option<&'a dyn AsyncNetworkClient>,
    /// The stream already is TLS to the server, such as a Devolutions Gateway `/jet/fwd/tls` WebSocket: with
    /// strict encryption (TDS 8.0, TLS before PRELOGIN), the client sends TDS on it directly.
    pub transport_is_tls: bool,
    /// A trusted certificate (PEM or DER) for the server: its CA, or its own certificate.
    pub ca_certificate: Option<&'a [u8]>,
}

impl core::fmt::Debug for ConnectOptions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("tls", &self.tls.is_some())
            .field("network", &self.network.is_some())
            .field("transport_is_tls", &self.transport_is_tls)
            .field("ca_certificate", &self.ca_certificate.is_some())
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
    io: PacketIo,
    info: ConnectionResult,
    config: Config,
    decoder: TokenDecoder,
    transaction: u64,
    database: Option<String>,
    notification: Option<QueryNotification>,
    /// What `sp_describe_parameter_encryption` said about the parameters of the next request.
    parameter_encryption: Option<ParameterEncryption>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("host", &self.config.host)
            .field("database", &self.database)
            .field("transaction", &self.transaction)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Logs in over `stream`, which the caller connected to the server (or to a gateway that forwards to it).
    /// `config.host` and `config.port` name the server for TLS and SPNs. Routing is not followed: it is an error.
    pub async fn connect<S: Stream + 'static>(stream: S, config: Config, options: ConnectOptions<'_>) -> Result<Self> {
        let port = config.port.unwrap_or(DEFAULT_PORT);
        let tls_options = TlsOptions {
            server_name: config.tls_server_name().to_owned(),
            trust_server_certificate: config.trust_server_certificate,
            ca_certificate: options.ca_certificate.map(<[u8]>::to_vec),
            pinned_sha256: config.server_certificate_sha256,
            alpn_tds8: config.encryption == EncryptionMode::Strict,
            prelogin_wrapped: false,
        };
        let mut connector = ClientConnector::new(config.clone(), config.host.clone(), port);
        let mut io = PacketIo::new(Box::new(stream));
        let mut input: Option<Vec<u8>> = None;
        let mut server_certificate = None;
        let info = loop {
            let step = match options.network {
                Some(network) => connector.step_async(input.take().as_deref(), network).await?,
                None => connector.step(input.take().as_deref())?,
            };
            match step {
                Step::Send(message) => {
                    io.send(message.ty, &message.payload, PacketStatus::empty()).await?;
                    if message.then_disable_tls {
                        let Transport::Tls(tls) = core::mem::replace(&mut io.transport, Transport::Closed) else {
                            return Err(Error::Protocol(String::from("TLS is not established")));
                        };
                        io.transport = Transport::Plain(tls.into_plain()?);
                    }
                }
                Step::Receive => input = Some(io.read_message().await?),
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
                    connector.tls_established(None)?;
                }
                Step::FedAuthTokenRequired(_) => {
                    return Err(Error::Usage(String::from(
                        "the server asks for a federated authentication token: use an access token",
                    )));
                }
                Step::Connected(mut result) => {
                    result.server_certificate = server_certificate.take();
                    break *result;
                }
            }
        };
        if let Some(routing) = &info.routing {
            return Err(Error::Protocol(format!(
                "the server routes the client to {}:{}, which needs a connection of its own",
                routing.host, routing.port
            )));
        }
        io.packet_size = usize::try_from(info.packet_size).unwrap_or(io.packet_size);
        let mut decoder = TokenDecoder::new(info.tds_version());
        decoder.set_data_classification_version(info.data_classification_version());
        decoder.set_column_encryption(info.column_encryption_version() > 0);
        Ok(Self {
            io,
            database: info.database.clone(),
            info,
            config,
            decoder,
            transaction: 0,
            notification: None,
            parameter_encryption: None,
        })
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
        self.transaction
    }

    /// Runs a batch without parameters, which may hold several statements and return several result sets.
    pub async fn simple_query(&mut self, sql: &str) -> Result<Results> {
        let payload = encode_vec(&SqlBatch {
            headers: self.request_headers(),
            sql: sql.into(),
        })?;
        self.request(PacketType::SqlBatch, &payload).await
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
        let rows = |index: usize| -> Vec<Vec<ironsql_pdu::types::SqlValue>> {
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
        let payload = encode_vec(&RpcRequest {
            headers: self.request_headers(),
            calls: vec![call],
        })?;
        self.request(PacketType::Rpc, &payload).await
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

    pub async fn rollback(&mut self) -> Result<()> {
        self.transaction_request(TmRequest::RollbackXact {
            name: String::new(),
            begin_after: None,
        })
        .await
    }

    async fn transaction_request(&mut self, request: TmRequest) -> Result<()> {
        let payload = encode_vec(&TransactionManagerRequest {
            headers: self.headers(),
            request,
        })?;
        self.request(PacketType::TransactionManager, &payload).await.map(|_| ())
    }

    /// Closes the connection.
    pub async fn close(mut self) -> Result<()> {
        self.io.transport.close().await?;
        Ok(())
    }

    fn headers(&self) -> AllHeaders {
        AllHeaders::with_transaction(self.transaction)
    }

    /// Subscribes the next query or procedure call to a query notification ([MS-TDS] 2.2.5.3.1): SQL Server sends a
    /// message to the Service Broker service of `notification.ssb_deployment` when the results of its queries
    /// change.
    pub fn subscribe_next(&mut self, notification: QueryNotification) {
        self.notification = Some(notification);
    }

    /// The headers of a query or procedure call: with the query notification subscription, if one is pending.
    fn request_headers(&mut self) -> AllHeaders {
        AllHeaders {
            query_notification: self.notification.take(),
            ..self.headers()
        }
    }

    /// Sends a request and reads its whole response.
    async fn request(&mut self, ty: PacketType, payload: &[u8]) -> Result<Results> {
        let plan = self.parameter_encryption.take();
        self.io.send(ty, payload, PacketStatus::empty()).await?;
        let mut results = Results::default();
        let mut error = None;
        let mut current: Option<ResultSet> = None;
        let mut buf = Vec::new();
        let mut pos = 0;
        let mut eom = false;
        loop {
            if pos < buf.len() {
                let mut cursor = ReadCursor::new(&buf[pos..]);
                match self.decoder.decode(&mut cursor) {
                    Ok(token) => {
                        pos += cursor.pos();
                        self.on_token(token, &mut results, &mut current, &mut error);
                        continue;
                    }
                    Err(e) if e.is_incomplete() && !eom => {}
                    Err(e) => return Err(e.into()),
                }
            } else if eom {
                break;
            }
            if pos > 0 {
                buf.drain(..pos);
                pos = 0;
            }
            eom = self.io.read_packet(&mut buf).await?.is_end_of_message();
        }
        if let Some(set) = current.take() {
            results.result_sets.push(set);
        }
        if let Some(error) = error {
            return Err(Error::Server(error));
        }
        if let Some(encryption) = &self.config.column_encryption {
            for value in &mut results.output {
                encryption.decrypt_return_value(value, plan.as_ref())?;
            }
            for set in &mut results.result_sets {
                let columns = plaintext_columns(&set.columns);
                if Arc::ptr_eq(&columns, &set.columns) {
                    continue;
                }
                for row in &mut set.rows {
                    let mut values = core::mem::replace(row, Row::new(Arc::clone(&columns), Vec::new())).into_values();
                    encryption.decrypt_row(&columns, &mut values)?;
                    *row = Row::new(Arc::clone(&columns), values);
                }
                set.columns = columns;
            }
        }
        Ok(results)
    }

    fn on_token(
        &mut self,
        token: Token,
        results: &mut Results,
        current: &mut Option<ResultSet>,
        error: &mut Option<ServerMessage>,
    ) {
        match token {
            Token::ColMetaData(columns) => {
                if let Some(set) = current.take() {
                    results.result_sets.push(set);
                }
                *current = Some(ResultSet {
                    columns,
                    rows: Vec::new(),
                });
            }
            Token::Row(values) => {
                if let Some(set) = current.as_mut() {
                    set.rows.push(Row::new(Arc::clone(&set.columns), values));
                }
            }
            Token::Done(done) | Token::DoneProc(done) | Token::DoneInProc(done) => {
                if done.status.contains(DoneStatus::COUNT) {
                    results.row_counts.push(done.row_count);
                }
            }
            Token::Error(message) => {
                if error.is_none() {
                    *error = Some(message);
                }
            }
            Token::Info(message) => results.messages.push(message),
            Token::ReturnStatus(status) => results.return_status = Some(status),
            Token::ReturnValue(value) => results.output.push(*value),
            Token::EnvChange(change) => match change {
                EnvChange::BeginTransaction(descriptor) => self.transaction = descriptor,
                EnvChange::CommitTransaction(_)
                | EnvChange::RollbackTransaction(_)
                | EnvChange::TransactionEnded(_)
                | EnvChange::DefectTransaction(_) => self.transaction = 0,
                EnvChange::Database { new, .. } => self.database = Some(new),
                EnvChange::PacketSize { new, .. } => {
                    self.io.packet_size = usize::try_from(new).unwrap_or(self.io.packet_size);
                }
                _ => {}
            },
            _ => {}
        }
    }
}
