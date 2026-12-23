//! The JavaScript-facing API.

use core::future::poll_fn;
use core::pin::pin;
use core::task::{Poll, Waker};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use futures_util::future::{Either, select};
use futures_util::io::AsyncReadExt as _;
use gloo_net::websocket::futures::WebSocket;
use ironsql_async::connector::config::without_path;
use ironsql_async::{
    AuthenticationParameters, BoxStream, BulkOptions, Client, Config, ConnectOptions, Credentials, DetachedStream,
    EncryptionMode, IsolationLevel, LocalBoxFuture, NegotiatedEncryption, QueryItem, Reconnector, Results,
    RustlsConnector, SqlValue, SspiPackage, Statement, ToSql, TokenSource,
};
use js_sys::{Array, Object, Reflect};
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;

use crate::network::FetchNetworkClient;
use crate::value;

fn js_error(e: impl core::fmt::Display) -> JsValue {
    JsError::new(&e.to_string()).into()
}

/// How to connect, beyond the connection string.
#[wasm_bindgen]
#[derive(Debug, Clone, Default)]
pub struct SqlOptions {
    ca_certificate: Option<String>,
    tls: Option<bool>,
    reconnect_url: Option<js_sys::Function>,
    token_provider: Option<js_sys::Function>,
}

#[wasm_bindgen]
impl SqlOptions {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// A trusted certificate (PEM) for the server: its CA, or its own certificate. A browser has no store of
    /// root certificates for the client to use: without one, encryption over `/jet/fwd/tcp` needs
    /// `Server Certificate SHA256`, or `TrustServerCertificate=true`, which `Encrypt=Strict` ignores.
    #[wasm_bindgen(js_name = caCertificate)]
    pub fn ca_certificate(mut self, pem: String) -> Self {
        self.ca_certificate = Some(pem);
        self
    }

    /// Whether the gateway speaks TLS to the server (`/jet/fwd/tls`, which needs `Encrypt=Strict`, TDS 8.0): then
    /// the gateway checks the server's certificate and the client sends TDS on the WebSocket directly. By
    /// default, guessed from the URL.
    pub fn tls(mut self, tls: bool) -> Self {
        self.tls = Some(tls);
        self
    }

    /// For session recovery: a function that returns the gateway URL of a new WebSocket to the same server (or a
    /// promise of one), such as a URL with a fresh association token. When the server closes an idle connection
    /// (a restart, a failover, a killed session, an idle timeout), the next call opens a new WebSocket and
    /// restores the session first, up to `ConnectRetryCount` times (1 by default; 0 turns it off). Without this
    /// function, the URL of the first connection is opened again, which Devolutions Gateway accepts only when its
    /// association token carries a `jet_reuse` claim (and then from the same client IP, for a session that was not
    /// killed, at most 10 times in the window): otherwise, return a URL with a fresh token.
    #[wasm_bindgen(js_name = reconnectUrl)]
    pub fn reconnect_url(mut self, url: js_sys::Function) -> Self {
        self.reconnect_url = Some(url);
        self
    }

    /// For `Authentication=ActiveDirectory...` (Microsoft Entra ID): a function that returns an access token (or a
    /// promise of one), such as one from MSAL.js. It gets `{ method, authority, resource, scope, userId, server,
    /// database }`: the method as in the connection string (`ActiveDirectoryInteractive`, ...), the authority and
    /// resource the server named, and `scope`, `<resource>/.default`. It is called for each login, session
    /// recovery included; MSAL.js caches and refreshes the token. A token acquired beforehand can go in the
    /// connection string instead (`Access Token=...`).
    #[wasm_bindgen(js_name = tokenProvider)]
    pub fn token_provider(mut self, provider: js_sys::Function) -> Self {
        self.token_provider = Some(provider);
        self
    }
}

/// The page's token provider ([`SqlOptions::token_provider`]).
#[derive(Debug, Clone)]
struct PageTokenSource(js_sys::Function);

impl PageTokenSource {
    async fn call(&self, parameters: &AuthenticationParameters) -> Result<String, JsValue> {
        let object = Object::new();
        let set = |name: &str, value: JsValue| Reflect::set(&object, &JsValue::from_str(name), &value);
        set(
            "method",
            JsValue::from_str(&format!("ActiveDirectory{:?}", parameters.method)),
        )?;
        set("authority", JsValue::from_str(&parameters.authority))?;
        set("resource", JsValue::from_str(&parameters.resource))?;
        set("scope", JsValue::from_str(&parameters.scope()))?;
        set(
            "userId",
            parameters.user_id.as_deref().map_or(JsValue::NULL, JsValue::from_str),
        )?;
        set("server", JsValue::from_str(&parameters.server))?;
        set(
            "database",
            parameters.database.as_deref().map_or(JsValue::NULL, JsValue::from_str),
        )?;
        let mut token = self.0.call1(&JsValue::NULL, &object)?;
        if let Some(promise) = token.dyn_ref::<js_sys::Promise>() {
            token = wasm_bindgen_futures::JsFuture::from(promise.clone()).await?;
        }
        token
            .as_string()
            .ok_or_else(|| js_error("tokenProvider must return an access token string"))
    }
}

impl TokenSource for PageTokenSource {
    fn token(&self, parameters: AuthenticationParameters) -> LocalBoxFuture<'_, ironsql_async::Result<String>> {
        Box::pin(async move {
            self.call(&parameters).await.map_err(|error| {
                ironsql_async::Error::Usage(format!(
                    "tokenProvider failed: {}",
                    error.as_string().unwrap_or_else(|| format!("{error:?}"))
                ))
            })
        })
    }
}

/// Opens a new WebSocket for session recovery ([`Client::set_reconnector`]).
struct WebReconnector {
    url: String,
    url_fn: Option<js_sys::Function>,
    tls: RustlsConnector,
    transport_is_tls: bool,
    ca_certificate: Option<String>,
    token_source: Option<PageTokenSource>,
}

impl WebReconnector {
    async fn url(&self) -> Result<String, JsValue> {
        let Some(url_fn) = &self.url_fn else {
            return Ok(self.url.clone());
        };
        let mut url = url_fn.call0(&JsValue::NULL)?;
        if let Some(promise) = url.dyn_ref::<js_sys::Promise>() {
            url = wasm_bindgen_futures::JsFuture::from(promise.clone()).await?;
        }
        url.as_string()
            .ok_or_else(|| js_error("reconnectUrl must return a URL string"))
    }
}

impl Reconnector for WebReconnector {
    fn open(&self) -> LocalBoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(async move {
            let url = self.url().await.map_err(|error| {
                std::io::Error::other(format!(
                    "reconnectUrl failed: {}",
                    error.as_string().unwrap_or_else(|| format!("{error:?}"))
                ))
            })?;
            let socket = open_socket(&url).map_err(std::io::Error::other)?;
            let stream: BoxStream = Box::new(Socket(Some(socket)));
            Ok(stream)
        })
    }

    fn options(&self) -> ConnectOptions<'_> {
        ConnectOptions {
            tls: Some(&self.tls),
            network: Some(&FetchNetworkClient),
            transport_is_tls: self.transport_is_tls,
            ca_certificate: self.ca_certificate.as_deref().map(str::as_bytes),
            token_source: self.token_source.as_ref().map(|source| source as &dyn TokenSource),
        }
    }
}

/// A SQL Server session over a WebSocket to Devolutions Gateway: `wss://gateway/jet/fwd/tcp/{id}?token=...` for
/// TDS 7.x (TLS inside PRELOGIN, run here with pure-Rust cryptography) or TDS 8.0, or
/// `wss://gateway/jet/fwd/tls/{id}?token=...` for TDS 8.0 with the gateway running TLS.
///
/// One call runs at a time: another one made meanwhile is refused. The properties can be read at any time; while a call
/// runs, they are those from before it.
//
// Every method takes `&self`: with `&mut self`, wasm-bindgen would refuse even the properties while a call runs, with an
// error about unsafe aliasing.
#[wasm_bindgen]
pub struct SqlSession {
    shared: Rc<Shared>,
}

/// What the session's properties tell.
#[derive(Clone, Default)]
struct Info {
    encryption: &'static str,
    server_version: String,
    reconnections: u32,
    mars: bool,
    database: Option<String>,
}

impl Info {
    fn of(client: &Client) -> Self {
        let connection = client.connection_info();
        let version = connection.server_version;
        Self {
            encryption: match connection.encryption {
                NegotiatedEncryption::Strict => "strict",
                NegotiatedEncryption::Full => "full",
                NegotiatedEncryption::LoginOnly => "login-only",
                NegotiatedEncryption::None => "none",
            },
            server_version: format!("{}.{}.{}", version.major, version.minor, version.build),
            reconnections: client.reconnections(),
            mars: client.is_mars(),
            database: client.database().map(str::to_owned),
        }
    }
}

/// The client, shared by a session and its streams; each call holds it while it runs.
struct Shared {
    client: RefCell<Option<Client>>,
    /// What the client said of itself last, for the page to read while a call holds it.
    info: RefCell<Info>,
    closed: Cell<bool>,
}

impl Shared {
    fn new(client: Client) -> Self {
        Self {
            info: RefCell::new(Info::of(&client)),
            client: RefCell::new(Some(client)),
            closed: Cell::new(false),
        }
    }

    fn lease(&self) -> Result<Lease<'_>, JsValue> {
        if self.closed.get() {
            return Err(js_error("the session is closed"));
        }
        match self.client.borrow_mut().take() {
            Some(client) => Ok(Lease {
                shared: self,
                client: Some(client),
            }),
            None => Err(js_error(
                "the session is busy: wait for its pending call before the next one",
            )),
        }
    }

    fn info(&self) -> Info {
        self.info.borrow().clone()
    }
}

/// The client taken from the session for one call, and given back when the call ends.
struct Lease<'a> {
    shared: &'a Shared,
    client: Option<Client>,
}

impl Lease<'_> {
    fn client(&mut self) -> &mut Client {
        self.client.as_mut().expect("present until dropped")
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            *self.shared.info.borrow_mut() = Info::of(&client);
            *self.shared.client.borrow_mut() = Some(client);
        }
    }
}

fn bulk_options(options: Option<&Object>) -> Result<BulkOptions, JsValue> {
    let mut bulk = BulkOptions::default();
    let Some(options) = options else {
        return Ok(bulk);
    };
    let flag = |name: &str| -> Result<bool, JsValue> {
        Ok(Reflect::get(options, &JsValue::from_str(name))?
            .as_bool()
            .unwrap_or(false))
    };
    bulk.keep_identity = flag("keepIdentity")?;
    bulk.keep_nulls = flag("keepNulls")?;
    bulk.table_lock = flag("tableLock")?;
    bulk.check_constraints = flag("checkConstraints")?;
    bulk.fire_triggers = flag("fireTriggers")?;
    let columns = Reflect::get(options, &JsValue::from_str("columns"))?;
    if !columns.is_undefined() && !columns.is_null() {
        let names = Array::from(&columns)
            .iter()
            .map(|name| {
                name.as_string()
                    .ok_or_else(|| js_error("columns must be an array of names"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        bulk.columns = Some(names);
    }
    Ok(bulk)
}

fn params(params: Option<Array>) -> Result<Vec<SqlValue>, JsValue> {
    params
        .map(|params| {
            params
                .iter()
                .map(|param| value::from_js(&param))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(js_error)
}

#[wasm_bindgen]
impl SqlSession {
    /// Opens the WebSocket at `url` and logs in with `connection_string` (`Server=host,port;User Id=...;
    /// Password=...;Encrypt=...;Authentication=...`). `Server` names the server for TLS and Kerberos; the
    /// WebSocket decides where the bytes go. Windows authentication (`Authentication=Ntlm`, `Kerberos` or
    /// `Negotiate`, with `User Id=DOMAIN\user;Password=...`) uses NTLM, or Kerberos through `KDC
    /// Proxy=https://gateway/jet/KdcProxy/{token}`, reached with `fetch`.
    ///
    /// A server that routes the client elsewhere (Azure SQL redirection, read-only routing) rejects with an error
    /// whose `routing` is `{ host, port, database }`: open a gateway session to that server and connect again
    /// with `Server=host,port` (and `Database`, when set).
    pub async fn connect(url: String, connection_string: String, options: SqlOptions) -> Result<SqlSession, JsValue> {
        let config = Config::from_connection_string(&connection_string).map_err(js_error)?;
        check(&config, options.token_provider.is_some())?;
        let transport_is_tls = options.tls.unwrap_or_else(|| url.contains("/jet/fwd/tls/"));
        if transport_is_tls && config.encryption != EncryptionMode::Strict {
            return Err(js_error(
                "over /jet/fwd/tls the gateway runs TLS before any TDS message: use Encrypt=Strict (TDS 8.0)",
            ));
        }
        let tls = RustlsConnector::new(Arc::new(crate::tls_provider()));
        let token_source = options.token_provider.map(PageTokenSource);
        let connect_options = ConnectOptions {
            tls: Some(&tls),
            network: Some(&FetchNetworkClient),
            transport_is_tls,
            ca_certificate: options.ca_certificate.as_deref().map(str::as_bytes),
            token_source: token_source.as_ref().map(|source| source as &dyn TokenSource),
        };
        let socket = Socket(Some(open_socket(&url).map_err(js_error)?));
        let mut client = Client::connect(socket, config, connect_options)
            .await
            .map_err(connect_error)?;
        client.set_reconnector(WebReconnector {
            url,
            url_fn: options.reconnect_url,
            tls,
            transport_is_tls,
            ca_certificate: options.ca_certificate,
            token_source,
        });
        Ok(Self {
            shared: Rc::new(Shared::new(client)),
        })
    }

    /// The encryption in effect: `"strict"`, `"full"`, `"login-only"` or `"none"`. Over `/jet/fwd/tls`,
    /// `"strict"` means the gateway's TLS.
    #[wasm_bindgen(getter)]
    pub fn encryption(&self) -> String {
        String::from(self.shared.info().encryption)
    }

    /// The server's version, `major.minor.build`.
    #[wasm_bindgen(getter, js_name = serverVersion)]
    pub fn server_version(&self) -> Option<String> {
        Some(self.shared.info().server_version)
    }

    /// How many times the session was restored on a new WebSocket (see `SqlOptions.reconnectUrl`).
    #[wasm_bindgen(getter)]
    pub fn reconnections(&self) -> u32 {
        self.shared.info().reconnections
    }

    /// `false` once the connection is closed or broken: by this page, or by the server or the gateway while it was idle,
    /// in which case the next call opens another one if it can (see `SqlOptions.reconnectUrl`). `true` during a call.
    /// MARS connections are not checked while idle.
    #[wasm_bindgen(getter)]
    pub fn connected(&self) -> bool {
        // Busy when it cannot be leased, unless it is closed.
        match self.shared.lease() {
            Ok(mut lease) => lease.client().check_alive(),
            Err(_) => !self.shared.closed.get(),
        }
    }

    /// `true` when the connection runs MARS (`MultipleActiveResultSets=true` in the connection string, and the
    /// server agreed).
    #[wasm_bindgen(getter)]
    pub fn mars(&self) -> bool {
        self.shared.info().mars
    }

    /// Opens another session on this MARS connection: an `SqlSession` whose calls run alongside this one's, over
    /// the same WebSocket and in the same transaction. The connection closes with its last session.
    #[wasm_bindgen(js_name = openSession)]
    pub fn open_session(&self) -> Result<SqlSession, JsValue> {
        let client = self
            .shared
            .client
            .borrow()
            .as_ref()
            .map(Client::new_session)
            .ok_or_else(|| js_error("the session is closed or busy"))?
            .map_err(js_error)?;
        Ok(Self {
            shared: Rc::new(Shared::new(client)),
        })
    }

    /// The current database.
    #[wasm_bindgen(getter)]
    pub fn database(&self) -> Option<String> {
        self.shared.info().database
    }

    /// Runs `sql`; with `params` (an array), as `sp_executesql` with `@P1`, `@P2`, ... Parameters are `null`,
    /// booleans, numbers, `BigInt`s, strings or `Uint8Array`s. Returns `{ resultSets: [{ columns, rows }],
    /// rowCounts, returnStatus, messages }`: rows are arrays of values (`null`, boolean, number, `BigInt`,
    /// string or `Uint8Array`), `messages` the informational ones (`PRINT`). A server error rejects.
    pub async fn query(&self, sql: String, params: Option<Array>) -> Result<JsValue, JsValue> {
        let values = self::params(params)?;
        let params: Vec<&dyn ToSql> = values.iter().map(|value| value as &dyn ToSql).collect();
        let mut lease = self.shared.lease()?;
        let results = lease.client().query(&sql, &params).await.map_err(js_error)?;
        Ok(results_object(&results))
    }

    /// Runs `sql` (with `params`, as [`query`](Self::query)) and returns an [`SqlStream`] that reads the response as
    /// it arrives. While it is open, a call on the session reads the rest of its response first, and the stream
    /// ends.
    #[wasm_bindgen(js_name = queryStream)]
    pub async fn query_stream(&self, sql: String, params: Option<Array>) -> Result<SqlStream, JsValue> {
        let values = self::params(params)?;
        let params: Vec<&dyn ToSql> = values.iter().map(|value| value as &dyn ToSql).collect();
        let mut lease = self.shared.lease()?;
        let state = lease
            .client()
            .query_stream(&sql, &params)
            .await
            .map_err(js_error)?
            .detach();
        Ok(SqlStream {
            shared: Rc::clone(&self.shared),
            state: RefCell::new(Some(state)),
            read: ReadState::default(),
        })
    }

    /// Runs `sql` (with `params`, as [`query`](Self::query)) and returns the number of rows affected.
    pub async fn execute(&self, sql: String, params: Option<Array>) -> Result<f64, JsValue> {
        let results = self.query(sql, params).await?;
        let counts = Array::from(&Reflect::get(&results, &JsValue::from_str("rowCounts"))?);
        Ok(counts.iter().filter_map(|count| count.as_f64()).sum())
    }

    /// Inserts `rows` (an array of arrays of values, as parameters) into `table` with a bulk load, and returns the
    /// number of rows inserted. By default rows hold every insertable column in table order (identity, computed
    /// and `rowversion` columns are skipped); `options` may set `columns` (an array of names, the order of the
    /// values), `keepIdentity`, `keepNulls`, `tableLock`, `checkConstraints` and `fireTriggers`.
    #[wasm_bindgen(js_name = bulkInsert)]
    pub async fn bulk_insert(&self, table: String, rows: Array, options: Option<Object>) -> Result<f64, JsValue> {
        let options = bulk_options(options.as_ref())?;
        let rows = rows
            .iter()
            .map(|row| {
                if !Array::is_array(&row) {
                    return Err(js_error("each row must be an array of values"));
                }
                Array::from(&row)
                    .iter()
                    .map(|v| value::from_js(&v).map_err(js_error))
                    .collect()
            })
            .collect::<Result<Vec<Vec<SqlValue>>, JsValue>>()?;
        let mut lease = self.shared.lease()?;
        let mut bulk = lease
            .client()
            .bulk_insert_with(&table, &options)
            .await
            .map_err(js_error)?;
        for row in &rows {
            bulk.send(row).await.map_err(js_error)?;
        }
        let inserted = bulk.finalize().await.map_err(js_error)?;
        #[expect(clippy::cast_precision_loss, reason = "row counts fit a JavaScript number")]
        Ok(inserted as f64)
    }

    /// A statement prepared on the server the first time it runs (`sp_prepexec`), then run by handle
    /// (`sp_execute`): for a query run many times. Run it with [`queryPrepared`](Self::query_prepared).
    pub fn prepare(&self, sql: String) -> SqlStatement {
        SqlStatement {
            statement: Statement::new(sql),
        }
    }

    /// Runs a prepared statement with `params` (an array), as [`query`](Self::query) runs SQL.
    #[wasm_bindgen(js_name = queryPrepared)]
    pub async fn query_prepared(&self, statement: &SqlStatement, params: Option<Array>) -> Result<JsValue, JsValue> {
        let values = self::params(params)?;
        let params: Vec<&dyn ToSql> = values.iter().map(|value| value as &dyn ToSql).collect();
        let mut lease = self.shared.lease()?;
        let results = lease
            .client()
            .query_prepared(&statement.statement, &params)
            .await
            .map_err(js_error)?;
        Ok(results_object(&results))
    }

    /// Releases a prepared statement's plan on the server.
    pub async fn unprepare(&self, statement: &SqlStatement) -> Result<(), JsValue> {
        self.shared
            .lease()?
            .client()
            .unprepare(&statement.statement)
            .await
            .map_err(js_error)
    }

    /// Sets a savepoint in the current transaction.
    #[wasm_bindgen(js_name = saveTransaction)]
    pub async fn save_transaction(&self, name: String) -> Result<(), JsValue> {
        self.shared
            .lease()?
            .client()
            .save_transaction(&name)
            .await
            .map_err(js_error)
    }

    /// Rolls back to a savepoint; the transaction goes on.
    #[wasm_bindgen(js_name = rollbackTo)]
    pub async fn rollback_to(&self, name: String) -> Result<(), JsValue> {
        self.shared.lease()?.client().rollback_to(&name).await.map_err(js_error)
    }

    /// Begins a transaction (read committed).
    #[wasm_bindgen(js_name = beginTransaction)]
    pub async fn begin_transaction(&self) -> Result<(), JsValue> {
        self.shared
            .lease()?
            .client()
            .begin_transaction(IsolationLevel::ReadCommitted)
            .await
            .map_err(js_error)
    }

    pub async fn commit(&self) -> Result<(), JsValue> {
        self.shared.lease()?.client().commit().await.map_err(js_error)
    }

    pub async fn rollback(&self) -> Result<(), JsValue> {
        self.shared.lease()?.client().rollback().await.map_err(js_error)
    }

    /// Closes the session and its WebSocket.
    pub async fn close(&self) -> Result<(), JsValue> {
        if self.shared.closed.get() {
            return Ok(());
        }
        let mut lease = self.shared.lease()?;
        self.shared.closed.set(true);
        let client = lease.client.take().expect("present until dropped");
        client.close().await.map_err(js_error)
    }
}

/// A response read as it arrives, from [`SqlSession::query_stream`]: large results need not be held in memory, and
/// the request can be cancelled, also while a `next()` is pending.
#[wasm_bindgen]
pub struct SqlStream {
    shared: Rc<Shared>,
    /// `None` once the response ended, or while a read holds it.
    state: RefCell<Option<DetachedStream>>,
    read: ReadState,
}

/// A read in progress, and a cancel waiting for it.
#[derive(Default)]
struct ReadState {
    /// A `next()` holds the stream.
    pending: Cell<bool>,
    /// `cancel()` was called while it did: the read sends the attention.
    cancel: Cell<bool>,
    /// Wakes the pending read when a cancel comes.
    read_waker: RefCell<Option<Waker>>,
    /// Wakes the cancels waiting for the read to end.
    done_wakers: RefCell<Vec<Waker>>,
}

#[wasm_bindgen]
impl SqlStream {
    /// The next part of the response, or `null` at its end: `{ type: "metadata", columns }` when a result set
    /// starts (column names), `{ type: "row", values }`, `{ type: "done", rowCount }` (a number, or `null`) at the
    /// end of each statement, `{ type: "message", number, message }` (`PRINT`), `{ type: "returnStatus", value }`,
    /// `{ type: "output", name, value }`. A server error rejects, after what came before it. Rejects too when
    /// another call on the session read the rest of the response. Resolves to `null` when `cancel()` stops it.
    pub async fn next(&self) -> Result<JsValue, JsValue> {
        Ok(self.advance(false).await?.map_or(JsValue::NULL, item_object))
    }

    /// The values of the next row, skipping the other parts of the response; `null` at its end.
    #[wasm_bindgen(js_name = nextRow)]
    pub async fn next_row(&self) -> Result<JsValue, JsValue> {
        Ok(match self.advance(true).await? {
            Some(QueryItem::Row(row)) => row.values().iter().map(value::to_js).collect::<Array>().into(),
            _ => JsValue::NULL,
        })
    }

    /// Stops the request (an attention): the server stops sending, and the session is ready for the next call. Use
    /// it when a timeout of the page's fires, also while a `next()` is pending: that call then resolves to
    /// `null`, and this one once the server confirmed.
    pub async fn cancel(&self) -> Result<(), JsValue> {
        if self.read.pending.get() {
            self.read.cancel.set(true);
            if let Some(waker) = self.read.read_waker.borrow_mut().take() {
                waker.wake();
            }
            poll_fn(|cx| {
                if self.read.pending.get() {
                    self.read.done_wakers.borrow_mut().push(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            return Ok(());
        }
        let Some((state, mut lease)) = self.take()? else {
            return Ok(());
        };
        state
            .attach(lease.client())
            .map_err(js_error)?
            .cancel()
            .await
            .map_err(js_error)
    }
}

/// Ends a read: wakes the cancels waiting for it.
struct ReadGuard<'a>(&'a ReadState);

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        self.0.pending.set(false);
        self.0.cancel.set(false);
        self.0.read_waker.borrow_mut().take();
        for waker in self.0.done_wakers.borrow_mut().drain(..) {
            waker.wake();
        }
    }
}

impl SqlStream {
    /// The stream's state and the session's client, for a call; `None` once the stream ended. A busy session is an
    /// error that leaves the stream as it was: it did not end.
    fn take(&self) -> Result<Option<(DetachedStream, Lease<'_>)>, JsValue> {
        if self.state.borrow().is_none() {
            return Ok(None);
        }
        let lease = self.shared.lease()?;
        Ok(self.state.borrow_mut().take().map(|state| (state, lease)))
    }

    /// The next item (row), with the stream attached to the session's client for the call. The stream ends with
    /// the response, with an error, or with a cancel, which this read then sends.
    async fn advance(&self, rows_only: bool) -> Result<Option<QueryItem>, JsValue> {
        if self.read.pending.get() {
            return Err(js_error(
                "the stream is busy: wait for its pending next() before the next one",
            ));
        }
        let Some((state, mut lease)) = self.take()? else {
            return Ok(None);
        };
        self.read.pending.set(true);
        let _guard = ReadGuard(&self.read);
        let mut stream = state.attach(lease.client()).map_err(js_error)?;
        let cancelled = poll_fn(|cx| {
            if self.read.cancel.get() {
                Poll::Ready(())
            } else {
                *self.read.read_waker.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        });
        let item = {
            // Reading is resumable: a read cut short by the cancel leaves the stream where it was.
            let read = async {
                if rows_only {
                    stream.next_row().await.map(|row| row.map(QueryItem::Row))
                } else {
                    stream.next().await
                }
            };
            match select(Box::pin(read), pin!(cancelled)).await {
                Either::Left((item, _)) => Some(item),
                Either::Right(((), _)) => None,
            }
        };
        let Some(item) = item else {
            Box::pin(stream.cancel()).await.map_err(js_error)?;
            return Ok(None);
        };
        let item = item.map_err(js_error)?;
        if item.is_some() {
            *self.state.borrow_mut() = Some(stream.detach());
        }
        Ok(item)
    }
}

fn item_object(item: QueryItem) -> JsValue {
    let object = Object::new();
    let kind = match item {
        QueryItem::Metadata(columns) => {
            let names: Array = columns.iter().map(|column| JsValue::from_str(&column.name)).collect();
            set(&object, "columns", &names);
            "metadata"
        }
        QueryItem::Row(row) => {
            set(
                &object,
                "values",
                &row.values().iter().map(value::to_js).collect::<Array>(),
            );
            "row"
        }
        QueryItem::Done(count) => {
            #[expect(clippy::cast_precision_loss, reason = "row counts fit a JavaScript number")]
            let count = count.map_or(JsValue::NULL, |count| JsValue::from_f64(count as f64));
            set(&object, "rowCount", &count);
            "done"
        }
        QueryItem::Message(message) => {
            set(&object, "number", &JsValue::from(message.number));
            set(&object, "message", &JsValue::from_str(&message.message));
            "message"
        }
        QueryItem::ReturnStatus(status) => {
            set(&object, "value", &JsValue::from(status));
            "returnStatus"
        }
        QueryItem::Output(output) => {
            set(&object, "name", &JsValue::from_str(&output.name));
            set(&object, "value", &value::to_js(&output.value));
            "output"
        }
    };
    set(&object, "type", &JsValue::from_str(kind));
    object.into()
}

/// A statement from [`SqlSession::prepare`].
#[wasm_bindgen]
pub struct SqlStatement {
    statement: Statement,
}

#[wasm_bindgen]
impl SqlStatement {
    #[wasm_bindgen(getter)]
    pub fn sql(&self) -> String {
        self.statement.sql().to_owned()
    }
}

/// Refuses what a browser cannot do, before anything is sent.
fn check(config: &Config, token_provider: bool) -> Result<(), JsValue> {
    match &config.credentials {
        Credentials::SqlServer { .. } | Credentials::AccessToken(_) => Ok(()),
        Credentials::Entra(_) if token_provider => Ok(()),
        Credentials::Entra(_) => Err(js_error(
            "Authentication=ActiveDirectory... in a browser needs SqlOptions.tokenProvider (MSAL.js, say), or an \
             Access Token in the connection string",
        )),
        Credentials::Sspi(sspi) => {
            let kerberos = matches!(sspi.package, SspiPackage::Kerberos | SspiPackage::Negotiate);
            match &sspi.kdc_url {
                Some(url) if url.starts_with("https://") || url.starts_with("http://") => Ok(()),
                Some(_) => Err(js_error(
                    "a browser reaches the KDC only through a KDC proxy: KDC Proxy=https://.../KdcProxy",
                )),
                None if kerberos && sspi.package == SspiPackage::Kerberos => Err(js_error(
                    "Kerberos in a browser needs a KDC proxy (KDC Proxy=https://.../KdcProxy)",
                )),
                None => Ok(()),
            }
        }
        _ => Err(js_error(
            "acquire the Microsoft Entra ID token in the page and pass it as Access Token",
        )),
    }
}

/// Opens a WebSocket. The error has the URL without its token, and not the browser's reason, which quotes the URL.
fn open_socket(url: &str) -> Result<WebSocket, String> {
    WebSocket::open(url).map_err(|error| format!("the WebSocket {} did not open: {}", without_path(url), error.name))
}

/// The WebSocket, which is never dropped before its close event: dropped, it closes and finishes in the
/// background of the page, as does a session dropped without `close`, or one whose login failed.
struct Socket(Option<WebSocket>);

impl Socket {
    fn get(&mut self) -> &mut WebSocket {
        self.0.as_mut().expect("present until dropped")
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(socket) = self.0.take() {
            wasm_bindgen_futures::spawn_local(finish(socket));
        }
    }
}

impl futures_util::io::AsyncRead for Socket {
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        core::pin::Pin::new(self.get()).poll_read(cx, buf)
    }
}

impl futures_util::io::AsyncWrite for Socket {
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        core::pin::Pin::new(self.get()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: core::pin::Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> Poll<std::io::Result<()>> {
        core::pin::Pin::new(self.get()).poll_flush(cx)
    }

    fn poll_close(mut self: core::pin::Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> Poll<std::io::Result<()>> {
        core::pin::Pin::new(self.get()).poll_close(cx)
    }
}

/// Reads a closing WebSocket to its end, in the background of the page, so that it is dropped only after its
/// close event: gloo-net's callbacks go with it, and a close event after them throws.
async fn finish(mut socket: WebSocket) {
    let _ = futures_util::io::AsyncWriteExt::close(&mut socket).await;
    let mut buffer = [0; 4096];
    while let Ok(n) = socket.read(&mut buffer).await {
        if n == 0 {
            break;
        }
    }
}

/// A login error; a routing redirection carries `routing: { host, port, database }`, the server to log in to with
/// a WebSocket of its own.
fn connect_error(error: ironsql_async::Error) -> JsValue {
    let js = js_error(&error);
    if let ironsql_async::Error::Routed(routing) = &error {
        let target = Object::new();
        set(&target, "host", &JsValue::from_str(&routing.host));
        set(&target, "port", &JsValue::from(routing.port));
        set(
            &target,
            "database",
            &routing.database.as_deref().map_or(JsValue::NULL, JsValue::from_str),
        );
        set(&js.clone().unchecked_into(), "routing", &target);
    }
    js
}

fn set(object: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(object, &JsValue::from_str(key), value);
}

fn results_object(results: &Results) -> JsValue {
    let sets: Array = results
        .result_sets
        .iter()
        .map(|result_set| {
            let columns: Array = result_set
                .columns
                .iter()
                .map(|column| JsValue::from_str(&column.name))
                .collect();
            let rows: Array = result_set
                .rows
                .iter()
                .map(|row| row.values().iter().map(value::to_js).collect::<Array>())
                .collect();
            let object = Object::new();
            set(&object, "columns", &columns);
            set(&object, "rows", &rows);
            JsValue::from(object)
        })
        .collect();
    #[expect(clippy::cast_precision_loss, reason = "row counts fit a JavaScript number")]
    let counts: Array = results
        .row_counts
        .iter()
        .map(|count| JsValue::from_f64(*count as f64))
        .collect();
    let messages: Array = results
        .messages
        .iter()
        .map(|message| JsValue::from_str(&message.message))
        .collect();
    let object = Object::new();
    set(&object, "resultSets", &sets);
    set(&object, "rowCounts", &counts);
    set(
        &object,
        "returnStatus",
        &results.return_status.map_or(JsValue::NULL, JsValue::from),
    );
    set(&object, "messages", &messages);
    object.into()
}
