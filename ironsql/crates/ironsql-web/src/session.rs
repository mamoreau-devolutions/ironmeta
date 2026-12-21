//! The JavaScript-facing API.

use std::sync::Arc;

use futures_util::io::AsyncReadExt as _;
use gloo_net::websocket::futures::WebSocket;
use ironsql_async::{
    Client, Config, ConnectOptions, Credentials, EncryptionMode, IsolationLevel, NegotiatedEncryption, Results,
    RustlsConnector, SqlValue, SspiPackage, ToSql,
};
use js_sys::{Array, Object, Reflect};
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
}

#[wasm_bindgen]
impl SqlOptions {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// A trusted certificate (PEM) for the server: its CA, or its own certificate. A browser has no store of
    /// root certificates for the client to use: without one, only `TrustServerCertificate=true` connects with
    /// encryption over `/jet/fwd/tcp`.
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
}

/// A SQL Server session over a WebSocket to Devolutions Gateway: `wss://gateway/jet/fwd/tcp/{id}?token=...` for
/// TDS 7.x (TLS inside PRELOGIN, run here with pure-Rust cryptography) or TDS 8.0, or
/// `wss://gateway/jet/fwd/tls/{id}?token=...` for TDS 8.0 with the gateway running TLS.
#[wasm_bindgen]
pub struct SqlSession {
    client: Option<Client>,
}

#[wasm_bindgen]
impl SqlSession {
    /// Opens the WebSocket at `url` and logs in with `connection_string` (`Server=host,port;User Id=...;
    /// Password=...;Encrypt=...;Authentication=...`). `Server` names the server for TLS and Kerberos; the
    /// WebSocket decides where the bytes go. Windows authentication (`Authentication=Ntlm`, `Kerberos` or
    /// `Negotiate`, with `User Id=DOMAIN\user;Password=...`) uses NTLM, or Kerberos through `KDC
    /// Proxy=https://gateway/jet/KdcProxy/{token}`, reached with `fetch`.
    pub async fn connect(url: String, connection_string: String, options: SqlOptions) -> Result<SqlSession, JsValue> {
        let config = Config::from_connection_string(&connection_string).map_err(js_error)?;
        check(&config)?;
        let transport_is_tls = options.tls.unwrap_or_else(|| url.contains("/jet/fwd/tls/"));
        if transport_is_tls && config.encryption != EncryptionMode::Strict {
            return Err(js_error(
                "over /jet/fwd/tls the gateway runs TLS before any TDS message: use Encrypt=Strict (TDS 8.0)",
            ));
        }
        let tls = RustlsConnector::new(Arc::new(rustls_rustcrypto::provider()));
        let connect_options = ConnectOptions {
            tls: Some(&tls),
            network: Some(&FetchNetworkClient),
            transport_is_tls,
            ca_certificate: options.ca_certificate.as_deref().map(str::as_bytes),
        };
        let socket = Socket(Some(WebSocket::open(&url).map_err(js_error)?));
        let client = Client::connect(socket, config, connect_options)
            .await
            .map_err(js_error)?;
        Ok(Self { client: Some(client) })
    }

    fn client(&mut self) -> Result<&mut Client, JsValue> {
        self.client.as_mut().ok_or_else(|| js_error("the session is closed"))
    }

    /// The encryption in effect: `"strict"`, `"full"`, `"login-only"` or `"none"`. Over `/jet/fwd/tls`,
    /// `"strict"` means the gateway's TLS.
    #[wasm_bindgen(getter)]
    pub fn encryption(&self) -> String {
        let encryption = self.client.as_ref().map(|client| client.connection_info().encryption);
        String::from(match encryption {
            Some(NegotiatedEncryption::Strict) => "strict",
            Some(NegotiatedEncryption::Full) => "full",
            Some(NegotiatedEncryption::LoginOnly) => "login-only",
            _ => "none",
        })
    }

    /// The server's version, `major.minor.build`.
    #[wasm_bindgen(getter, js_name = serverVersion)]
    pub fn server_version(&self) -> Option<String> {
        let version = self.client.as_ref()?.connection_info().server_version;
        Some(format!("{}.{}.{}", version.major, version.minor, version.build))
    }

    /// The current database.
    #[wasm_bindgen(getter)]
    pub fn database(&self) -> Option<String> {
        self.client.as_ref()?.database().map(str::to_owned)
    }

    /// Runs `sql`; with `params` (an array), as `sp_executesql` with `@P1`, `@P2`, ... Parameters are `null`,
    /// booleans, numbers, `BigInt`s, strings or `Uint8Array`s. Returns `{ resultSets: [{ columns, rows }],
    /// rowCounts, returnStatus, messages }`: rows are arrays of values (`null`, boolean, number, `BigInt`,
    /// string or `Uint8Array`), `messages` the informational ones (`PRINT`). A server error rejects.
    pub async fn query(&mut self, sql: String, params: Option<Array>) -> Result<JsValue, JsValue> {
        let client = self.client()?;
        let results = match params {
            Some(params) if params.length() > 0 => {
                let values = params
                    .iter()
                    .map(|param| value::from_js(&param))
                    .collect::<Result<Vec<SqlValue>, String>>()
                    .map_err(js_error)?;
                let params: Vec<&dyn ToSql> = values.iter().map(|value| value as &dyn ToSql).collect();
                client.query(&sql, &params).await
            }
            _ => client.simple_query(&sql).await,
        }
        .map_err(js_error)?;
        Ok(results_object(&results))
    }

    /// Runs `sql` (with `params`, as [`query`](Self::query)) and returns the number of rows affected.
    pub async fn execute(&mut self, sql: String, params: Option<Array>) -> Result<f64, JsValue> {
        let results = self.query(sql, params).await?;
        let counts = Array::from(&Reflect::get(&results, &JsValue::from_str("rowCounts"))?);
        Ok(counts.iter().filter_map(|count| count.as_f64()).sum())
    }

    /// Begins a transaction (read committed).
    #[wasm_bindgen(js_name = beginTransaction)]
    pub async fn begin_transaction(&mut self) -> Result<(), JsValue> {
        self.client()?
            .begin_transaction(IsolationLevel::ReadCommitted)
            .await
            .map_err(js_error)
    }

    pub async fn commit(&mut self) -> Result<(), JsValue> {
        self.client()?.commit().await.map_err(js_error)
    }

    pub async fn rollback(&mut self) -> Result<(), JsValue> {
        self.client()?.rollback().await.map_err(js_error)
    }

    /// Closes the session and its WebSocket.
    pub async fn close(&mut self) -> Result<(), JsValue> {
        match self.client.take() {
            Some(client) => client.close().await.map_err(js_error),
            None => Ok(()),
        }
    }
}

/// Refuses what a browser cannot do, before anything is sent.
fn check(config: &Config) -> Result<(), JsValue> {
    match &config.credentials {
        Credentials::SqlServer { .. } | Credentials::AccessToken(_) => Ok(()),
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
    ) -> core::task::Poll<std::io::Result<usize>> {
        core::pin::Pin::new(self.get()).poll_read(cx, buf)
    }
}

impl futures_util::io::AsyncWrite for Socket {
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        core::pin::Pin::new(self.get()).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::pin::Pin::new(self.get()).poll_flush(cx)
    }

    fn poll_close(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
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
