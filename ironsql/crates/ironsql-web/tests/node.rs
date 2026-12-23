//! The WebAssembly build in Node.js (its WebSocket and fetch are the browser's), through ironsql-async's stand-in
//! for Devolutions Gateway's `/jet/fwd/tcp` and `/jet/fwd/tls`. Start it, put the variables it prints in the
//! environment, then run:
//!
//! ```sh
//! cargo run -p ironsql-async --example sql_gateway_standin   # prints IRONSQL_WEB_TEST_TCP=..., _TLS=..., _CERTIFICATE_SHA256=...
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironsql-web --target wasm32-unknown-unknown
//! ```
//!
//! Against a real server: start the stand-in with `-- sql.example.com:1433` (it prints
//! `IRONSQL_WEB_TEST_LIVE_TCP`), and set `IRONSQL_WEB_TEST_SERVER` (the server's DNS name), `IRONSQL_WEB_TEST_USER`
//! (`DOMAIN\user`), `IRONSQL_WEB_TEST_PASSWORD` and `IRONSQL_WEB_TEST_KDC_PROXY` (a KDC proxy URL; Node.js trusts its
//! CA through `NODE_EXTRA_CA_CERTS`).
//!
//! Without the variables the tests return at once.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironsql_web::{SqlOptions, SqlSession};
use js_sys::{Array, Reflect};
use wasm_bindgen::{JsCast as _, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

const LOGIN: &str = "User Id=sa;Password=Passw0rd;TrustServerCertificate=true";

/// Node.js 22 has `WebSocket` but not `CloseEvent`, which gloo-net's close handler expects.
fn close_event_shim() {
    let shim = js_sys::Function::new_no_args(
        "if (typeof globalThis.CloseEvent === 'undefined') { \
           globalThis.CloseEvent = class CloseEvent extends Event { \
             constructor(type, init = {}) { super(type, init); \
               this.code = init.code ?? 0; this.reason = init.reason ?? ''; this.wasClean = init.wasClean ?? false; } \
           }; \
         }",
    );
    shim.call0(&JsValue::UNDEFINED).unwrap();
}

/// `process.env[name]`, in Node.js.
fn env(name: &str) -> Option<String> {
    close_event_shim();
    let global = js_sys::global();
    let process = Reflect::get(&global, &JsValue::from_str("process")).ok()?;
    let env = Reflect::get(&process, &JsValue::from_str("env")).ok()?;
    Reflect::get(&env, &JsValue::from_str(name)).ok()?.as_string()
}

fn get(object: &JsValue, key: &str) -> JsValue {
    Reflect::get(object, &JsValue::from_str(key)).unwrap()
}

/// The first value of the first row of the first result set.
fn scalar(results: &JsValue) -> JsValue {
    let sets = Array::from(&get(results, "resultSets"));
    let rows = Array::from(&get(&sets.get(0), "rows"));
    Array::from(&rows.get(0)).get(0)
}

/// Queries with and without parameters, errors, transactions.
async fn exercise(session: &SqlSession) {
    let results = session.query("SELECT 1".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("SELECT 1"));
    let columns = Array::from(&get(&Array::from(&get(&results, "resultSets")).get(0), "columns"));
    assert_eq!(columns.get(0).as_string().as_deref(), Some("sql"));

    let results = session
        .query("SELECT @P1".to_owned(), Some(Array::of1(&JsValue::from(42))))
        .await
        .unwrap();
    assert_eq!(scalar(&results).as_f64(), Some(42.0));
    let results = session
        .query("SELECT @P1".to_owned(), Some(Array::of1(&"héllo".into())))
        .await
        .unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("héllo"));

    assert!(session.query("FAIL".to_owned(), None).await.is_err());

    session.begin_transaction().await.unwrap();
    let results = session.query("TRAN".to_owned(), None).await.unwrap();
    assert!(scalar(&results).is_bigint());
    session.commit().await.unwrap();
    session.begin_transaction().await.unwrap();
    session.rollback().await.unwrap();

    stream(session).await;
}

/// Responses read as they arrive, a stream a later call ends, and a cancelled request.
async fn stream(session: &SqlSession) {
    let stream = session.query_stream("BIG".to_owned(), None).await.unwrap();
    let mut kinds = Vec::new();
    let mut rows = 0;
    loop {
        let item = stream.next().await.unwrap();
        if item.is_null() {
            break;
        }
        let kind = get(&item, "type").as_string().unwrap();
        if kind == "row" {
            assert_eq!(
                Array::from(&get(&item, "values")).get(0).as_f64(),
                Some(f64::from(rows))
            );
            rows += 1;
        } else {
            kinds.push(kind);
        }
    }
    assert_eq!(rows, 20_000);
    assert_eq!(kinds, ["metadata", "done"]);
    assert!(stream.next().await.unwrap().is_null());

    // A call on the session reads the rest of the stream's response, and the stream ends.
    let stream = session.query_stream("BIG".to_owned(), None).await.unwrap();
    let row = stream.next_row().await.unwrap();
    assert_eq!(Array::from(&row).get(0).as_f64(), Some(0.0));
    let results = session.query("after".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("after"));
    assert!(stream.next().await.is_err());

    let stream = session
        .query_stream("SELECT @P1".to_owned(), Some(Array::of1(&JsValue::from(7))))
        .await
        .unwrap();
    assert_eq!(
        Array::from(&stream.next_row().await.unwrap()).get(0).as_f64(),
        Some(7.0)
    );

    // A server error rejects, after the items that came before it.
    let stream = session.query_stream("FAIL".to_owned(), None).await.unwrap();
    let mut items = 0;
    while let Ok(item) = stream.next().await {
        assert!(!item.is_null(), "no error");
        items += 1;
        assert!(items < 10);
    }

    // A prepared statement, run three times; savepoints.
    let statement = session.prepare("SELECT @P1".to_owned());
    for n in 1..=3 {
        let results = session
            .query_prepared(&statement, Some(Array::of1(&JsValue::from(n))))
            .await
            .unwrap();
        assert_eq!(scalar(&results).as_f64(), Some(f64::from(n)));
    }
    session.unprepare(&statement).await.unwrap();
    session.begin_transaction().await.unwrap();
    session.save_transaction("sp1".to_owned()).await.unwrap();
    session.rollback_to("sp1".to_owned()).await.unwrap();
    session.commit().await.unwrap();

    // A bulk insert, through the stand-in's `people` table.
    let rows: Array = (0..1_000)
        .map(|n| Array::of2(&JsValue::from_str(&format!("p{n}")), &JsValue::from(n)))
        .collect();
    let inserted = session.bulk_insert("people".to_owned(), rows, None).await.unwrap();
    assert_eq!(inserted, 1_000.0);

    // Read while another call holds the session: refused, and the response that call read to its end is not one
    // that ended normally.
    let stream = session.query_stream("BIG".to_owned(), None).await.unwrap();
    let (results, item) = futures_util::future::join(session.query("busy".to_owned(), None), stream.next()).await;
    assert_eq!(scalar(&results.unwrap()).as_string().as_deref(), Some("busy"));
    assert!(item.is_err());
    assert!(stream.next().await.is_err(), "a cut response looks complete");
    assert!(stream.next().await.unwrap().is_null());

    // Cancelled before the server's one-minute wait ends.
    let started = js_sys::Date::now();
    let stream = session.query_stream("SLOW".to_owned(), None).await.unwrap();
    stream.cancel().await.unwrap();
    assert!(js_sys::Date::now() - started < 10_000.0);
    let results = session.query("again".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("again"));

    // Cancelled while a `next()` waits on it: that call resolves to `null`, and the session goes on.
    let started = js_sys::Date::now();
    let stream = session.query_stream("SLOW".to_owned(), None).await.unwrap();
    let (item, cancelled) = futures_util::future::join(stream.next(), stream.cancel()).await;
    assert!(item.unwrap().is_null());
    cancelled.unwrap();
    assert!(stream.next().await.unwrap().is_null());
    assert!(js_sys::Date::now() - started < 10_000.0);
    let results = session.query("after".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("after"));
}

/// `/jet/fwd/tcp`, TDS 7.x: no encryption, login-only, and full TLS inside PRELOGIN with pure-Rust cryptography;
/// then TDS 8.0 with TLS in the page.
/// The browser quotes a URL it does not accept; the token in it is not for an error.
#[wasm_bindgen_test]
async fn the_token_of_the_gateway_stays_out_of_errors() {
    let url = String::from("wss://gateway.example:port/jet/fwd/tcp/1?token=made-up-token");
    let connection_string = format!("Server=localhost;{LOGIN};Encrypt=NotSupported");
    let Err(error) = SqlSession::connect(url, connection_string, SqlOptions::new()).await else {
        panic!("not a URL");
    };
    let message = get(&error, "message").as_string().unwrap();
    assert!(message.contains("gateway.example"), "{message}");
    assert!(!message.contains("made-up-token"), "{message}");
}

#[wasm_bindgen_test]
async fn through_jet_fwd_tcp() {
    let Some(url) = env("IRONSQL_WEB_TEST_TCP") else {
        return;
    };
    for (encrypt, expected) in [
        ("NotSupported", "none"),
        ("false", "login-only"),
        ("true", "full"),
        ("Strict", "strict"),
    ] {
        let mut connection_string = format!("Server=localhost;{LOGIN};Encrypt={encrypt}");
        if encrypt == "Strict" {
            // The certificate is validated, whatever `LOGIN` says.
            let refused = SqlSession::connect(url.clone(), connection_string.clone(), SqlOptions::new()).await;
            assert!(refused.is_err());
            let pin = env("IRONSQL_WEB_TEST_CERTIFICATE_SHA256").expect("printed by the stand-in");
            connection_string.push_str(&format!(";Server Certificate SHA256={pin}"));
        }
        let session = SqlSession::connect(url.clone(), connection_string, SqlOptions::new())
            .await
            .expect("login");
        assert_eq!(session.encryption(), expected);
        assert!(session.server_version().is_some());
        exercise(&session).await;
        session.close().await.unwrap();
    }
}

/// MARS: two sessions on one WebSocket, their calls running at the same time.
#[wasm_bindgen_test]
async fn mars_sessions() {
    let Some(url) = env("IRONSQL_WEB_TEST_TCP") else {
        return;
    };
    let connection_string = format!("Server=localhost;{LOGIN};Encrypt=NotSupported;MultipleActiveResultSets=true");
    let first = SqlSession::connect(url, connection_string, SqlOptions::new())
        .await
        .expect("login");
    assert!(first.mars());
    let second = first.open_session().unwrap();

    // The first session's request is outstanding on the server while the second runs and reads a large result;
    // then the first cancels it.
    let slow = first.query_stream("SLOW".to_owned(), None).await.unwrap();
    let started = js_sys::Date::now();
    let stream = second.query_stream("BIG".to_owned(), None).await.unwrap();
    let mut rows = 0;
    while !stream.next_row().await.unwrap().is_null() {
        rows += 1;
    }
    assert_eq!(rows, 20_000);
    slow.cancel().await.unwrap();
    assert!(js_sys::Date::now() - started < 20_000.0);

    let results = second.query("second".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("second"));
    second.close().await.unwrap();
    let results = first.query("first".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("first"));
    first.close().await.unwrap();
}

/// A server that routes the login elsewhere rejects with the target, and the page connects there with a
/// WebSocket of its own.
#[wasm_bindgen_test]
async fn routing() {
    let (Some(routed), Some(url)) = (env("IRONSQL_WEB_TEST_ROUTED"), env("IRONSQL_WEB_TEST_TCP")) else {
        return;
    };
    let connection_string = format!("Server=localhost;{LOGIN};Encrypt=NotSupported");
    let error = match SqlSession::connect(routed, connection_string, SqlOptions::new()).await {
        Ok(_) => panic!("routed login accepted"),
        Err(error) => error,
    };
    let routing = get(&error, "routing");
    assert_eq!(get(&routing, "host").as_string().as_deref(), Some("localhost"));
    let port = get(&routing, "port").as_f64().unwrap();
    assert_eq!(get(&routing, "database").as_string().as_deref(), Some("sales"));

    // The stand-in's `/jet/fwd/tcp` leads to the server routed to.
    let connection_string = format!("Server=localhost,{port};Database=sales;{LOGIN};Encrypt=NotSupported");
    let session = SqlSession::connect(url, connection_string, SqlOptions::new())
        .await
        .expect("login where routed");
    let results = session.query("SELECT 1".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_string().as_deref(), Some("SELECT 1"));
    session.close().await.unwrap();
}

/// `/jet/fwd/tls`: the gateway runs TLS (TDS 8.0) and the page sends TDS on the WebSocket.
#[wasm_bindgen_test]
async fn through_jet_fwd_tls() {
    let Some(url) = env("IRONSQL_WEB_TEST_TLS") else {
        return;
    };
    let connection_string = format!("Server=localhost;{LOGIN};Encrypt=Strict");
    let session = SqlSession::connect(url.clone(), connection_string, SqlOptions::new())
        .await
        .expect("login");
    assert_eq!(session.encryption(), "strict");
    exercise(&session).await;
    session.close().await.unwrap();

    // TDS 7.x cannot go through a route that starts with TLS.
    let connection_string = format!("Server=localhost;{LOGIN};Encrypt=true");
    assert!(
        SqlSession::connect(url, connection_string, SqlOptions::new())
            .await
            .is_err()
    );
}

/// A wrong password is refused; so is a certificate the page cannot check, and Kerberos without a KDC proxy.
#[wasm_bindgen_test]
async fn refusals() {
    let Some(url) = env("IRONSQL_WEB_TEST_TCP") else {
        return;
    };
    let wrong = "Server=localhost;User Id=sa;Password=wrong;TrustServerCertificate=true;Encrypt=true";
    assert!(
        SqlSession::connect(url.clone(), wrong.to_owned(), SqlOptions::new())
            .await
            .is_err()
    );
    let unchecked = "Server=localhost;User Id=sa;Password=Passw0rd;Encrypt=true";
    assert!(
        SqlSession::connect(url.clone(), unchecked.to_owned(), SqlOptions::new())
            .await
            .is_err()
    );
    let kerberos = "Server=localhost;Authentication=Kerberos;User Id=EXAMPLE\\alice;Password=x";
    assert!(
        SqlSession::connect(url, kerberos.to_owned(), SqlOptions::new())
            .await
            .is_err()
    );
}

/// Against a real server, over both gateway routes: Windows authentication with the Kerberos package, with
/// Negotiate (which picks Kerberos), the KDC reached only through the KDC proxy with `fetch`, and with NTLM.
#[wasm_bindgen_test]
async fn real_server_with_kerberos_through_a_kdc_proxy() {
    let (Some(url), Some(server), Some(user), Some(password), Some(kdc_proxy)) = (
        env("IRONSQL_WEB_TEST_LIVE_TCP"),
        env("IRONSQL_WEB_TEST_SERVER"),
        env("IRONSQL_WEB_TEST_USER"),
        env("IRONSQL_WEB_TEST_PASSWORD"),
        env("IRONSQL_WEB_TEST_KDC_PROXY"),
    ) else {
        return;
    };
    // `/jet/fwd/tcp` (TDS 7.x, TLS in the browser) and `/jet/fwd/tls` (TDS 8.0, TLS in the gateway).
    let tls_url = url.replace("/jet/fwd/tcp/", "/jet/fwd/tls/");
    let routes = [(url.as_str(), "true", "full"), (tls_url.as_str(), "Strict", "strict")];
    for ((url, encrypt, encryption), package) in routes
        .into_iter()
        .flat_map(|route| ["Kerberos", "Negotiate", "Ntlm"].map(|package| (route, package)))
    {
        let connection_string = format!(
            "Server={server};Authentication={package};User Id={user};Password={password};\
             KDC Proxy={kdc_proxy};Encrypt={encrypt};TrustServerCertificate=true"
        );
        let session = SqlSession::connect(url.to_owned(), connection_string, SqlOptions::new())
            .await
            .unwrap_or_else(|e| panic!("{package} login over {url}: {e:?}"));
        assert_eq!(session.encryption(), encryption);
        let results = session
            .query(
                "SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID".to_owned(),
                None,
            )
            .await
            .unwrap();
        let scheme = scalar(&results).as_string().unwrap();
        // Negotiate picks Kerberos, as the KDC proxy is there.
        let expected = if package == "Negotiate" { "Kerberos" } else { package };
        assert!(scheme.eq_ignore_ascii_case(expected), "{package} over {url}: {scheme}");
        if package == "Kerberos" {
            live_stream(&session).await;
        }
        session.close().await.unwrap();
    }
}

/// A large result read as it arrives, and a one-minute `WAITFOR` cancelled, on a real server.
async fn live_stream(session: &SqlSession) {
    let sql = "SELECT TOP 100000 CAST(ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS int) \
               FROM sys.all_columns a CROSS JOIN sys.all_columns b";
    let stream = session.query_stream(sql.to_owned(), None).await.unwrap();
    let mut rows = 0;
    loop {
        let row = stream.next_row().await.unwrap();
        if row.is_null() {
            break;
        }
        rows += 1;
        assert_eq!(Array::from(&row).get(0).as_f64(), Some(f64::from(rows)));
    }
    assert_eq!(rows, 100_000);

    let started = js_sys::Date::now();
    let stream = session
        .query_stream("WAITFOR DELAY '00:01:00'; SELECT 1".to_owned(), None)
        .await
        .unwrap();
    stream.cancel().await.unwrap();
    assert!(js_sys::Date::now() - started < 20_000.0);
    let results = session.query("SELECT 42".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_f64(), Some(42.0));

    // Cancelled while a `next()` waits on the `WAITFOR`.
    let started = js_sys::Date::now();
    let stream = session
        .query_stream("WAITFOR DELAY '00:01:00'; SELECT 1".to_owned(), None)
        .await
        .unwrap();
    let (item, cancelled) = Box::pin(futures_util::future::join(stream.next(), stream.cancel())).await;
    assert!(item.unwrap().is_null());
    cancelled.unwrap();
    assert!(js_sys::Date::now() - started < 20_000.0);
    let results = session.query("SELECT 43".to_owned(), None).await.unwrap();
    assert_eq!(scalar(&results).as_f64(), Some(43.0));

    session
        .query(
            "CREATE TABLE #web (id int IDENTITY PRIMARY KEY, name nvarchar(20), n int)".to_owned(),
            None,
        )
        .await
        .unwrap();
    let rows: Array = (0..10_000)
        .map(|n| Array::of2(&JsValue::from(n), &JsValue::from_str(&format!("r{n}"))))
        .collect();
    let options = js_sys::Object::new();
    Reflect::set(&options, &"columns".into(), &Array::of2(&"n".into(), &"name".into())).unwrap();
    let inserted = session
        .bulk_insert("#web".to_owned(), rows, Some(options))
        .await
        .unwrap();
    assert_eq!(inserted, 10_000.0);
    let results = session
        .query("SELECT SUM(CAST(n AS bigint)) FROM #web".to_owned(), None)
        .await
        .unwrap();
    assert_eq!(scalar(&results).as_string(), None);
    assert!(scalar(&results).is_bigint());
}

/// Waits `ms` milliseconds (`setTimeout`).
async fn sleep(ms: u32) {
    let timer = js_sys::Function::new_with_args("ms", "return new Promise(resolve => setTimeout(resolve, ms))");
    let promise: js_sys::Promise = timer.call1(&JsValue::NULL, &JsValue::from(ms)).unwrap().into();
    wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
}

/// Waits until the page knows that the server closed the connection, which takes longer on a busy machine.
async fn wait_until_closed(session: &SqlSession) {
    for _ in 0..3000 {
        if !session.connected() {
            return;
        }
        sleep(10).await;
    }
    panic!("the connection is still open");
}

/// Session recovery: the stand-in's server drops every connection (`OUTAGE`, as a failover would), and the next
/// call opens a new WebSocket, from the page's `reconnectUrl` or the first URL, and restores the session first.
#[wasm_bindgen_test]
async fn recovers_the_session_on_a_new_websocket() {
    let (Some(tcp), Some(tls)) = (env("IRONSQL_WEB_TEST_TCP"), env("IRONSQL_WEB_TEST_TLS")) else {
        return;
    };
    for (url, encrypt, callback) in [
        (&tcp, "true", false),
        (&tcp, "true", true),
        (&tls, "Strict", false),
        (&tls, "Strict", true),
    ] {
        let calls = Array::new();
        let mut options = SqlOptions::new();
        if callback {
            // The page would ask its server for a URL with a new association token; here, a promise of the same one.
            let record = calls.clone();
            let url = url.clone();
            let reconnect = wasm_bindgen::closure::Closure::<dyn FnMut() -> js_sys::Promise>::new(move || {
                record.push(&JsValue::TRUE);
                js_sys::Promise::resolve(&JsValue::from_str(&url))
            });
            options = options.reconnect_url(reconnect.into_js_value().into());
        }
        let connection_string = format!("Server=localhost;{LOGIN};Encrypt={encrypt}");
        let session = SqlSession::connect(url.clone(), connection_string, options)
            .await
            .expect("login");
        let case = format!("{url} callback={callback}");
        let recovered = |results: &JsValue| scalar(results).as_bool().unwrap();
        assert!(
            !recovered(&session.query("RECOVERED".to_owned(), None).await.unwrap()),
            "{case}"
        );
        session.query("OUTAGE".to_owned(), None).await.unwrap();
        wait_until_closed(&session).await;
        let results = session.query("RECOVERED".to_owned(), None).await.expect("recovered");
        assert!(recovered(&results), "{case}");
        assert_eq!(session.reconnections(), 1, "{case}");
        assert_eq!(calls.length(), u32::from(callback), "{case}");
        session.close().await.unwrap();
    }
}

/// Session recovery on a real server, over `/jet/fwd/tcp` and `/jet/fwd/tls`: a second session KILLs the first,
/// whose next call opens a new WebSocket and comes back in the database it had chosen.
#[wasm_bindgen_test]
async fn real_server_recovers_a_killed_session() {
    let (Some(url), Some(server), Some(user), Some(password), Some(kdc_proxy)) = (
        env("IRONSQL_WEB_TEST_LIVE_TCP"),
        env("IRONSQL_WEB_TEST_SERVER"),
        env("IRONSQL_WEB_TEST_USER"),
        env("IRONSQL_WEB_TEST_PASSWORD"),
        env("IRONSQL_WEB_TEST_KDC_PROXY"),
    ) else {
        return;
    };
    let tls_url = url.replace("/jet/fwd/tcp/", "/jet/fwd/tls/");
    for (url, encrypt) in [(url.as_str(), "true"), (tls_url.as_str(), "Strict")] {
        let connection_string = format!(
            "Server={server};Authentication=Kerberos;User Id={user};Password={password};\
             KDC Proxy={kdc_proxy};Encrypt={encrypt};TrustServerCertificate=true"
        );
        let connect = || SqlSession::connect(url.to_owned(), connection_string.clone(), SqlOptions::new());
        let session = connect().await.unwrap_or_else(|e| panic!("login over {url}: {e:?}"));
        session.query("USE tempdb".to_owned(), None).await.unwrap();
        let spid = scalar(&session.query("SELECT @@SPID".to_owned(), None).await.unwrap())
            .as_f64()
            .unwrap();
        let killer = connect().await.unwrap();
        killer.query(format!("KILL {spid}"), None).await.unwrap();
        killer.close().await.unwrap();
        wait_until_closed(&session).await;

        let database = session
            .query("SELECT DB_NAME()".to_owned(), None)
            .await
            .unwrap_or_else(|e| panic!("recovery over {url}: {e:?}"));
        assert_eq!(scalar(&database).as_string().as_deref(), Some("tempdb"), "{url}");
        assert_eq!(session.reconnections(), 1, "{url}");
        session.close().await.unwrap();
    }
}

/// `Authentication=ActiveDirectory...` in a page: `SqlOptions.tokenProvider` gets the authority, resource and scope
/// the server named and returns a promise of the token (MSAL.js would acquire it); without one, the connection is
/// refused before anything is sent.
#[wasm_bindgen_test]
async fn logs_in_with_a_page_token_provider() {
    let (Some(tcp), Some(tls)) = (env("IRONSQL_WEB_TEST_TCP"), env("IRONSQL_WEB_TEST_TLS")) else {
        return;
    };
    let entra = "Authentication=ActiveDirectoryInteractive;User ID=user@contoso.com;TrustServerCertificate=true";
    let error = SqlSession::connect(
        tcp.clone(),
        format!("Server=localhost;{entra};Encrypt=true"),
        SqlOptions::new(),
    )
    .await
    .err()
    .expect("refused without a token provider");
    assert!(format!("{error:?}").contains("tokenProvider"), "{error:?}");

    for (url, encrypt) in [(&tcp, "true"), (&tls, "Strict")] {
        let calls = Array::new();
        let record = calls.clone();
        let provider =
            wasm_bindgen::closure::Closure::<dyn FnMut(JsValue) -> js_sys::Promise>::new(move |parameters: JsValue| {
                record.push(&parameters);
                js_sys::Promise::resolve(&JsValue::from_str("eyJ.page-token"))
            });
        let options = SqlOptions::new().token_provider(provider.into_js_value().into());
        let session = SqlSession::connect(
            url.clone(),
            format!("Server=localhost;{entra};Encrypt={encrypt}"),
            options,
        )
        .await
        .expect("login");
        assert!(scalar(&session.query("SELECT 1".to_owned(), None).await.unwrap()).is_string());
        assert_eq!(calls.length(), 1, "{url}");
        let parameters = calls.get(0);
        let field = |name: &str| {
            Reflect::get(&parameters, &JsValue::from_str(name))
                .unwrap()
                .as_string()
                .unwrap_or_default()
        };
        assert_eq!(field("method"), "ActiveDirectoryInteractive");
        assert_eq!(field("authority"), "https://login.example.com/tenant");
        assert_eq!(field("scope"), "https://database.example.com/.default");
        assert_eq!(field("userId"), "user@contoso.com");
        assert_eq!(field("server"), "localhost");
        session.close().await.unwrap();
    }
}

/// While a call runs, the page still reads the session's properties, and a second call is refused with an error that
/// says why. Through the JavaScript object, as a page: wasm-bindgen guards it.
#[wasm_bindgen_test]
async fn a_busy_session_still_answers_the_page() {
    let Some(url) = env("IRONSQL_WEB_TEST_TCP") else {
        return;
    };
    let connection_string = format!("Server=localhost;{LOGIN};Encrypt=true");
    let session = SqlSession::connect(url, connection_string, SqlOptions::new())
        .await
        .expect("login");
    let session = JsValue::from(session);
    let call = |method: &str, args: &Array| {
        let method: js_sys::Function = get(&session, method).unchecked_into();
        method
            .apply(&session, args)
            .map(|promise| wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(promise)))
    };
    let database = get(&session, "database");
    assert!(database.is_string());

    let pending = call("query", &Array::of1(&"SELECT 1".into())).unwrap();
    let property = |name: &str| Reflect::get(&session, &JsValue::from_str(name));
    assert_eq!(property("encryption").unwrap().as_string().as_deref(), Some("full"));
    assert_eq!(property("database").unwrap(), database);
    assert!(property("serverVersion").unwrap().is_string());
    let refused = call("query", &Array::of1(&"SELECT 2".into()))
        .unwrap()
        .await
        .unwrap_err();
    let message = get(&refused, "message").as_string().unwrap();
    assert!(message.contains("the session is busy"), "{message}");
    assert_eq!(scalar(&pending.await.unwrap()).as_string().as_deref(), Some("SELECT 1"));

    call("close", &Array::new()).unwrap().await.unwrap();
    assert_eq!(property("encryption").unwrap().as_string().as_deref(), Some("full"));
}
