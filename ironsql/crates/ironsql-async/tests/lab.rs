//! `ironsql-async` against a real SQL Server: skipped unless `IRONSQL_LAB_SERVER` (host name), `RDP_USERNAME`
//! (`DOMAIN\user`) and `RDP_PASSWORD` are set. The Extended Protection test, through a `/jet/fwd/tls` stand-in (TLS
//! run by the "gateway", TDS 8.0 over it), also needs `IRONSQL_LAB_EXTENDED_PROTECTION=required` and the server set
//! to Required.

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "says why a test is skipped")]

use std::sync::Arc;

use futures_util::io::AsyncWriteExt as _;
use ironsql_async::connector::SspiBackend;
use ironsql_async::{
    Client, Config, ConnectOptions, Credentials, RustlsConnector, SspiCredentials, SspiPackage, TlsConnector as _,
    TlsOptions,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt as _;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    host: String,
    username: String,
    password: String,
}

impl Lab {
    /// The lab, for the Extended Protection test.
    fn extended_protection() -> Option<Self> {
        if env("IRONSQL_LAB_EXTENDED_PROTECTION").as_deref() != Some("required") {
            eprintln!("skipping: IRONSQL_LAB_EXTENDED_PROTECTION=required is not set");
            return None;
        }
        Self::get()
    }

    fn get() -> Option<Self> {
        let lab = (|| {
            Some(Self {
                host: env("IRONSQL_LAB_SERVER")?,
                username: env("RDP_USERNAME")?,
                password: env("RDP_PASSWORD")?,
            })
        })();
        if lab.is_none() {
            eprintln!("skipping: IRONSQL_LAB_SERVER, RDP_USERNAME or RDP_PASSWORD is not set");
        }
        lab
    }

    fn config(&self, package: SspiPackage) -> Config {
        let username = match package {
            SspiPackage::Kerberos => {
                let account = self.username.rsplit('\\').next().unwrap_or_default();
                let realm = self
                    .host
                    .split_once('.')
                    .map(|(_, d)| d.to_ascii_uppercase())
                    .unwrap_or_default();
                format!("{account}@{realm}")
            }
            _ => self.username.clone(),
        };
        let mut config = Config::from_connection_string(&format!(
            "Server={},1433;Encrypt=Strict;TrustServerCertificate=true;Connect Timeout=30",
            self.host
        ))
        .unwrap();
        config.credentials = Credentials::Sspi(SspiCredentials {
            package,
            backend: SspiBackend::Portable,
            username,
            password: self.password.clone(),
            ..SspiCredentials::default()
        });
        config
    }
}

fn rustls() -> RustlsConnector {
    RustlsConnector::new(Arc::new(rustls_rustcrypto::provider()))
}

async fn scheme(client: &mut Client) -> String {
    let row = client
        .simple_query("SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID")
        .await
        .unwrap()
        .into_row()
        .unwrap();
    row.get::<String>(0).unwrap()
}

/// Over TLS 1.3 (TDS 8.0, the gateway's TLS) SQL Server checks the service binding, not a channel binding: Kerberos
/// passes, with nothing from the TLS session, and so does NTLM, which names the SPN (`MsvAvTargetName`).
#[tokio::test]
async fn windows_logins_over_a_gateway_tls() {
    let Some(lab) = Lab::extended_protection() else {
        return;
    };
    for (package, passes) in [(SspiPackage::Kerberos, true), (SspiPackage::Ntlm, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let host = lab.host.clone();
        let gateway = async move {
            let (client_side, _) = listener.accept().await.unwrap();
            let upstream = TcpStream::connect((host.as_str(), 1433)).await.unwrap().compat();
            let options = TlsOptions {
                server_name: host.clone(),
                trust_server_certificate: true,
                alpn_tds8: true,
                ..TlsOptions::default()
            };
            let framed = ironsql_async::PreloginFramed::new(Box::new(upstream) as ironsql_async::BoxStream, false);
            let tls = rustls().connect(framed, &options).await.unwrap();
            let (mut tls_read, mut tls_write) = futures_util::io::AsyncReadExt::split(tls);
            let (mut client_read, mut client_write) = futures_util::io::AsyncReadExt::split(client_side.compat());
            let up = async {
                let _ = futures_util::io::copy(&mut client_read, &mut tls_write).await;
                let _ = tls_write.close().await;
            };
            let down = async {
                let _ = futures_util::io::copy(&mut tls_read, &mut client_write).await;
                let _ = client_write.close().await;
            };
            futures_util::future::join(up, down).await;
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap().compat();
            let options = ConnectOptions {
                transport_is_tls: true,
                ..ConnectOptions::default()
            };
            match Client::connect(stream, lab.config(package), options).await {
                Ok(mut client) => {
                    assert!(passes, "{package:?} accepted");
                    let expected = if package == SspiPackage::Kerberos {
                        "KERBEROS"
                    } else {
                        "NTLM"
                    };
                    assert_eq!(scheme(&mut client).await, expected);
                    client.close().await.unwrap();
                }
                Err(error) => {
                    assert!(!passes, "{package:?}: {error}");
                    assert_eq!(error.code(), Some(18452), "{error}");
                }
            }
        };
        futures_util::future::join(gateway, client).await;
    }
}

async fn scalar_i64(client: &mut Client, sql: &str) -> i64 {
    let row = client.simple_query(sql).await.unwrap().into_row().unwrap();
    row.get::<i64>(0).unwrap()
}

/// Responses read as they arrive, over TDS 7.4 with TLS inside PRELOGIN and NTLM: a large result, a parameterized
/// query, a stream dropped half-read whose later `BEGIN TRANSACTION` still counts, rows before an error, and a
/// `WAITFOR` cancelled with an attention.
#[tokio::test]
async fn streaming_and_cancellation() {
    use ironsql_async::{EncryptionMode, QueryItem};

    let Some(lab) = Lab::get() else {
        return;
    };
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = EncryptionMode::On;
    let stream = TcpStream::connect((lab.host.as_str(), 1433)).await.unwrap().compat();
    let tls = rustls();
    let options = ConnectOptions {
        tls: Some(&tls),
        ..ConnectOptions::default()
    };
    let mut client = Client::connect(stream, config, options).await.unwrap();

    let sql = "SELECT TOP 200000 CAST(ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS bigint), REPLICATE(N'x', 40) \
               FROM sys.all_columns a CROSS JOIN sys.all_columns b";
    let mut stream = client.simple_query_stream(sql).await.unwrap();
    let mut rows = 0i64;
    let mut count = None;
    while let Some(item) = stream.next().await.unwrap() {
        match item {
            QueryItem::Row(row) => {
                rows += 1;
                assert_eq!(row.get::<i64>(0).unwrap(), rows);
            }
            QueryItem::Done(Some(n)) => count = Some(n),
            _ => {}
        }
    }
    assert_eq!(rows, 200_000);
    assert_eq!(count, Some(200_000));

    let mut stream = client.query_stream("SELECT @P1 * 2", &[&21i32]).await.unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), 42);
    assert!(stream.next_row().await.unwrap().is_none());

    // Dropped after one row: the rest is read before the next request, and its transaction counts.
    let mut stream = client
        .simple_query_stream(&format!("{sql}; BEGIN TRANSACTION"))
        .await
        .unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i64>(0).unwrap(), 1);
    drop(stream);
    assert_eq!(scalar_i64(&mut client, "SELECT CAST(@@TRANCOUNT AS bigint)").await, 1);
    assert_ne!(client.transaction_descriptor(), 0);
    client.rollback().await.unwrap();
    assert_eq!(client.transaction_descriptor(), 0);

    // Rows, then the error.
    let mut stream = client
        .simple_query_stream("SELECT CAST(1 AS bigint); RAISERROR('it failed', 16, 1)")
        .await
        .unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i64>(0).unwrap(), 1);
    let error = loop {
        match stream.next().await {
            Ok(Some(_)) => {}
            Ok(None) => panic!("no error"),
            Err(error) => break error,
        }
    };
    assert_eq!(error.code(), Some(50000), "{error}");

    // A caller's timeout during a one-minute wait, then a cancel: the server stops at once. (SQL Server holds the
    // first row in its output buffer during the WAITFOR, so the timeout fires before any row.)
    let started = std::time::Instant::now();
    let mut stream = client
        .simple_query_stream("SELECT CAST(1 AS bigint); WAITFOR DELAY '00:01:00'; SELECT CAST(2 AS bigint)")
        .await
        .unwrap();
    let pending = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next()).await;
    assert!(pending.is_err(), "{pending:?}");
    stream.cancel().await.unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(scalar_i64(&mut client, "SELECT CAST(42 AS bigint)").await, 42);

    // Cancelled while rows are still coming.
    let mut stream = client.simple_query_stream(sql).await.unwrap();
    for _ in 0..10 {
        stream.next_row().await.unwrap().unwrap();
    }
    stream.cancel().await.unwrap();
    assert_eq!(scalar_i64(&mut client, "SELECT CAST(7 AS bigint)").await, 7);
    client.close().await.unwrap();
}

/// Bulk inserts into a temporary table: 50,000 rows with options, a row the CHECK constraint rejects, and a load
/// dropped half sent, which the next request abandons (IGNORE): SQL Server inserts none of it.
#[tokio::test]
async fn bulk_insert() {
    use ironsql_async::{BulkOptions, EncryptionMode, SqlValue};

    let Some(lab) = Lab::get() else {
        return;
    };
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = EncryptionMode::On;
    let stream = TcpStream::connect((lab.host.as_str(), 1433)).await.unwrap().compat();
    let tls = rustls();
    let options = ConnectOptions {
        tls: Some(&tls),
        ..ConnectOptions::default()
    };
    let mut client = Client::connect(stream, config, options).await.unwrap();
    client
        .simple_query(
            "CREATE TABLE #people (id int IDENTITY(1,1) PRIMARY KEY, name nvarchar(50) NULL, \
             age int NULL CONSTRAINT CK_age CHECK (age >= 0))",
        )
        .await
        .unwrap();

    let mut bulk = client.bulk_insert("#people").await.unwrap();
    for n in 0..50_000 {
        let name = if n % 7 == 0 {
            SqlValue::Null
        } else {
            SqlValue::String(format!("person {n}"))
        };
        bulk.send(&[name, SqlValue::Int(n % 100)]).await.unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 50_000);
    let count = "SELECT CAST(COUNT(*) AS bigint) FROM #people";
    assert_eq!(scalar_i64(&mut client, count).await, 50_000);

    // Kept identity values.
    let options = BulkOptions {
        columns: Some(vec![String::from("id"), String::from("age")]),
        keep_identity: true,
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#people", &options).await.unwrap();
    bulk.send(&[SqlValue::Int(1_000_000), SqlValue::Int(1)]).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);
    assert_eq!(
        scalar_i64(
            &mut client,
            "SELECT CAST(COUNT(*) AS bigint) FROM #people WHERE id = 1000000"
        )
        .await,
        1
    );

    // CHECK_CONSTRAINTS rejects a negative age.
    let options = BulkOptions {
        check_constraints: true,
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#people", &options).await.unwrap();
    bulk.send(&[SqlValue::from("x"), SqlValue::Int(-1)]).await.unwrap();
    let error = bulk.finalize().await.unwrap_err();
    assert_eq!(error.code(), Some(547), "{error}");

    // Dropped after packets went out: abandoned, nothing inserted, and the connection goes on.
    let mut bulk = client.bulk_insert("#people").await.unwrap();
    for n in 0..20_000 {
        bulk.send(&[SqlValue::from("dropped"), SqlValue::Int(n % 100)])
            .await
            .unwrap();
    }
    drop(bulk);
    assert_eq!(scalar_i64(&mut client, count).await, 50_001);
    assert_eq!(
        scalar_i64(
            &mut client,
            "SELECT CAST(COUNT(*) AS bigint) FROM #people WHERE name = N'dropped'"
        )
        .await,
        0
    );
    client.close().await.unwrap();
}

/// Prepared statements (sp_prepexec, then sp_execute with the handle, which SQL Server refuses when it is wrong),
/// one dropped half-read, and savepoints.
#[tokio::test]
async fn prepared_statements_and_savepoints() {
    use ironsql_async::{EncryptionMode, IsolationLevel};

    let Some(lab) = Lab::get() else {
        return;
    };
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = EncryptionMode::On;
    let stream = TcpStream::connect((lab.host.as_str(), 1433)).await.unwrap().compat();
    let tls = rustls();
    let options = ConnectOptions {
        tls: Some(&tls),
        ..ConnectOptions::default()
    };
    let mut client = Client::connect(stream, config, options).await.unwrap();

    let statement = client.prepare("SELECT CAST(@P1 * 2 AS bigint)");
    for n in 1..=3i32 {
        let row = client
            .query_prepared(&statement, &[&n])
            .await
            .unwrap()
            .into_row()
            .unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), i64::from(n) * 2);
        assert!(client.is_prepared(&statement));
    }
    // Other parameter types: prepared again.
    let row = client
        .query_prepared(&statement, &[&10i64])
        .await
        .unwrap()
        .into_row()
        .unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 20);

    let many = client.prepare(
        "SELECT TOP (@P1) CAST(ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS bigint) \
         FROM sys.all_columns a CROSS JOIN sys.all_columns b",
    );
    let mut stream = client.query_prepared_stream(&many, &[&50_000i32]).await.unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i64>(0).unwrap(), 1);
    drop(stream);
    let results = client.query_prepared(&many, &[&3i32]).await.unwrap();
    assert_eq!(results.into_rows().len(), 3);
    assert!(client.is_prepared(&many));
    client.unprepare(&many).await.unwrap();
    client.unprepare(&statement).await.unwrap();

    client.simple_query("CREATE TABLE #sp (n int)").await.unwrap();
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.simple_query("INSERT #sp VALUES (1)").await.unwrap();
    client.save_transaction("sp1").await.unwrap();
    client.simple_query("INSERT #sp VALUES (2)").await.unwrap();
    client.rollback_to("sp1").await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    client.commit().await.unwrap();
    assert_eq!(
        scalar_i64(&mut client, "SELECT CAST(SUM(n) AS bigint) FROM #sp").await,
        1
    );
    client.close().await.unwrap();
}

/// MARS against SQL Server: one session waits on a `WAITFOR` while another runs queries and streams a large
/// result over the same connection; they share the transaction; a third session opens after one closed.
#[tokio::test]
async fn mars_sessions() {
    use ironsql_async::{EncryptionMode, IsolationLevel};

    let Some(lab) = Lab::get() else {
        return;
    };
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = EncryptionMode::On;
    config.mars = true;
    let stream = TcpStream::connect((lab.host.as_str(), 1433)).await.unwrap().compat();
    let tls = rustls();
    let options = ConnectOptions {
        tls: Some(&tls),
        ..ConnectOptions::default()
    };
    let mut first = Client::connect(stream, config, options).await.unwrap();
    assert!(first.is_mars());
    let mut second = first.new_session().unwrap();
    // MARS sessions share the SPID, each a logical connection of transport `Session`: both are open.
    let mars = "SELECT CAST(COUNT(*) AS bigint) FROM sys.dm_exec_connections \
                WHERE session_id = @@SPID AND net_transport = 'Session'";
    assert_eq!(scalar_i64(&mut first, mars).await, 2);

    // The first session reads part of a large result; the second runs queries and a large result of its own in
    // between; then the first reads the rest. (SQL Server interleaves MARS batches where they return rows: a
    // WAITFOR, which returns none, holds the other sessions until it ends.)
    let big = "SELECT TOP 100000 CAST(ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS bigint) \
               FROM sys.all_columns a CROSS JOIN sys.all_columns b";
    let mut outer = first.simple_query_stream(big).await.unwrap();
    for n in 1..=1_000i64 {
        assert_eq!(outer.next_row().await.unwrap().unwrap().get::<i64>(0).unwrap(), n);
    }
    for n in 0..20i64 {
        assert_eq!(scalar_i64(&mut second, &format!("SELECT CAST({n} AS bigint)")).await, n);
    }
    let mut inner = second.simple_query_stream(big).await.unwrap();
    let mut rows = 0;
    while inner.next_row().await.unwrap().is_some() {
        rows += 1;
    }
    assert_eq!(rows, 100_000);
    let mut n = 1_000i64;
    while let Some(row) = outer.next_row().await.unwrap() {
        n += 1;
        assert_eq!(row.get::<i64>(0).unwrap(), n);
    }
    assert_eq!(n, 100_000);

    // A cancelled WAITFOR on one session; the other goes on after.
    let mut slow = first
        .simple_query_stream("WAITFOR DELAY '00:01:00'; SELECT CAST(1 AS bigint)")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let pending = tokio::time::timeout(std::time::Duration::from_secs(1), slow.next()).await;
    assert!(pending.is_err());
    slow.cancel().await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(scalar_i64(&mut second, "SELECT CAST(42 AS bigint)").await, 42);
    assert_eq!(scalar_i64(&mut first, "SELECT CAST(43 AS bigint)").await, 43);

    first.simple_query("CREATE TABLE #m (n int)").await.unwrap();
    first.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    first.simple_query("INSERT #m VALUES (1)").await.unwrap();
    // The second session sees the first one's uncommitted row: same transaction.
    assert_eq!(
        scalar_i64(&mut second, "SELECT CAST(COUNT(*) AS bigint) FROM #m").await,
        1
    );
    second.rollback().await.unwrap();
    assert_eq!(first.transaction_descriptor(), 0);
    assert_eq!(
        scalar_i64(&mut first, "SELECT CAST(COUNT(*) AS bigint) FROM #m").await,
        0
    );

    second.close().await.unwrap();
    let mut third = first.new_session().unwrap();
    assert_eq!(scalar_i64(&mut third, "SELECT CAST(3 AS bigint)").await, 3);
    third.close().await.unwrap();
    first.close().await.unwrap();
}

/// The pool against SQL Server: a connection comes back on the same server session (same SPID) with its state
/// reset (a temporary table gone, the database back to the login's).
#[tokio::test]
async fn pool_resets_sessions() {
    use ironsql_async::{EncryptionMode, Pool, PoolOptions};

    let Some(lab) = Lab::get() else {
        return;
    };
    let host = lab.host.clone();
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = EncryptionMode::On;
    let pool = Pool::new(PoolOptions::default(), move || {
        let (host, config) = (host.clone(), config.clone());
        async move {
            let stream = TcpStream::connect((host.as_str(), 1433)).await.unwrap().compat();
            let tls = rustls();
            let options = ConnectOptions {
                tls: Some(&tls),
                ..ConnectOptions::default()
            };
            Client::connect(stream, config, options).await
        }
    });

    let mut client = pool.get().await.unwrap();
    let spid = scalar_i64(&mut client, "SELECT CAST(@@SPID AS bigint)").await;
    client
        .simple_query("CREATE TABLE #pooled (n int); USE tempdb")
        .await
        .unwrap();
    assert_eq!(client.database(), Some("tempdb"));
    drop(client);

    let mut client = pool.get().await.unwrap();
    assert_eq!(scalar_i64(&mut client, "SELECT CAST(@@SPID AS bigint)").await, spid);
    let gone = "SELECT CAST(CASE WHEN OBJECT_ID('tempdb..#pooled') IS NULL THEN 1 ELSE 0 END AS bigint)";
    assert_eq!(scalar_i64(&mut client, gone).await, 1);
    assert_ne!(client.database(), Some("tempdb"));
}

/// Session recovery against SQL Server: a session another connection kills is seen closed without waiting, and
/// recovered on a new connection with its database, language and SET options.
#[tokio::test]
async fn recovers_a_killed_session() {
    use ironsql_async::EncryptionMode;

    let Some(lab) = Lab::get() else {
        return;
    };
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = EncryptionMode::On;
    let tls = rustls();
    let options = ConnectOptions {
        tls: Some(&tls),
        ..ConnectOptions::default()
    };
    let open = || async { TcpStream::connect((lab.host.as_str(), 1433)).await.unwrap().compat() };

    let mut client = Client::connect(open().await, config.clone(), options).await.unwrap();
    client
        .simple_query("USE tempdb; SET LANGUAGE Deutsch; SET ANSI_NULLS OFF")
        .await
        .unwrap();
    let spid = scalar_i64(&mut client, "SELECT CAST(@@SPID AS bigint)").await;
    let connection =
        "SELECT CONVERT(nvarchar(36), connection_id) FROM sys.dm_exec_connections WHERE session_id = @@SPID";
    let first = scalar(&mut client, connection).await;
    assert!(client.is_recoverable());

    let mut killer = Client::connect(open().await, config, options).await.unwrap();
    killer.simple_query(&format!("KILL {spid}")).await.unwrap();
    let mut alive = true;
    for _ in 0..50 {
        alive = client.check_alive();
        if !alive {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!alive, "the killed session is seen closed");
    assert!(client.is_recoverable());
    client.recover(open().await, options).await.unwrap();

    // SQL Server may give the new session the freed SPID: the connection tells them apart.
    assert_ne!(scalar(&mut client, connection).await, first);
    assert_eq!(client.reconnections(), 1);
    assert_eq!(client.database(), Some("tempdb"));
    let row = client
        .simple_query("SELECT DB_NAME(), @@LANGUAGE, CAST(SESSIONPROPERTY('ANSI_NULLS') AS int)")
        .await
        .unwrap()
        .into_row()
        .unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "tempdb");
    assert_eq!(row.get::<String>(1).unwrap(), "Deutsch");
    assert_eq!(row.get::<i32>(2).unwrap(), 0);
}

async fn scalar(client: &mut Client, sql: &str) -> String {
    let row = client.simple_query(sql).await.unwrap().into_row().unwrap();
    row.get::<String>(0).unwrap()
}

/// SQL Server reads the first packet of a LOGIN7 sent with login-only encryption through TLS, and the others in clear
/// text: a LOGIN7 of several packets gets an answer, not a connection reset. The token is not a real one (hence
/// `transport_is_tls`, which is not true: a real token must not be sent that way).
#[tokio::test]
async fn long_login_with_login_only_encryption() {
    let Some(lab) = Lab::get() else { return };
    let mut config = lab.config(SspiPackage::Ntlm);
    config.encryption = ironsql_async::EncryptionMode::Off;
    config.credentials = Credentials::AccessToken("not a token ".repeat(500));
    let tls = rustls();
    let options = ConnectOptions {
        tls: Some(&tls),
        transport_is_tls: true,
        ..ConnectOptions::default()
    };
    let stream = TcpStream::connect((lab.host.as_str(), 1433)).await.unwrap().compat();
    let error = Client::connect(stream, config, options).await.unwrap_err();
    assert!(error.to_string().contains("18456"), "{error}");
}
