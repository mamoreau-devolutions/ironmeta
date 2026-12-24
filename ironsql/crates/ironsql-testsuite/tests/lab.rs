//! Live tests against a domain-joined SQL Server, with Windows authentication.
//!
//! Skipped unless these are set:
//!
//! - `IRONSQL_LAB_SERVER`: the server's fully qualified name (`host` or `host,port`);
//! - `RDP_USERNAME` (`DOMAIN\user`) and `RDP_PASSWORD`: a domain account that can log in.
//!
//! Optional:
//!
//! - `IRONSQL_LAB_REALM`: the Kerberos realm (defaults to the server's DNS domain, upper-cased);
//! - `IRONSQL_LAB_KDC_PROXY`: a KDC proxy URL (MS-KKDCP), such as `https://dc.example.com/KdcProxy`;
//! - `IRONSQL_LAB_KDC_PROXY_CA`: path to the KDC proxy's root CA (PEM or DER);
//! - `IRONSQL_LAB_EXTENDED_PROTECTION=required`: the server's Extended Protection is set to Required (only then
//!   does `extended_protection_required` run);
//! - `IRONSQL_LAB_BROWSER=1`: SQL Server Browser runs there, in a network of this computer.

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "skip notices")]

use ironsql_tokio::{
    Client, Config, Credentials, QueryNotification, SqlValue, SspiBackend, SspiCredentials, SspiPackage,
};

/// Tests that create and drop databases run one at a time: concurrent `ALTER DATABASE` statements fail with error
/// 952 ("database is in transition").
#[cfg(windows)]
#[path = "../../ironsql-proxy/tests/common/net_only.rs"]
mod net_only;

static DATABASES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    server: String,
    /// `DOMAIN\user`.
    username: String,
    password: String,
}

impl Lab {
    fn get(test: &str) -> Option<Self> {
        let lab = (|| {
            Some(Self {
                server: env("IRONSQL_LAB_SERVER")?,
                username: env("RDP_USERNAME")?,
                password: env("RDP_PASSWORD")?,
            })
        })();
        if lab.is_none() {
            eprintln!("skipping {test}: IRONSQL_LAB_SERVER, RDP_USERNAME or RDP_PASSWORD is not set");
        }
        lab
    }

    fn host(&self) -> &str {
        self.server.split(',').next().unwrap_or_default()
    }

    fn account(&self) -> &str {
        self.username.rsplit('\\').next().unwrap_or_default()
    }

    fn realm(&self) -> String {
        env("IRONSQL_LAB_REALM").unwrap_or_else(|| {
            self.host()
                .split_once('.')
                .map(|(_, domain)| domain.to_ascii_uppercase())
                .unwrap_or_default()
        })
    }

    fn config(&self, credentials: SspiCredentials) -> Config {
        let mut config = Config::from_connection_string(&format!(
            "Server={};Encrypt=true;TrustServerCertificate=true;Connect Timeout=30",
            self.server
        ))
        .unwrap();
        config.credentials = Credentials::Sspi(credentials);
        config
    }

    fn sspi(&self, package: SspiPackage) -> SspiCredentials {
        let username = match package {
            SspiPackage::Kerberos => format!("{}@{}", self.account(), self.realm()),
            _ => self.username.clone(),
        };
        SspiCredentials {
            package,
            backend: SspiBackend::Portable,
            username,
            password: self.password.clone(),
            ..SspiCredentials::default()
        }
    }
}

/// The authentication scheme of the session, as SQL Server saw it.
async fn auth_scheme(client: &mut Client) -> String {
    client
        .query(
            "SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID",
            &[],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap()
        .get::<String>(0)
        .unwrap()
}

#[tokio::test]
async fn ntlm_login() {
    let Some(lab) = Lab::get("ntlm_login") else { return };
    let mut client = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    assert_eq!(auth_scheme(&mut client).await, "NTLM");
    client.close().await.unwrap();
}

#[tokio::test]
async fn kerberos_login() {
    let Some(lab) = Lab::get("kerberos_login") else { return };
    let mut credentials = lab.sspi(SspiPackage::Kerberos);
    // Through the KDC proxy when one is given, else the KDC is found from the realm.
    credentials.kdc_url = env("IRONSQL_LAB_KDC_PROXY");
    credentials.kdc_proxy_certificate = env("IRONSQL_LAB_KDC_PROXY_CA");
    let mut client = Client::connect(lab.config(credentials)).await.unwrap();
    assert_eq!(auth_scheme(&mut client).await, "KERBEROS");
    client.close().await.unwrap();
}

/// Kerberos through a KDC proxy that is trusted through its CA only, and refused without it.
#[tokio::test]
async fn kerberos_through_kdc_proxy_with_its_ca_only() {
    let Some(lab) = Lab::get("kerberos_through_kdc_proxy_with_its_ca_only") else {
        return;
    };
    let (Some(proxy), Some(ca)) = (env("IRONSQL_LAB_KDC_PROXY"), env("IRONSQL_LAB_KDC_PROXY_CA")) else {
        eprintln!("skipping: IRONSQL_LAB_KDC_PROXY or IRONSQL_LAB_KDC_PROXY_CA is not set");
        return;
    };

    for package in [SspiPackage::Kerberos, SspiPackage::Negotiate] {
        let mut credentials = lab.sspi(package);
        // Negotiate with a UPN picks Kerberos.
        credentials.username = format!("{}@{}", lab.account(), lab.realm());
        credentials.kdc_url = Some(proxy.clone());
        credentials.kdc_proxy_certificate = Some(ca.clone());
        credentials.kdc_proxy_exclude_system_roots = true;
        let mut client = Client::connect(lab.config(credentials)).await.unwrap();
        assert_eq!(auth_scheme(&mut client).await, "KERBEROS", "{package:?}");
        client.close().await.unwrap();
    }

    // The proxy's certificate chains to the lab CA only: without it, and without the system roots, nothing
    // reaches the KDC.
    let mut credentials = lab.sspi(SspiPackage::Kerberos);
    credentials.kdc_url = Some(proxy);
    credentials.kdc_proxy_exclude_system_roots = true;
    let error = Client::connect(lab.config(credentials)).await.unwrap_err();
    assert!(error.to_string().contains("KDC proxy"), "{error}");
}

/// The connection string keys give the same result.
#[tokio::test]
async fn kdc_proxy_from_the_connection_string() {
    let Some(lab) = Lab::get("kdc_proxy_from_the_connection_string") else {
        return;
    };
    let (Some(proxy), Some(ca)) = (env("IRONSQL_LAB_KDC_PROXY"), env("IRONSQL_LAB_KDC_PROXY_CA")) else {
        eprintln!("skipping: IRONSQL_LAB_KDC_PROXY or IRONSQL_LAB_KDC_PROXY_CA is not set");
        return;
    };
    let quote = |v: &str| format!("\"{}\"", v.replace('"', "\"\""));
    let connection_string = format!(
        "Server={};Encrypt=true;TrustServerCertificate=true;Authentication=Kerberos;SSPI Library=sspi-rs;\
         User Id={};Password={};KDC Proxy={proxy};KDC Proxy Certificate={};KDC Proxy Exclude System Roots=true",
        lab.server,
        quote(&format!("{}@{}", lab.account(), lab.realm())),
        quote(&lab.password),
        quote(&ca),
    );
    let mut client = Client::connect_str(&connection_string).await.unwrap();
    assert_eq!(auth_scheme(&mut client).await, "KERBEROS");
    client.close().await.unwrap();
}

/// The first column of the first row, as a string.
async fn text(client: &mut Client, sql: &str) -> Option<String> {
    let row = client.query(sql, &[]).await.unwrap().into_row().await.unwrap()?;
    row.get::<Option<String>>(0).unwrap()
}

/// A query notification end to end: a subscribed query, a change to its results, and SQL Server's message in the
/// Service Broker queue named by the subscription. Creates (and drops) the database `ironsql_qn_test`.
#[tokio::test]
async fn query_notification_is_delivered() {
    let Some(lab) = Lab::get("query_notification_is_delivered") else {
        return;
    };
    let _databases = DATABASES.lock().await;
    const DB: &str = "ironsql_qn_test";
    let mut client = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    client
        .execute(
            &format!(
                "IF DB_ID('{DB}') IS NOT NULL BEGIN ALTER DATABASE {DB} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; \
                 DROP DATABASE {DB}; END; CREATE DATABASE {DB};"
            ),
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            &format!("ALTER DATABASE {DB} SET ENABLE_BROKER WITH ROLLBACK IMMEDIATE"),
            &[],
        )
        .await
        .unwrap();
    client.execute(&format!("USE {DB}"), &[]).await.unwrap();
    for statement in [
        "CREATE QUEUE dbo.Changes",
        "CREATE SERVICE Changes ON QUEUE dbo.Changes \
         ([http://schemas.microsoft.com/SQL/Notifications/PostQueryNotification])",
        "CREATE TABLE dbo.Items (id int PRIMARY KEY, name nvarchar(50) NOT NULL)",
        "INSERT INTO dbo.Items VALUES (1, N'a'), (2, N'b')",
        // The SET options a subscription needs.
        "SET ANSI_NULLS ON; SET ANSI_PADDING ON; SET ANSI_WARNINGS ON; SET CONCAT_NULL_YIELDS_NULL ON; \
         SET QUOTED_IDENTIFIER ON; SET NUMERIC_ROUNDABORT OFF; SET ARITHABORT ON;",
    ] {
        client.execute(statement, &[]).await.unwrap();
    }

    client.subscribe_next(QueryNotification {
        notify_id: String::from("ironsql-notification"),
        ssb_deployment: format!("service=Changes;local database={DB}"),
        timeout: Some(60_000),
    });
    let rows = client
        .query("SELECT id, name FROM dbo.Items WHERE id = @P1", &[&1i32])
        .await
        .unwrap()
        .into_first_result()
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let subscriptions = text(
        &mut client,
        "SELECT CAST(COUNT(*) AS nvarchar(10)) FROM sys.dm_qn_subscriptions",
    )
    .await;
    assert_ne!(
        subscriptions.as_deref(),
        Some("0"),
        "the server registered no subscription"
    );

    client
        .execute("UPDATE dbo.Items SET name = N'changed' WHERE id = 1", &[])
        .await
        .unwrap();
    let message = text(
        &mut client,
        "WAITFOR (RECEIVE TOP (1) CAST(CAST(message_body AS xml) AS nvarchar(max)) FROM dbo.Changes), TIMEOUT 15000",
    )
    .await
    .expect("a query notification message");
    assert!(message.contains("ironsql-notification"), "{message}");
    assert!(message.contains("info=\"update\""), "{message}");

    client.execute("USE master", &[]).await.unwrap();
    client
        .execute(
            &format!("ALTER DATABASE {DB} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {DB};"),
            &[],
        )
        .await
        .unwrap();
    client.close().await.unwrap();
}

/// Always Encrypted end to end: a column master key the test generates (SQL Server only records its path), a column
/// encryption key encrypted with it, a table with deterministic and randomized columns of several types, then
/// inserts with encrypted parameters, reads, and an equality lookup on a deterministic column.
#[tokio::test]
async fn always_encrypted_round_trip() {
    use std::sync::Arc;

    use ironsql_tokio::connector::column_encryption::{
        CERTIFICATE_STORE, ColumnEncryption, RsaKeyStoreProvider, encrypt_column_encryption_key,
    };
    use ironsql_tokio::pdu::rpc::{ParamValue, ProcId, RpcCall, RpcParam, RpcProc};
    use ironsql_tokio::{Date, Decimal, Money, SqlValue, Typed};
    use picky::key::PrivateKey;

    let Some(lab) = Lab::get("always_encrypted_round_trip") else {
        return;
    };
    let _databases = DATABASES.lock().await;
    const DB: &str = "ironsql_ae_test";
    const PATH: &str = "CurrentUser/My/0123456789ABCDEF0123456789ABCDEF01234567";
    let master = PrivateKey::generate_rsa(2048).unwrap();
    let encrypted_cek = encrypt_column_encryption_key(PATH, &[0x42; 32], &master).unwrap();
    let hex: String = encrypted_cek.iter().map(|b| format!("{b:02X}")).collect();

    let mut admin = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    admin
        .execute(
            &format!(
                "IF DB_ID('{DB}') IS NOT NULL BEGIN ALTER DATABASE {DB} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; \
                 DROP DATABASE {DB}; END; CREATE DATABASE {DB};"
            ),
            &[],
        )
        .await
        .unwrap();
    admin.execute(&format!("USE {DB}"), &[]).await.unwrap();
    let encrypted = |key_type: &str| {
        format!(
            "ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = ironsql_cek, ENCRYPTION_TYPE = {key_type}, \
             ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256')"
        )
    };
    for statement in [
        format!(
            "CREATE COLUMN MASTER KEY ironsql_cmk WITH (KEY_STORE_PROVIDER_NAME = '{CERTIFICATE_STORE}', \
             KEY_PATH = '{PATH}')"
        ),
        format!(
            "CREATE COLUMN ENCRYPTION KEY ironsql_cek WITH VALUES (COLUMN_MASTER_KEY = ironsql_cmk, \
             ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{hex})"
        ),
        format!(
            "CREATE TABLE dbo.People (id int NOT NULL, \
             ssn nvarchar(11) COLLATE Latin1_General_BIN2 {det}, \
             badge int {det}, \
             salary money {rnd}, \
             score decimal(10, 2) {rnd}, \
             born date {rnd}, \
             ratio float {rnd}, \
             active bit {rnd}, \
             note nvarchar(max) {rnd})",
            det = encrypted("DETERMINISTIC"),
            rnd = encrypted("RANDOMIZED"),
        ),
    ] {
        admin.execute(&statement, &[]).await.unwrap();
    }

    let mut config = lab.config(lab.sspi(SspiPackage::Ntlm));
    config.database = Some(String::from(DB));
    config.column_encryption = Some(ColumnEncryption::new().with_provider(Arc::new(
        RsaKeyStoreProvider::new(CERTIFICATE_STORE).with_key(PATH, master),
    )));
    let mut client = Client::connect(config).await.unwrap();
    assert!(client.connection_info().column_encryption_version() >= 1);

    let people = [
        (
            1,
            "123-45-6789",
            1001,
            123_400,
            "1234.56",
            (1990, 5, 17),
            0.25,
            true,
            "first",
        ),
        (
            2,
            "987-65-4321",
            1002,
            -100,
            "-99.99",
            (2001, 12, 31),
            -1.5,
            false,
            "second",
        ),
    ];
    for (id, ssn, badge, salary, score, born, ratio, active, note) in people {
        let salary = SqlValue::Money(Money(salary));
        let score = Typed::sql(score.parse::<Decimal>().unwrap(), "decimal(10, 2)").unwrap();
        // Parameters for encrypted columns must have exactly the column's type.
        let ssn = Typed::sql(ssn, "nvarchar(11)").unwrap();
        let note = Typed::sql(note, "nvarchar(max)").unwrap();
        let born = Date::from_ymd(born.0, born.1, born.2).unwrap();
        let count = client
            .execute(
                "INSERT INTO dbo.People (id, ssn, badge, salary, score, born, ratio, active, note) \
                 VALUES (@P1, @P2, @P3, @P4, @P5, @P6, @P7, @P8, @P9)",
                &[&id, &ssn, &badge, &salary, &score, &born, &ratio, &active, &note],
            )
            .await
            .unwrap();
        assert_eq!(count.total(), 1);
    }
    client
        .execute(
            "INSERT INTO dbo.People (id, ssn) VALUES (@P1, @P2)",
            &[&3, &Typed::sql(SqlValue::Null, "nvarchar(11)").unwrap()],
        )
        .await
        .unwrap();

    // Rows go in bulk to other tables, too.
    client.execute("CREATE TABLE #plain (id int)", &[]).await.unwrap();
    let mut bulk = client.bulk_insert("#plain").await.unwrap();
    bulk.send(&[SqlValue::Int(7)]).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);

    // And to encrypted columns, of each type and both ways, read back as they were given. NULL is NULL in clear, too.
    let text = |value: &str| SqlValue::String(String::from(value));
    let cells = [
        ("bit", SqlValue::Bit(true)),
        ("tinyint", SqlValue::TinyInt(200)),
        ("smallint", SqlValue::SmallInt(-300)),
        ("int", SqlValue::Int(-123_456)),
        ("bigint", SqlValue::BigInt(9_007_199_254_740_993)),
        ("real", SqlValue::Real(-1.5)),
        ("float", SqlValue::Float(3.25)),
        ("money", SqlValue::Money(Money(123_456))),
        ("date", SqlValue::Date(Date::from_ymd(2024, 2, 29).unwrap())),
        ("char(5) COLLATE Latin1_General_BIN2", text("é    ")),
        ("varchar(20) COLLATE Cyrillic_General_BIN2", text("мир")),
        ("nvarchar(max) COLLATE Latin1_General_BIN2", text(&"м".repeat(20_000))),
        ("binary(4)", SqlValue::Binary(vec![1, 2, 0, 0])),
        ("varbinary(max)", SqlValue::Binary(vec![7; 30_000])),
    ];
    let columns = cells
        .iter()
        .enumerate()
        .flat_map(|(i, (ty, _))| {
            [
                format!(", d{i} {ty} {}", encrypted("DETERMINISTIC")),
                format!(", r{i} {ty} {}", encrypted("RANDOMIZED")),
            ]
        })
        .collect::<String>();
    admin
        .execute(&format!("CREATE TABLE dbo.AllTypes (id int{columns})"), &[])
        .await
        .unwrap();
    let mut full = vec![SqlValue::Int(1)];
    full.extend(cells.iter().flat_map(|(_, value)| [value.clone(), value.clone()]));
    let mut nulls = vec![SqlValue::Null; full.len()];
    nulls[0] = SqlValue::Int(2);
    let mut bulk = client.bulk_insert("dbo.AllTypes").await.unwrap();
    bulk.send(&full).await.unwrap();
    bulk.send(&nulls).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 2);
    let mut stream = client
        .query("SELECT * FROM dbo.AllTypes ORDER BY id", &[])
        .await
        .unwrap();
    for row in [&full, &nulls] {
        assert_eq!(stream.next_row().await.unwrap().unwrap().values(), row.as_slice());
    }
    assert!(stream.next_row().await.unwrap().is_none());

    // Stored encrypted: without column encryption, the column is varbinary.
    let mut plain = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    let raw = plain
        .query(&format!("SELECT ssn FROM {DB}.dbo.People WHERE id = 1"), &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(raw.values()[0], SqlValue::Binary(ref cell) if cell.len() >= 65 && cell[0] == 1));

    let mut stream = client
        .query(
            "SELECT id, ssn, badge, salary, score, born, ratio, active, note FROM dbo.People ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    let mut rows = Vec::new();
    while let Some(row) = stream.next_row().await.unwrap() {
        rows.push(row);
    }
    assert_eq!(rows.len(), 3);
    for (row, person) in rows.iter().zip(people) {
        assert_eq!(row.get::<i32>(0).unwrap(), person.0);
        assert_eq!(row.get::<String>(1).unwrap(), person.1);
        assert_eq!(row.get::<i32>(2).unwrap(), person.2);
        assert_eq!(row.values()[3], SqlValue::Money(Money(person.3)));
        assert_eq!(row.get::<Decimal>(4).unwrap().to_string(), person.4);
        let born = row.get::<Date>(5).unwrap();
        assert_eq!(born, Date::from_ymd(person.5.0, person.5.1, person.5.2).unwrap());
        assert_eq!(row.get::<f64>(6).unwrap(), person.6);
        assert_eq!(row.get::<bool>(7).unwrap(), person.7);
        assert_eq!(row.get::<String>(8).unwrap(), person.8);
    }
    assert_eq!(rows[2].values()[1], SqlValue::Null);

    // Deterministic encryption: the server finds the row by comparing ciphertexts.
    let found = client
        .query(
            "SELECT id FROM dbo.People WHERE ssn = @P1 AND badge = @P2",
            &[&Typed::sql("987-65-4321", "nvarchar(11)").unwrap(), &1002],
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.get::<i32>(0).unwrap(), 2);

    // A prepared statement: prepared with its first parameters (sp_prepexec), then run with others (sp_execute).
    let lookup = client.prepare("SELECT id FROM dbo.People WHERE ssn = @P1");
    for (ssn, id) in [("123-45-6789", 1), ("987-65-4321", 2)] {
        let ssn = Typed::sql(ssn, "nvarchar(11)").unwrap();
        let row = client
            .query_prepared(&lookup, &[&ssn])
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get::<i32>(0).unwrap(), id);
    }
    assert!(client.is_prepared(&lookup));
    let insert = client.prepare("INSERT INTO dbo.People (id, ssn, note) VALUES (@P1, @P2, @P3)");
    for id in [4, 5] {
        let ssn = Typed::sql(format!("000-00-000{id}"), "nvarchar(11)").unwrap();
        let note = Typed::sql(format!("prepared {id}"), "nvarchar(max)").unwrap();
        client.execute_prepared(&insert, &[&id, &ssn, &note]).await.unwrap();
    }
    let note = client
        .query("SELECT note FROM dbo.People WHERE id = 5", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(note.get::<String>(0).unwrap(), "prepared 5");

    // An output parameter that receives an encrypted column comes back encrypted and is decrypted.
    let output_type = ironsql_tokio::pdu::types::TypeInfo::from_sql_type("nvarchar(11)").unwrap();
    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    call.params
        .push(RpcParam::new("", "SELECT @ssn = ssn FROM dbo.People WHERE id = @id"));
    call.params.push(RpcParam::new("", "@id int, @ssn nvarchar(11) OUTPUT"));
    call.params.push(RpcParam::new("@id", 2));
    call.params.push(RpcParam::output(
        "@ssn",
        ParamValue::Typed {
            type_info: output_type.clone(),
            value: SqlValue::Null,
        },
    ));
    client.encrypt_parameters(&mut call).await.unwrap();
    let output = client.rpc(call).await.unwrap().into_procedure_output().await.unwrap();
    let ssn = output.output_param("ssn").unwrap();
    assert_eq!(ssn.value, SqlValue::String(String::from("987-65-4321")));
    assert_eq!(ssn.type_info, output_type);
    assert!(ssn.crypto.is_none());

    drop(client);
    drop(plain);
    admin
        .execute(
            &format!("USE master; ALTER DATABASE {DB} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {DB};"),
            &[],
        )
        .await
        .unwrap();
}

/// The SHA-256 of the certificate that the server shows in TDS 8.0, from a handshake without a login. Strict encryption
/// ignores `TrustServerCertificate`, and SQL Server makes its own certificate unless it was given one.
async fn certificate_pin(lab: &Lab) -> [u8; 32] {
    let config = lab.config(SspiCredentials::default());
    let port = config.port.unwrap_or(1433);
    let stream = tokio::net::TcpStream::connect((config.host.as_str(), port))
        .await
        .unwrap();
    let options = ironsql_tls::TlsOptions {
        server_name: config.host.clone(),
        trust_server_certificate: true,
        alpn_tds8: true,
        ..ironsql_tls::TlsOptions::default()
    };
    let stream = ironsql_tls::connect(stream, &options, false).await.unwrap();
    let certificate = ironsql_tls::peer_certificate(&stream).unwrap();
    ironsql_tokio::connector::certificate::sha256(&certificate)
}

/// Certificate pinning against SQL Server's own certificate (self-generated unless one was configured): the
/// certificate a first connection saw is pinned by its SHA-256, which a second connection accepts without any
/// CA, and another thumbprint is refused.
#[tokio::test]
async fn pinned_server_certificate() {
    use ironsql_tokio::connector::certificate::sha256;

    let Some(lab) = Lab::get("pinned_server_certificate") else {
        return;
    };
    let first = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    let certificate = first.connection_info().server_certificate.clone().unwrap();
    drop(first);

    let mut pinned = lab.config(lab.sspi(SspiPackage::Ntlm));
    pinned.trust_server_certificate = false;
    pinned.server_certificate_sha256 = Some(sha256(&certificate));
    let mut client = Client::connect(pinned.clone()).await.unwrap();
    assert_eq!(
        text(&mut client, "SELECT CAST(1 AS nvarchar(10))").await.as_deref(),
        Some("1")
    );

    let mut wrong = pinned;
    let mut other = sha256(&certificate);
    other[0] ^= 1;
    wrong.server_certificate_sha256 = Some(other);
    assert!(Client::connect(wrong).await.is_err());
}

/// The application answers for the server's certificate, which is its failover partner here: its yes connects, with
/// either encryption, and its no does not.
#[tokio::test]
async fn certificate_question_and_failover_partner() {
    use ironsql_tokio::connector::certificate::sha256;
    use ironsql_tokio::{CertificateValidation, EncryptionMode};

    let Some(lab) = Lab::get("certificate_question_and_failover_partner") else {
        return;
    };
    let pin = certificate_pin(&lab).await;
    for encryption in [EncryptionMode::On, EncryptionMode::Strict] {
        for answer in [true, false] {
            let asked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut config = lab.config(lab.sspi(SspiPackage::Ntlm));
            config.trust_server_certificate = false;
            // The certificate may be valid here.
            config.host_name_in_certificate = Some(String::from("db.example.com"));
            config.encryption = encryption;
            config.failover_partner = Some(lab.server.clone());
            // Nothing listens there.
            config.set_server("127.0.0.1,1").unwrap();
            let seen = std::sync::Arc::clone(&asked);
            config.certificate_validation = Some(CertificateValidation::new(move |certificate| {
                assert_eq!(sha256(&certificate.chain[0]), pin);
                seen.store(true, std::sync::atomic::Ordering::Relaxed);
                core::future::ready(answer)
            }));
            let connected = Client::connect(config).await;
            assert_eq!(connected.is_ok(), answer, "{encryption:?}: {:?}", connected.err());
            assert!(asked.load(std::sync::atomic::Ordering::Relaxed));
        }
    }
}

/// Extended Protection set to Required on the server (`IRONSQL_LAB_EXTENDED_PROTECTION=required`), as SQL Server
/// 2022 applies it:
///
/// - over TDS 8.0 (TLS 1.3, which has no `tls-unique`) it checks the service binding: Kerberos passes, and so does
///   NTLM, which names the SPN (`MsvAvTargetName`), from sspi-rs as from the system library;
/// - over TDS 7.x (TLS 1.2 inside PRELOGIN) it needs a `tls-unique` channel binding, which rustls does not expose:
///   every Windows login is refused.
///
/// Each case runs with and without `ChannelBinding` (`tls-server-end-point`): over TDS 8.0 SQL Server accepts the
/// binding as well as its absence.
#[tokio::test]
async fn extended_protection_required() {
    let Some(lab) = Lab::get("extended_protection_required") else {
        return;
    };
    if env("IRONSQL_LAB_EXTENDED_PROTECTION").as_deref() != Some("required") {
        eprintln!("skipping extended_protection_required: IRONSQL_LAB_EXTENDED_PROTECTION is not `required`");
        return;
    }
    let mut cases = vec![
        (SspiPackage::Kerberos, SspiBackend::Portable, true),
        (SspiPackage::Ntlm, SspiBackend::Portable, true),
    ];
    if cfg!(windows) {
        cases.push((SspiPackage::Ntlm, SspiBackend::System, true));
        cases.push((SspiPackage::Negotiate, SspiBackend::System, true));
    }
    let pin = certificate_pin(&lab).await;
    let mut failures = Vec::new();
    for (package, backend, strict_passes) in cases {
        for (strict, binds) in [(true, false), (true, true), (false, false), (false, true)] {
            let mut credentials = lab.sspi(package);
            credentials.backend = backend;
            credentials.channel_binding = binds;
            let mut config = lab.config(credentials);
            if strict {
                config.encryption = ironsql_tokio::EncryptionMode::Strict;
                config.server_certificate_sha256 = Some(pin);
            }
            let expected = strict && strict_passes;
            let case = format!("{package:?} {backend:?} strict={strict} binds={binds}");
            match Client::connect(config).await {
                Ok(mut client) => {
                    eprintln!("{case}: {}", auth_scheme(&mut client).await);
                    if !expected {
                        failures.push(format!("{case}: accepted"));
                    }
                }
                Err(error) => {
                    eprintln!("{case}: refused ({error})");
                    if expected || error.code() != Some(18452) {
                        failures.push(format!("{case}: {error}"));
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// `Packet Size=32767` with every encryption, with and without MARS: a batch and a procedure call of over 32 KB, so
/// several packets, go through. SQL Server 2022 grants 16,384 bytes to an encrypted connection that asks for more,
/// and resets a MARS connection that uses them (16,400 bytes with the SMP header): the client must ask for less. It
/// rounds what it grants down (16,192 for 16,383). Over TDS 8.0 only the batch runs: SQL Server 2022 RTM refuses
/// every procedure call there.
#[tokio::test]
async fn large_packet_size() {
    use ironsql_tokio::{EncryptionMode, NegotiatedEncryption};

    let Some(lab) = Lab::get("large_packet_size") else {
        return;
    };
    // Two bytes a character: 40,000 bytes.
    let text = "x".repeat(20_000);
    let mut failures = Vec::new();
    for (encryption, mars) in [
        (EncryptionMode::Off, false),
        (EncryptionMode::Off, true),
        (EncryptionMode::On, false),
        (EncryptionMode::On, true),
        (EncryptionMode::Strict, false),
        (EncryptionMode::Strict, true),
    ] {
        let mut config = lab.config(lab.sspi(SspiPackage::Ntlm));
        config.encryption = encryption;
        config.mars = mars;
        config.packet_size = 32_767;
        if encryption == EncryptionMode::Strict {
            config.server_certificate_sha256 = Some(certificate_pin(&lab).await);
        }
        let mut client = Client::connect(config).await.unwrap();
        let info = client.connection_info();
        let (size, negotiated) = (info.packet_size, info.encryption);
        // Login-only encryption becomes full on a server that forces encryption.
        let expected = match negotiated {
            NegotiatedEncryption::Full | NegotiatedEncryption::Strict if mars => size <= 16_368,
            NegotiatedEncryption::Full | NegotiatedEncryption::Strict => size <= 16_383,
            _ => size > 16_383,
        };
        let batch = format!("SELECT CAST(DATALENGTH(N'{text}') AS int)");
        let batch = async { first_i32(client.simple_query(&batch).await?).await }.await;
        let mut passed = expected && matches!(batch, Ok(40_000));
        let mut line = format!("{encryption:?} mars={mars}: {negotiated:?}, packet size {size}, batch: {batch:?}");
        if encryption != EncryptionMode::Strict {
            let call = async {
                let sql = "SELECT CAST(DATALENGTH(@P1) AS int)";
                first_i32(client.query(sql, &[&text]).await?).await
            }
            .await;
            passed &= matches!(call, Ok(40_000));
            line.push_str(&format!(", call: {call:?}"));
        }
        eprintln!("{line}");
        if !passed {
            failures.push(line);
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

async fn first_i32(stream: ironsql_tokio::QueryStream<'_>) -> ironsql_tokio::Result<i32> {
    let row = stream.into_row().await?.ok_or(ironsql_tokio::Error::Closed)?;
    Ok(row.get(0)?)
}

/// Bulk insert into columns whose collation, and so code page, is not the database's.
#[tokio::test]
async fn bulk_insert_into_other_collations() {
    let Some(lab) = Lab::get("bulk_insert_into_other_collations") else {
        return;
    };
    let mut client = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    client
        .execute(
            "CREATE TABLE #collations (cyrillic varchar(40) COLLATE Cyrillic_General_CI_AS NULL, \
             greek varchar(max) COLLATE Greek_CI_AS NULL, japanese char(20) COLLATE Japanese_CI_AS NULL, \
             utf8 varchar(40) COLLATE Latin1_General_100_CI_AS_SC_UTF8 NULL, plain varchar(40) NULL, \
             long varchar(8000) COLLATE Cyrillic_General_CI_AS NULL, old text COLLATE Cyrillic_General_CI_AS NULL, \
             picture image NULL)",
            &[],
        )
        .await
        .unwrap();
    let values = [
        "Привет",
        "Καλημέρα",
        "こんにちは",
        "Привет, こんにちは",
        "déjà vu",
        "мир",
        "мир",
    ];
    let mut bulk = client.bulk_insert("#collations").await.unwrap();
    let mut sent: Vec<SqlValue> = values.into_iter().map(SqlValue::from).collect();
    sent.push(SqlValue::Binary(vec![1, 2, 3]));
    bulk.send(&sent).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);
    let row = client
        .simple_query(
            "SELECT CAST(cyrillic AS nvarchar(40)), CAST(greek AS nvarchar(40)), RTRIM(CAST(japanese AS nvarchar(40))), \
             CAST(utf8 AS nvarchar(40)), CAST(plain AS nvarchar(40)), CAST(long AS nvarchar(40)), CAST(old AS nvarchar(max)), \
             CAST(picture AS varbinary(10)) FROM #collations",
        )
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    let stored: Vec<String> = (0..values.len()).map(|i| row.get::<String>(i).unwrap()).collect();
    assert_eq!(stored, values);
    assert_eq!(row.values()[values.len()], SqlValue::Binary(vec![1, 2, 3]));

    // Dropped with no data sent, then with a row that was still buffered: nothing is loaded, the connection goes on.
    for rows in 0..2 {
        let mut bulk = client.bulk_insert("#collations").await.unwrap();
        for _ in 0..rows {
            bulk.send(&sent).await.unwrap();
        }
        drop(bulk);
        assert_eq!(
            text(&mut client, "SELECT CAST(COUNT(*) AS nvarchar(10)) FROM #collations")
                .await
                .as_deref(),
            Some("1"),
            "{rows} rows"
        );
    }
    client.close().await.unwrap();
}

/// Set for the process of the current user.
#[cfg(windows)]
const AS_CURRENT_USER: &str = "IRONSQL_LAB_AS_CURRENT_USER";

/// Logs in with Windows' own library, over TDS 7.4 and 8.0, and returns what went wrong. The channel is bound over TDS 8.0
/// only: over TDS 7.4, SQL Server refuses this kind of binding.
#[cfg(windows)]
async fn system_logins(server: &str, credentials: impl Fn(SspiPackage) -> SspiCredentials) -> Vec<String> {
    use ironsql_tokio::EncryptionMode;

    let mut failures = Vec::new();
    let mut pin = None;
    for (package, schemes) in [
        (SspiPackage::Ntlm, &["NTLM"][..]),
        (SspiPackage::Negotiate, &["NTLM", "KERBEROS"]),
        (SspiPackage::Kerberos, &["KERBEROS"]),
    ] {
        for (encryption, binds) in [
            (EncryptionMode::On, false),
            (EncryptionMode::Strict, false),
            (EncryptionMode::Strict, true),
        ] {
            let mut config = Config::from_connection_string(&format!(
                "Server={server};TrustServerCertificate=true;Connect Timeout=30"
            ))
            .unwrap();
            config.encryption = encryption;
            config.server_certificate_sha256 = pin.filter(|_| encryption == EncryptionMode::Strict);
            config.credentials = Credentials::Sspi(SspiCredentials {
                channel_binding: binds,
                ..credentials(package)
            });
            let case = format!("{package:?} {encryption:?} binds={binds}");
            match Client::connect(config).await {
                Ok(mut client) => {
                    let certificate = client.connection_info().server_certificate.as_deref();
                    pin = certificate.map(ironsql_tokio::connector::certificate::sha256);
                    let scheme = auth_scheme(&mut client).await;
                    eprintln!("{case}: {scheme}");
                    if !schemes.contains(&scheme.as_str()) {
                        failures.push(format!("{case}: {scheme}"));
                    }
                }
                Err(error) => failures.push(format!("{case}: {error}")),
            }
        }
    }
    failures
}

/// Windows' own library, with the account.
#[cfg(windows)]
#[tokio::test]
async fn system_library_with_an_account() {
    let Some(lab) = Lab::get("system_library_with_an_account") else {
        return;
    };
    let failures = system_logins(&lab.server, |package| SspiCredentials {
        backend: SspiBackend::System,
        // Outside of the domain, Windows finds no KDC for its short name.
        username: format!("{}@{}", lab.account(), lab.realm()),
        ..lab.sspi(package)
    })
    .await;
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The current user, who has the account for the network, in the process that [`as_the_current_user`] starts.
#[cfg(windows)]
#[tokio::test]
async fn current_user_of_windows() {
    if env(AS_CURRENT_USER).is_none() {
        return;
    }
    let failures = system_logins(&env("IRONSQL_LAB_SERVER").unwrap(), |package| SspiCredentials {
        package,
        ..SspiCredentials::default()
    })
    .await;
    assert!(failures.is_empty(), "{failures:#?}");
}

#[cfg(windows)]
#[test]
fn as_the_current_user() {
    if env(AS_CURRENT_USER).is_some() {
        return;
    }
    if let Some(lab) = Lab::get("as_the_current_user") {
        net_only::run_again(
            "current_user_of_windows",
            lab.account(),
            &lab.realm(),
            &lab.password,
            AS_CURRENT_USER,
        );
    }
}

/// Values of the CLR types with their `ToString()`: those of the samples, numbers from millionths to 1E+14, and long paths.
const CLR_VALUES: &str = "
    SELECT geometry::Parse(s) v, geometry::Parse(s).ToString() t FROM (SELECT value s FROM STRING_SPLIT(@geometry, '|')) x;
    SELECT geography::Parse(s) v, geography::Parse(s).ToString() t FROM (SELECT value s FROM STRING_SPLIT(@geography, '|')) x;
    SELECT hierarchyid::Parse(s) v, hierarchyid::Parse(s).ToString() t FROM (SELECT value s FROM STRING_SPLIT(@hierarchyid, '|')) x;
    WITH n AS (SELECT TOP 3000 CHECKSUM(NEWID()) a, CHECKSUM(NEWID()) b, ABS(CHECKSUM(NEWID())) % 12 - 6 e, NEWID() i
               FROM sys.all_columns x CROSS JOIN sys.all_columns y),
         p AS (SELECT geometry::Point(a * POWER(10e0, e), b / 3e0, 0) v FROM n)
    SELECT v, v.ToString() t FROM p;
    WITH n AS (SELECT TOP 3000 ABS(CAST(CHECKSUM(NEWID()) AS bigint)) a, CHECKSUM(NEWID()) b, ABS(CHECKSUM(NEWID())) % 17 d
               FROM sys.all_columns x CROSS JOIN sys.all_columns y),
         p AS (SELECT hierarchyid::Parse(CONCAT('/', CAST(a * POWER(2e0, d) / 65536 AS bigint), '.', b / POWER(2, d), '/', b % 100, '/')) v FROM n)
    SELECT v, v.ToString() t FROM p";

#[tokio::test]
async fn text_of_clr_types_is_that_of_the_server() {
    let Some(lab) = Lab::get("text_of_clr_types_is_that_of_the_server") else {
        return;
    };
    let samples = include_str!("../../ironsql-pdu/test_data/clr_text.txt");
    let texts = |name: &str| {
        let texts = samples.lines().filter_map(|line| {
            let mut parts = line.splitn(3, '|');
            (parts.next() == Some(name)).then(|| parts.nth(1)).flatten()
        });
        SqlValue::String(texts.collect::<Vec<_>>().join("|"))
    };
    let mut client = Client::connect(lab.config(lab.sspi(SspiPackage::Ntlm))).await.unwrap();
    let query = CLR_VALUES
        .replace("@geometry", "@P1")
        .replace("@geography", "@P2")
        .replace("@hierarchyid", "@P3");
    let sets = client
        .query(
            &query,
            &[&texts("geometry"), &texts("geography"), &texts("hierarchyid")],
        )
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let mut count = 0;
    for row in sets.iter().flatten() {
        assert_eq!(row.get_clr_text("v").unwrap(), row.get::<Option<String>>("t").unwrap());
        count += 1;
    }
    assert_eq!(count, 6063);
    client.close().await.unwrap();
}

#[tokio::test]
async fn sql_server_browser_lists_the_instance() {
    use std::time::Duration;

    use ironsql_tokio::browser::{list_instances, list_instances_of};

    let Some(lab) = Lab::get("sql_server_browser_lists_the_instance") else {
        return;
    };
    if env("IRONSQL_LAB_BROWSER").is_none() {
        eprintln!("skipping: IRONSQL_LAB_BROWSER is not set");
        return;
    }
    let short = lab.host().split('.').next().unwrap_or_default();
    for found in [
        list_instances(Duration::from_secs(3)).await.unwrap(),
        list_instances_of(lab.host(), Duration::from_secs(3)).await.unwrap(),
    ] {
        let instance = found.iter().find(|found| found.server_name.eq_ignore_ascii_case(short));
        assert!(instance.is_some_and(|found| !found.version.is_empty()), "{found:?}");
    }
}
