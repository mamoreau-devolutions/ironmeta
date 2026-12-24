//! Self-tests: the client against the in-process `ironsql-server`, with no SQL Server needed.
//!
//! The server does not run SQL: each test's handler decides what a query returns, which also lets the tests inject
//! delays, errors and dropped connections.
//!
//! The connections are in memory ([`net`]), also those that the client opens itself, except where the test is about TCP or
//! about named pipes.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ironsql_server::pdu::rpc::{ParamStatus, RpcParam};
use ironsql_server::pdu::token::{ColumnFlags, EnvChange, ReturnValue, ReturnValueStatus, RoutingInfo};
use ironsql_server::pdu::types::param_type_info;
use ironsql_server::{
    Authenticator, BulkLoad, Handler, LoginCredentials, LoginDecision, LoginRequest, Procedure, Query, QuerySource,
    Reply, Server, ServerConfig, ServerEncryption, ServerTlsConfig, Session, message_with,
};
use ironsql_tokio::connector::{ConnectorError, sspi};
use ironsql_tokio::{
    Client, Config, Credentials, Date, DateTime2, DateTimeOffset, Decimal, EncryptionMode, Error, Guid, IsolationLevel,
    NegotiatedEncryption, Pool, PoolOptions, ProcId, QueryNotification, RpcCall, RpcProc, SqlValue, SspiBackend,
    SspiCredentials, SspiPackage, Time, ToSql,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

#[path = "../../ironsql-proxy/tests/common/net.rs"]
mod net;

use net::{MemoryListener, MemoryServer};

const PASSWORD: &str = "Self-Test-Passw0rd";

type QueryFn = dyn Fn(&mut Session, &Query) -> Vec<Reply> + Send + Sync;
type ProcedureFn = dyn Fn(&mut Session, &Procedure) -> Vec<Reply> + Send + Sync;
type LoginFn = dyn Fn(&LoginRequest) -> LoginDecision + Send + Sync;

/// A handler made of closures.
struct Mock {
    query: Box<QueryFn>,
    procedure: Option<Box<ProcedureFn>>,
    login: Option<Box<LoginFn>>,
    bulk: Option<Arc<Mutex<Vec<BulkLoad>>>>,
    authenticator: Option<AuthenticatorFn>,
    /// Answers a bulk load instead of the row count, when it returns replies.
    bulk_reply: Option<BulkReplyFn>,
}

type BulkReplyFn = Box<dyn Fn(&BulkLoad) -> Option<Vec<Reply>> + Send + Sync>;

type AuthenticatorFn = Box<dyn Fn() -> Box<dyn Authenticator + Send> + Send + Sync>;

impl Mock {
    fn new(query: impl Fn(&mut Session, &Query) -> Vec<Reply> + Send + Sync + 'static) -> Self {
        Self {
            query: Box::new(query),
            procedure: None,
            login: None,
            bulk: None,
            authenticator: None,
            bulk_reply: None,
        }
    }

    fn login(mut self, login: impl Fn(&LoginRequest) -> LoginDecision + Send + Sync + 'static) -> Self {
        self.login = Some(Box::new(login));
        self
    }
}

impl Handler for Mock {
    fn login(&self, request: &LoginRequest) -> LoginDecision {
        if let Some(login) = &self.login {
            return login(request);
        }
        match &request.credentials {
            LoginCredentials::SqlServer { password, .. } if password == PASSWORD => LoginDecision::Accept,
            _ => LoginDecision::Reject(message_with(18456, 14, "Login failed for user.")),
        }
    }

    fn authenticator(&self) -> Option<Box<dyn Authenticator + Send>> {
        self.authenticator.as_ref().map(|new| new())
    }

    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        (self.query)(session, &query)
    }

    async fn procedure(&self, session: &mut Session, call: Procedure) -> Vec<Reply> {
        match &self.procedure {
            Some(procedure) => procedure(session, &call),
            None => vec![Reply::error(
                2812,
                format!("Could not find stored procedure '{}'.", call.name),
            )],
        }
    }

    async fn bulk_load(&self, _session: &mut Session, load: BulkLoad) -> Vec<Reply> {
        if let Some(replies) = self.bulk_reply.as_ref().and_then(|reply| reply(&load)) {
            return replies;
        }
        let count = load.rows.len() as u64;
        if let Some(bulk) = &self.bulk {
            bulk.lock().unwrap().push(load);
        }
        vec![Reply::Count(count)]
    }
}

/// A CA and a server certificate for `localhost` and 127.0.0.1 it signed.
#[derive(Clone)]
struct Pki {
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    tls: ServerTlsConfig,
}

/// The same for every test.
fn pki() -> Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(create_pki).clone()
}

fn create_pki() -> Pki {
    let validity = (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(validity.0.clone(), validity.1.clone())
        .self_signed(DirectoryName::new_common_name("ironsql self-test CA"), &ca_key)
        .ca(true)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let names = GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap())
        .with_name(GeneralName::new_ip_address(vec![127, 0, 0, 1]));
    let leaf = CertificateBuilder::new()
        .validity(validity.0, validity.1)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(names)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    let ca_der = ca.to_der().unwrap();
    let leaf_der = leaf.to_der().unwrap();
    let tls = ServerTlsConfig::new(vec![leaf_der.clone(), ca_der.clone()], key.to_pkcs8().unwrap()).unwrap();
    Pki { ca_der, leaf_der, tls }
}

/// The value of `Server=`.
fn address(server: &MemoryServer) -> String {
    format!("127.0.0.1,{}", server.address().port())
}

fn server_config(configure: impl FnOnce(&mut ServerConfig)) -> ServerConfig {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let mut config = ServerConfig {
        tls: Some(pki().tls),
        ..ServerConfig::default()
    };
    config.acceptor.fed_auth_info = ironsql_tokio::FedAuthInfo {
        sts_url: Some(String::from("https://login.example.com/tenant")),
        spn: Some(String::from("https://database.example.com/")),
    };
    configure(&mut config);
    config
}

/// Has the clients find the [`MemoryListener`]s at 127.0.0.1.
fn connect_in_memory() {
    ironsql_tokio::testing::set_connector(|host, port| {
        (host == "127.0.0.1").then(|| net::connect(port).ok()).flatten()
    });
}

fn start_with(handler: Mock, configure: impl FnOnce(&mut ServerConfig)) -> MemoryServer {
    connect_in_memory();
    MemoryServer::start(server_config(configure), handler)
}

fn start(handler: Mock) -> MemoryServer {
    start_with(handler, |_| {})
}

fn pool_of(config: Config, options: PoolOptions) -> Pool {
    Pool::new(config, options)
}

fn config(server: &MemoryServer, encryption: EncryptionMode) -> Config {
    config_at(&address(server), encryption)
}

fn config_at(server: &str, encryption: EncryptionMode) -> Config {
    connect_in_memory();
    let mut config = Config::new();
    config.set_server(server).unwrap();
    config.credentials = Credentials::SqlServer {
        username: String::from("app"),
        password: String::from(PASSWORD),
    };
    config.encryption = encryption;
    config.trust_server_certificate = true;
    if encryption == EncryptionMode::Strict {
        // It ignores `trust_server_certificate`.
        config.server_certificate_sha256 = Some(ironsql_tokio::connector::certificate::sha256(&pki().leaf_der));
    }
    config
}

async fn connect(server: &MemoryServer) -> Client {
    Client::connect(config(server, EncryptionMode::On)).await.unwrap()
}

async fn scalar_i32(client: &mut Client, sql: &str) -> i32 {
    let row = client.query(sql, &[]).await.unwrap().into_row().await.unwrap().unwrap();
    row.get(0).unwrap()
}

/// Answers `SELECT n` with n, and `SPID` with the session id.
fn numbers() -> Mock {
    Mock::new(|session, query| match query.sql.as_str() {
        "SPID" => vec![Reply::scalar("spid", i32::from(session.id()))],
        "RESETS" => vec![Reply::scalar("resets", session.resets().cast_signed())],
        "TRANCOUNT" => vec![Reply::scalar("trancount", i32::from(session.transaction().is_some()))],
        sql => match sql.strip_prefix("SELECT ").and_then(|n| n.parse::<i32>().ok()) {
            Some(n) => vec![Reply::scalar("", n)],
            None => vec![Reply::error(102, format!("Incorrect syntax near '{sql}'."))],
        },
    })
}

#[tokio::test]
async fn encryption_modes() {
    let server = start(numbers());
    for (mode, expected) in [
        (EncryptionMode::NotSupported, NegotiatedEncryption::None),
        (EncryptionMode::Off, NegotiatedEncryption::LoginOnly),
        (EncryptionMode::On, NegotiatedEncryption::Full),
        (EncryptionMode::Strict, NegotiatedEncryption::Strict),
    ] {
        let mut client = Client::connect(config(&server, mode)).await.unwrap();
        assert_eq!(client.connection_info().encryption, expected, "{mode:?}");
        assert_eq!(
            client.is_encrypted(),
            expected != NegotiatedEncryption::None && expected != NegotiatedEncryption::LoginOnly
        );
        assert_eq!(scalar_i32(&mut client, "SELECT 7").await, 7);
    }

    // A server that requires encryption turns away a client that cannot encrypt, and the other way around.
    let required = start_with(numbers(), |c| c.acceptor.encryption = ServerEncryption::Required);
    assert!(
        Client::connect(config(&required, EncryptionMode::NotSupported))
            .await
            .is_err()
    );
    let mut client = Client::connect(config(&required, EncryptionMode::Off)).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Full);
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);

    let plain = start_with(numbers(), |c| c.tls = None);
    assert!(Client::connect(config(&plain, EncryptionMode::On)).await.is_err());
    assert!(Client::connect(config(&plain, EncryptionMode::Strict)).await.is_err());
    let mut client = Client::connect(config(&plain, EncryptionMode::Off)).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::None);
    assert_eq!(scalar_i32(&mut client, "SELECT 2").await, 2);
}

#[tokio::test]
async fn certificate_validation() {
    let pki = pki();
    let tls = pki.tls.clone();
    let server = start_with(numbers(), move |c| c.tls = Some(tls));
    let ca_path = std::env::temp_dir().join(format!("ironsql-self-test-ca-{}.der", std::process::id()));
    std::fs::write(&ca_path, &pki.ca_der).unwrap();

    for mode in [EncryptionMode::On, EncryptionMode::Strict] {
        let mut trusted = config(&server, mode);
        trusted.trust_server_certificate = false;
        trusted.server_certificate_sha256 = None;
        trusted.server_certificate = Some(ca_path.to_string_lossy().into_owned());
        let mut client = Client::connect(trusted.clone()).await.unwrap();
        assert_eq!(scalar_i32(&mut client, "SELECT 3").await, 3);

        // The certificate is for localhost and 127.0.0.1 only.
        let mut wrong_name = trusted.clone();
        wrong_name.host_name_in_certificate = Some(String::from("db.example.com"));
        assert!(Client::connect(wrong_name).await.is_err(), "{mode:?}");

        // Without the CA, the certificate is not trusted.
        let mut untrusted = trusted;
        untrusted.server_certificate = None;
        assert!(Client::connect(untrusted.clone()).await.is_err(), "{mode:?}");

        // `TrustServerCertificate` changes that in TDS 7.x only.
        untrusted.trust_server_certificate = true;
        let result = Client::connect(untrusted).await;
        assert_eq!(result.is_ok(), mode == EncryptionMode::On, "{mode:?}");
    }
    std::fs::remove_file(ca_path).unwrap();
}

/// The application answers for a certificate that does not pass, and only for one: its yes connects, however long it
/// takes, and its no fails before anything of the login is sent.
#[tokio::test]
async fn certificate_question() {
    use ironsql_tokio::{CertificateValidation, UntrustedCertificate};

    let pki = pki();
    let tls = pki.tls.clone();
    let server = start_with(numbers(), move |c| c.tls = Some(tls));
    let ca_path = std::env::temp_dir().join(format!("ironsql-self-test-question-{}.der", std::process::id()));
    std::fs::write(&ca_path, &pki.ca_der).unwrap();

    for mode in [EncryptionMode::On, EncryptionMode::Strict] {
        let asked: Arc<Mutex<Vec<UntrustedCertificate>>> = Arc::default();
        let answering = |answer: bool| {
            let asked = Arc::clone(&asked);
            let mut config = config(&server, mode);
            config.trust_server_certificate = false;
            config.server_certificate_sha256 = None;
            config.certificate_validation = Some(CertificateValidation::new(move |certificate| {
                asked.lock().unwrap().push(certificate);
                async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    answer
                }
            }));
            config
        };

        let mut client = Client::connect(answering(true)).await.unwrap();
        assert_eq!(scalar_i32(&mut client, "SELECT 3").await, 3);
        let certificate = asked.lock().unwrap().pop().unwrap();
        assert_eq!(certificate.server_name, "127.0.0.1");
        assert_eq!(certificate.chain, [pki.leaf_der.clone(), pki.ca_der.clone()]);
        assert!(certificate.reason.contains("UnknownIssuer"), "{}", certificate.reason);

        // A partner is for a server that is lost, not for one that was refused.
        let mut refused = answering(false);
        refused.failover_partner = Some(address(&server));
        let error = Client::connect(refused).await.unwrap_err();
        assert!(error.to_string().contains("UnknownIssuer"), "{error}");
        assert_eq!(asked.lock().unwrap().drain(..).count(), 1);

        // Nothing to decide, whatever the answer would be.
        let mut valid = answering(false);
        valid.server_certificate = Some(ca_path.to_string_lossy().into_owned());
        Client::connect(valid.clone()).await.unwrap();
        let mut pinned = answering(false);
        pinned.server_certificate_sha256 = Some(ironsql_tokio::connector::certificate::sha256(&pki.leaf_der));
        Client::connect(pinned).await.unwrap();
        assert!(asked.lock().unwrap().is_empty());

        valid.host_name_in_certificate = Some(String::from("db.example.com"));
        Client::connect(valid).await.unwrap_err();
        let certificate = asked.lock().unwrap().pop().unwrap();
        assert_eq!(certificate.server_name, "db.example.com");
        assert!(certificate.reason.contains("db.example.com"), "{}", certificate.reason);
    }
    std::fs::remove_file(ca_path).unwrap();
}

/// The failover partner answers for a server that is off, silent, or the mirror; not for one that refuses the login.
#[tokio::test]
async fn failover_partner() {
    let partner = start(numbers());
    let with_partner = |server: &str| {
        let mut config = Config::from_connection_string(&format!(
            "Server={server};Failover Partner={};User ID=app;Password={PASSWORD};TrustServerCertificate=True",
            address(&partner)
        ))
        .unwrap();
        config.connect_timeout = Duration::from_secs(30);
        config
    };

    let off = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = format!("localhost,{}", off.local_addr().unwrap().port());
    let started = std::time::Instant::now();
    let mut config = with_partner(&silent);
    config.connect_timeout = Duration::from_secs(10);
    let mut client = Client::connect(config).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(5));
    assert_eq!(scalar_i32(&mut client, "SELECT 3").await, 3);
    drop(off);
    let mut client = Client::connect(with_partner(&silent)).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 4").await, 4);

    let mirror = start(
        numbers()
            .login(|_| LoginDecision::Reject(message_with(954, 14, "The database is acting as a mirror database."))),
    );
    let mut client = Client::connect(with_partner(&address(&mirror))).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 5").await, 5);

    let mut wrong = with_partner(&address(&partner));
    wrong.credentials = Credentials::SqlServer {
        username: String::from("app"),
        password: String::from("wrong"),
    };
    wrong.failover_partner = Some(silent);
    assert_eq!(Client::connect(wrong).await.unwrap_err().code(), Some(18456));

    let error = Config::from_connection_string("Server=x;Failover Partner=x,Secr3t").unwrap_err();
    assert!(!error.to_string().contains("Secr3t"));
}

/// A pinned certificate (SHA-256 thumbprint) is accepted without its CA or a matching host name, and nothing
/// else is, even with `TrustServerCertificate`.
#[tokio::test]
async fn certificate_pinning() {
    use ironsql_tokio::connector::certificate::sha256;

    let pki = pki();
    let tls = pki.tls.clone();
    let server = start_with(numbers(), move |c| c.tls = Some(tls));
    let pin = sha256(&pki.leaf_der);
    let hex: String = pin.iter().map(|b| format!("{b:02X}:")).collect();

    for mode in [EncryptionMode::On, EncryptionMode::Strict] {
        let mut pinned = config(&server, mode);
        pinned.trust_server_certificate = false;
        pinned.host_name_in_certificate = Some(String::from("db.example.com"));
        pinned.server_certificate_sha256 = Some(pin);
        let mut client = Client::connect(pinned.clone()).await.unwrap();
        assert_eq!(scalar_i32(&mut client, "SELECT 3").await, 3);
        assert_eq!(
            client.connection_info().server_certificate.as_ref(),
            Some(&pki.leaf_der)
        );

        let mut other = pinned.clone();
        other.server_certificate_sha256 = Some(sha256(&pki.ca_der));
        assert!(Client::connect(other.clone()).await.is_err(), "{mode:?}");
        other.trust_server_certificate = true;
        assert!(
            Client::connect(other).await.is_err(),
            "the pin wins over TrustServerCertificate"
        );

        let from_string = Config::from_connection_string(&format!(
            "Server={};Encrypt={};Server Certificate SHA256={}",
            address(&server),
            if mode == EncryptionMode::Strict {
                "strict"
            } else {
                "true"
            },
            hex.trim_end_matches(':'),
        ))
        .unwrap();
        assert_eq!(from_string.server_certificate_sha256, Some(pin));
    }
    assert!(Config::from_connection_string("Server=x;Server Certificate SHA256=abcd").is_err());
}

#[tokio::test]
async fn login() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let handler = numbers().login(move |request| {
        log.lock().unwrap().push((
            request.login.username.clone(),
            request.login.app_name.clone(),
            request.login.database.clone(),
        ));
        match &request.credentials {
            LoginCredentials::SqlServer { password, .. } if password == PASSWORD => LoginDecision::Accept,
            _ => LoginDecision::Reject(message_with(18456, 14, "Login failed for user 'app'.")),
        }
    });
    let server = start(handler);

    let mut config = config(&server, EncryptionMode::On);
    config.application_name = String::from("self-test");
    config.database = Some(String::from("inventory"));
    config.packet_size = 8192;
    let client = Client::connect(config.clone()).await.unwrap();
    assert_eq!(client.connection_info().database.as_deref(), Some("inventory"));
    assert_eq!(client.connection_info().packet_size, 8192);
    assert_eq!(client.connection_info().login_ack.prog_name, "Microsoft SQL Server");
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &(
            String::from("app"),
            String::from("self-test"),
            String::from("inventory")
        )
    );

    config.credentials = Credentials::SqlServer {
        username: String::from("app"),
        password: String::from("wrong"),
    };
    match Client::connect(config).await {
        Err(Error::Connector(ConnectorError::Login(message))) => assert_eq!(message.number, 18456),
        other => panic!("expected a login failure, got {other:?}"),
    }
}

#[tokio::test]
async fn data_types_round_trip() {
    // The server returns the parameters it received as a row, with the types they were sent with.
    let server = start(Mock::new(|_, query| {
        let columns = query
            .params
            .iter()
            .map(|p| (p.name.as_str(), p.value.type_info().unwrap()))
            .collect();
        let row = query.params.iter().map(|p| p.value.value().unwrap().clone()).collect();
        vec![Reply::typed_rows(columns, vec![row])]
    }));
    let mut client = connect(&server).await;

    let date = Date::from_ymd(2024, 2, 29).unwrap();
    let time = Time::from_hms_nano(23, 59, 58, 123_456_700).unwrap();
    let values = vec![
        SqlValue::Bit(true),
        SqlValue::TinyInt(255),
        SqlValue::SmallInt(-32768),
        SqlValue::Int(i32::MIN),
        SqlValue::BigInt(i64::MAX),
        SqlValue::Real(1.5),
        SqlValue::Float(-2.25e300),
        SqlValue::Decimal(Decimal::new(-123_456_789_012_345, 4)),
        SqlValue::Guid(Guid([7; 16])),
        SqlValue::String(String::from("h\u{e9}llo \u{1F600} w\u{f6}rld")),
        SqlValue::String("x".repeat(100_000)),
        SqlValue::Binary(vec![0, 1, 2, 255]),
        SqlValue::Binary(vec![0xAB; 50_000]),
        SqlValue::Date(date),
        SqlValue::Time(time),
        SqlValue::DateTime2(DateTime2::new(date, time)),
        SqlValue::DateTimeOffset(DateTimeOffset {
            utc: DateTime2::new(date, time),
            offset_minutes: -300,
        }),
        SqlValue::Null,
    ];
    let params = values.iter().map(|v| v as &dyn ToSql).collect::<Vec<_>>();
    let sql = (1..=values.len())
        .map(|i| format!("@P{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let row = client
        .query(&format!("SELECT {sql}"), &params)
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    // Decimals come back with the precision of the column (38).
    let SqlValue::Decimal(decimal) = &row.values()[7] else {
        panic!("expected a decimal, got {:?}", row.values()[7]);
    };
    assert_eq!((decimal.value, decimal.scale), (-123_456_789_012_345, 4));
    let mut expected = values.clone();
    expected[7] = SqlValue::Decimal(*decimal);
    assert_eq!(row.values(), expected.as_slice());
    assert_eq!(row.get::<&str>("@P10").unwrap(), "h\u{e9}llo \u{1F600} w\u{f6}rld");
}

#[tokio::test]
async fn large_results_and_small_packets() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "ROWS" => vec![Reply::rows(
            &["id", "name", "payload"],
            (0..20_000)
                .map(|i| {
                    vec![
                        SqlValue::Int(i),
                        SqlValue::String(format!("row {i}")),
                        if i % 3 == 0 {
                            SqlValue::Null
                        } else {
                            SqlValue::Binary(vec![u8::try_from(i % 251).unwrap(); 40])
                        },
                    ]
                })
                .collect(),
        )],
        "BLOB" => vec![Reply::scalar("blob", vec![0x5A_u8; 3 * 1024 * 1024])],
        _ => vec![Reply::error(102, "unknown")],
    }));

    for (encryption, packet_size, granted) in [
        (EncryptionMode::On, 512, 512),
        (EncryptionMode::On, 4096, 4096),
        (EncryptionMode::On, 32_767, 16_383),
        (EncryptionMode::NotSupported, 32_767, 32_767),
    ] {
        let mut config = config(&server, encryption);
        config.packet_size = packet_size;
        let mut client = Client::connect(config).await.unwrap();
        assert_eq!(client.connection_info().packet_size, granted);

        let rows = client
            .query("ROWS", &[])
            .await
            .unwrap()
            .into_first_result()
            .await
            .unwrap();
        assert_eq!(rows.len(), 20_000);
        for (i, row) in rows.iter().enumerate() {
            let i = i32::try_from(i).unwrap();
            assert_eq!(row.get::<i32>("id").unwrap(), i);
            assert_eq!(row.get::<&str>("name").unwrap(), format!("row {i}"));
            assert_eq!(row.get::<Option<&[u8]>>("payload").unwrap().is_none(), i % 3 == 0);
        }

        let blob = client
            .query("BLOB", &[])
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(blob.get::<&[u8]>(0).unwrap().len(), 3 * 1024 * 1024);
    }
}

#[tokio::test]
async fn messages_errors_and_result_sets() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "MIXED" => vec![
            Reply::scalar("a", 1),
            Reply::info(50000, "half way"),
            Reply::Count(3),
            Reply::rows(&["b", "c"], vec![vec![SqlValue::Int(2), SqlValue::from("two")]]),
        ],
        "FAIL" => vec![
            Reply::scalar("a", 1),
            Reply::error(547, "The INSERT statement conflicted."),
        ],
        "FATAL" => vec![Reply::Error(message_with(2511, 20, "Table error."))],
        _ => vec![Reply::scalar("ok", 1)],
    }));
    let mut client = connect(&server).await;

    let mut stream = client.query("MIXED", &[]).await.unwrap();
    let mut seen = Vec::new();
    while let Some(item) = stream.try_next().await.unwrap() {
        seen.push(match item {
            ironsql_tokio::QueryItem::Metadata(columns) => format!("metadata {}", columns.len()),
            ironsql_tokio::QueryItem::Row(row) => format!("row {:?}", row.values()),
            ironsql_tokio::QueryItem::Done(done) => format!("done {:?}", done.rows),
            ironsql_tokio::QueryItem::Message(message) => format!("message {}", message.message),
            other => format!("{other:?}"),
        });
    }
    assert_eq!(
        seen,
        [
            "metadata 1",
            "row [Int(1)]",
            "done Some(1)",
            "message half way",
            "done Some(3)",
            "metadata 2",
            "row [Int(2), String(\"two\")]",
            "done Some(1)",
        ]
    );

    match client.query("FAIL", &[]).await.unwrap().into_results().await {
        Err(Error::Server(message)) => assert_eq!(message.number, 547),
        other => panic!("expected a server error, got {other:?}"),
    }
    // The connection is still usable after a statement error.
    assert_eq!(scalar_i32(&mut client, "OK").await, 1);
    assert!(!client.is_broken());

    // A fatal error closes the connection.
    assert!(client.query("FATAL", &[]).await.unwrap().into_results().await.is_err());
    let next = match client.query("OK", &[]).await {
        Ok(stream) => stream.into_results().await.map(drop),
        Err(error) => Err(error),
    };
    assert!(next.is_err());
    assert!(client.is_broken());
}

#[tokio::test]
async fn cancel_and_timeout() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "SLOW" => vec![
            Reply::rows(&["n"], (0..100).map(|i| vec![SqlValue::Int(i)]).collect()),
            Reply::Delay(Duration::from_secs(30)),
            Reply::scalar("late", 1),
        ],
        "WAIT" => vec![Reply::Delay(Duration::from_secs(30)), Reply::scalar("late", 1)],
        _ => vec![Reply::scalar("ok", 42)],
    }));
    let mut client = connect(&server).await;

    // A command timeout sends an attention, and the connection stays usable.
    client.set_command_timeout(Some(Duration::from_millis(200)));
    let started = std::time::Instant::now();
    assert!(matches!(
        client.query("WAIT", &[]).await.unwrap().into_results().await,
        Err(Error::Timeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);

    // Rows already sent are readable; the timeout strikes while the server waits.
    let mut stream = client.query("SLOW", &[]).await.unwrap();
    for i in 0..100 {
        assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), i);
    }
    assert!(matches!(stream.next_row().await, Err(Error::Timeout)));
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);
    client.set_command_timeout(None);

    // Explicit cancellation.
    let mut stream = client.query("SLOW", &[]).await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    stream.cancel().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);

    // The rest of a dropped stream is read before the next request, or cancelled past the command timeout.
    client.set_command_timeout(Some(Duration::from_millis(200)));
    {
        let mut stream = client.query("SLOW", &[]).await.unwrap();
        assert!(stream.next_row().await.unwrap().is_some());
    }
    let started = std::time::Instant::now();
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);
    assert!(started.elapsed() < Duration::from_secs(20));
    client.set_command_timeout(None);
}

/// A forwarder in front of `server` that can hold back what goes through it, to choose when it arrives.
struct Link {
    port: u16,
    held: tokio::sync::watch::Sender<bool>,
}

impl Link {
    fn new(server: &MemoryServer) -> Self {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn pump(
            mut from: tokio::io::ReadHalf<tokio::io::DuplexStream>,
            mut to: tokio::io::WriteHalf<tokio::io::DuplexStream>,
            mut held: tokio::sync::watch::Receiver<bool>,
        ) {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let open = held.wait_for(|held| !*held).await.is_ok();
                if !open || to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }

        let mut listener = MemoryListener::bind();
        let (server, port) = (server.address().port(), listener.address().port());
        let (held, watch) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            loop {
                let client = listener.accept().await;
                let server = net::connect(server).unwrap();
                let (client_read, client_write) = tokio::io::split(client);
                let (server_read, server_write) = tokio::io::split(server);
                // Requests always go through; `held` is for the responses.
                let (_, open) = tokio::sync::watch::channel(false);
                tokio::spawn(pump(client_read, server_write, open));
                tokio::spawn(pump(server_read, client_write, watch.clone()));
            }
        });
        Self { port, held }
    }

    /// Holds back what the server sends, or lets it go.
    fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }
}

impl Link {
    async fn connect(&self, server: &MemoryServer) -> Client {
        let mut config = config(server, EncryptionMode::NotSupported);
        config.port = Some(self.port);
        Client::connect(config).await.unwrap()
    }
}

/// A server that does not acknowledge an attention: the command timeout still ends, and the connection with it.
#[tokio::test]
async fn cancel_gives_up_on_a_mute_server() {
    let server = start(numbers());
    let link = Link::new(&server);
    let mut client = link.connect(&server).await;
    client.set_command_timeout(Some(Duration::from_millis(50)));
    client.set_cancel_timeout(Some(Duration::from_millis(200)));

    link.hold(true);
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        client.simple_query("SELECT 1").await?.into_results().await
    })
    .await
    .expect("the cancellation is not waited for forever");
    assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
    assert!(client.is_broken());
}

/// The acknowledgement of an abandoned cancellation, read by the stream, is not waited for again.
#[tokio::test]
async fn abandoned_cancellation_is_acknowledged_once() {
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "WAIT" => vec![Reply::Delay(Duration::from_secs(60)), Reply::scalar("late", 1)],
        _ => vec![Reply::scalar("ok", 42)],
    }));
    let link = Link::new(&server);
    let mut client = link.connect(&server).await;
    client.set_command_timeout(Some(Duration::from_millis(50)));

    let mut stream = client.simple_query("WAIT").await.unwrap();
    link.hold(true);
    // The command timeout sends the attention, and the caller gives up before its acknowledgement.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), stream.try_next())
            .await
            .is_err()
    );
    link.hold(false);
    let next = stream.try_next().await;
    assert!(matches!(next, Err(Error::Cancelled)), "{next:?}");
    client.set_command_timeout(None);
    assert_eq!(scalar_i32(&mut client, "OK").await, 42);
}

/// A request given up while it was being written leaves the connection out of step: nothing more is sent on it.
#[tokio::test]
async fn half_written_request_closes_the_connection() {
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    let server = start(numbers());
    let backend = server.address().port();
    let stop = Arc::new(tokio::sync::Notify::new());
    let stopped = Arc::clone(&stop);
    // Forwards the login, then stops reading.
    tokio::spawn(async move {
        let mut client = listener.accept().await;
        let mut server = net::connect(backend).unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
            () = stopped.notified() => {}
        }
        core::future::pending::<()>().await;
    });
    let mut config = config(&server, EncryptionMode::NotSupported);
    config.set_server(&format!("127.0.0.1,{}", address.port())).unwrap();
    let mut client = Client::connect(config).await.unwrap();
    stop.notify_one();

    let large = "x".repeat(32 * 1024 * 1024);
    let sent = tokio::time::timeout(Duration::from_millis(500), client.simple_query(&large)).await;
    assert!(sent.is_err(), "the request does not fit in the buffers");
    assert!(client.is_broken());
    let next = tokio::time::timeout(Duration::from_secs(10), client.simple_query("SELECT 1")).await;
    assert!(matches!(next, Ok(Err(Error::Closed))), "{next:?}");
}

/// The request after a dropped stream names the transaction the rest of the response began, and a reset ends it even
/// when the reset was asked for before that was read.
#[tokio::test]
async fn dropped_response_changes_the_transaction() {
    let server = start(Mock::new(|session, query| match query.sql.as_str() {
        "BIG THEN BEGIN" => vec![
            Reply::rows(&["n"], (0..20_000i32).map(|n| vec![SqlValue::Int(n)]).collect()),
            session.begin_transaction(),
            Reply::Done,
        ],
        "TRANCOUNT" => vec![Reply::scalar("trancount", i32::from(session.transaction().is_some()))],
        _ => vec![Reply::Done],
    }));
    let mut client = connect(&server).await;
    let mut stream = client.simple_query("BIG THEN BEGIN").await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.rollback().await.unwrap();

    let mut stream = client.simple_query("BIG THEN BEGIN").await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    client.reset_connection();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);
    assert!(!client.in_transaction());
}

#[tokio::test]
async fn transactions() {
    let server = start(Mock::new(|session, query| match query.sql.as_str() {
        "TRANCOUNT" => vec![Reply::scalar("trancount", i32::from(session.transaction().is_some()))],
        "BEGIN TRAN" => vec![session.begin_transaction(), Reply::Done],
        "COMMIT" => match session.transaction() {
            Some(descriptor) => vec![Reply::EnvChange(EnvChange::CommitTransaction(descriptor)), Reply::Done],
            None => vec![Reply::error(3902, "no transaction")],
        },
        _ => vec![Reply::Done],
    }));
    let mut client = connect(&server).await;
    // The server checks that every request carries the current transaction descriptor (error 3989 otherwise).
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);

    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.commit().await.unwrap();
    assert_eq!(client.transaction_descriptor(), 0);
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);

    client.begin_transaction(IsolationLevel::Snapshot).await.unwrap();
    client.save_transaction("sp1").await.unwrap();
    client.rollback_to("sp1").await.unwrap();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.rollback().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);
    assert!(client.commit().await.is_err());

    // Transactions started in T-SQL are tracked from ENVCHANGE.
    client.execute("BEGIN TRAN", &[]).await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 1);
    client.execute("COMMIT", &[]).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "TRANCOUNT").await, 0);
}

/// A subscription goes with the next query or procedure call only, in its ALL_HEADERS.
#[tokio::test]
async fn query_notifications() {
    let server = start(Mock::new(|session, _query| {
        let seen = session.query_notification().map_or_else(String::new, |notification| {
            format!(
                "{}|{}|{:?}",
                notification.notify_id, notification.ssb_deployment, notification.timeout
            )
        });
        vec![Reply::scalar("notification", seen)]
    }));
    let mut client = connect(&server).await;
    let seen = async |client: &mut Client, sql: &str, params: &[&dyn ToSql]| -> String {
        let row = client
            .query(sql, params)
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        row.get::<String>(0).unwrap()
    };
    assert_eq!(seen(&mut client, "SELECT 1", &[]).await, "");

    client.subscribe_next(QueryNotification {
        notify_id: String::from("orders-1"),
        ssb_deployment: String::from("service=Changes;local database=Shop"),
        timeout: Some(60_000),
    });
    assert_eq!(
        seen(&mut client, "SELECT 1", &[]).await,
        "orders-1|service=Changes;local database=Shop|Some(60000)"
    );
    assert_eq!(seen(&mut client, "SELECT 1", &[]).await, "", "one request only");

    client.subscribe_next(QueryNotification {
        notify_id: String::from("orders-2"),
        ssb_deployment: String::from("service=Changes"),
        timeout: None,
    });
    assert_eq!(
        seen(&mut client, "SELECT @P1", &[&1i32]).await,
        "orders-2|service=Changes|None"
    );
}

#[tokio::test]
async fn prepared_statements() {
    let runs = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&runs);
    let server = start(Mock::new(move |session, query| {
        log.lock().unwrap().push((query.source, session.prepared_count()));
        match query.param("P1") {
            Some(SqlValue::Int(n)) => vec![Reply::scalar("", n * 2)],
            _ => vec![Reply::Done],
        }
    }));
    let mut client = connect(&server).await;
    let statement = client.prepare("SELECT @P1 * 2");
    for n in 1..=3 {
        let row = client
            .query_prepared(&statement, &[&n])
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get::<i32>(0).unwrap(), n * 2);
    }
    let handle = match runs.lock().unwrap()[0].0 {
        QuerySource::Prepared { handle } => handle,
        other => panic!("expected a prepared statement, got {other:?}"),
    };
    let all = runs.lock().unwrap().clone();
    assert!(
        all.iter().all(|run| *run == (QuerySource::Prepared { handle }, 1)),
        "one sp_prepexec, then sp_execute with its handle: {all:?}"
    );

    // Different parameter types prepare again, releasing the old handle.
    client
        .query_prepared(&statement, &[&"text"])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert!(matches!(runs.lock().unwrap().last(), Some((QuerySource::Prepared { handle: h }, 1)) if *h != handle));

    // A connection reset drops the server's handles: the next run prepares again.
    client.reset_connection();
    client
        .query_prepared(&statement, &[&5])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    assert!(matches!(
        runs.lock().unwrap().last(),
        Some((QuerySource::Prepared { .. }, 1))
    ));

    client.unprepare(&statement).await.unwrap();
}

#[tokio::test]
async fn procedures() {
    let mut handler = numbers();
    handler.procedure = Some(Box::new(|_, call| {
        if call.name != "dbo.add" {
            return vec![Reply::error(
                2812,
                format!("Could not find stored procedure '{}'.", call.name),
            )];
        }
        let arg = |name: &str| match call
            .params
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| p.value.value())
        {
            Some(SqlValue::Int(n)) => *n,
            _ => 0,
        };
        let sum = arg("@a") + arg("@b");
        let output = call
            .params
            .iter()
            .find(|p| p.status.contains(ParamStatus::BY_REF))
            .unwrap();
        vec![
            Reply::rows(&["sum"], vec![vec![SqlValue::Int(sum)]]),
            Reply::info(0, "added"),
            Reply::ReturnStatus(7),
            Reply::Output(Box::new(ReturnValue {
                ordinal: 3,
                name: output.name.clone(),
                status: ReturnValueStatus::OutputParameter,
                user_type: 0,
                flags: ColumnFlags::NULLABLE,
                type_info: param_type_info(&SqlValue::Int(0)),
                crypto: None,
                value: SqlValue::Int(sum),
            })),
        ]
    }));
    let server = start(handler);
    let mut client = connect(&server).await;

    let mut call = RpcCall::new(RpcProc::Name("dbo.add".into()));
    call.params.push(RpcParam::new("@a", 40));
    call.params.push(RpcParam::new("@b", 2));
    call.params.push(RpcParam::output(
        "@sum",
        ironsql_tokio::ParamValue::Value(SqlValue::Int(0)),
    ));
    let output = client.rpc(call).await.unwrap().into_procedure_output().await.unwrap();
    assert_eq!(output.results[0][0].get::<i32>(0).unwrap(), 42);
    assert_eq!(output.return_status, Some(7));
    assert_eq!(output.output_param("@sum").unwrap().value, SqlValue::Int(42));
    assert_eq!(output.messages[0].message, "added");

    let missing = client
        .rpc(RpcCall::new(RpcProc::Name("dbo.missing".into())))
        .await
        .unwrap();
    match missing.into_procedure_output().await {
        Err(Error::Server(message)) => assert_eq!(message.number, 2812),
        other => panic!("expected error 2812, got {other:?}"),
    }

    // Several calls in one request.
    let mut first = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    first.params.push(RpcParam::new("", "SELECT 1"));
    let mut second = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    second.params.push(RpcParam::new("", "SELECT 2"));
    let results = client
        .rpc_batch(vec![first, second])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let values = results
        .iter()
        .map(|rows| rows[0].get::<i32>(0).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(values, [1, 2]);
}

#[tokio::test]
async fn bulk_insert() {
    let loads = Arc::new(Mutex::new(Vec::new()));
    let mut handler = Mock::new(|_, query| {
        if query.sql.starts_with("SELECT TOP 0 * FROM") {
            vec![Reply::typed_rows(
                vec![
                    ("id", param_type_info(&SqlValue::Int(0))),
                    ("name", param_type_info(&SqlValue::String("x".repeat(50)))),
                ],
                Vec::new(),
            )]
        } else if query.sql.starts_with("INSERT BULK") {
            vec![Reply::Done]
        } else {
            vec![Reply::error(102, "unexpected")]
        }
    });
    handler.bulk = Some(Arc::clone(&loads));
    let server = start(handler);
    let mut client = connect(&server).await;

    let mut bulk = client.bulk_insert("dbo.people").await.unwrap();
    for i in 0..5_000 {
        bulk.send(&[SqlValue::Int(i), SqlValue::String(format!("person {i}"))])
            .await
            .unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 5_000);

    let loads = loads.lock().unwrap();
    assert_eq!(loads.len(), 1);
    assert_eq!(loads[0].columns.len(), 2);
    assert_eq!(loads[0].rows.len(), 5_000);
    assert_eq!(
        loads[0].rows[4_999],
        [SqlValue::Int(4_999), SqlValue::String(String::from("person 4999"))]
    );
}

#[tokio::test]
async fn pool_resets_and_drops_broken_connections() {
    let server = start(Mock::new(|session, query| match query.sql.as_str() {
        "SPID" => vec![Reply::scalar("spid", i32::from(session.id()))],
        "RESETS" => vec![Reply::scalar("resets", session.resets().cast_signed())],
        "DIE" => vec![Reply::scalar("partial", 1), Reply::Close],
        _ => vec![Reply::Done],
    }));
    let pool = pool_of(
        config(&server, EncryptionMode::On),
        PoolOptions {
            max_size: 2,
            ..PoolOptions::default()
        },
    );

    let mut client = pool.get().await.unwrap();
    let spid = scalar_i32(&mut client, "SPID").await;
    assert_eq!(scalar_i32(&mut client, "RESETS").await, 0);
    drop(client);

    // The connection comes back reset.
    let mut client = pool.get().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SPID").await, spid);
    assert_eq!(scalar_i32(&mut client, "RESETS").await, 1);

    // The server drops the connection in the middle of a response: the pool does not hand it out again.
    assert!(client.query("DIE", &[]).await.unwrap().into_results().await.is_err());
    assert!(client.is_broken());
    drop(client);
    assert_eq!(pool.status().open, 0);
    let mut client = pool.get().await.unwrap();
    assert_ne!(scalar_i32(&mut client, "SPID").await, spid);
}

/// A connection at rest has no locks: a transaction or a bulk insert left open would keep them until the next user.
#[tokio::test]
async fn pool_keeps_no_open_transaction() {
    let server = start(Mock::new(|_, query| {
        if query.sql.contains("TOP 0") {
            vec![Reply::typed_rows(
                vec![("id", param_type_info(&SqlValue::Int(0)))],
                Vec::new(),
            )]
        } else {
            vec![Reply::Done]
        }
    }));
    let pool = pool_of(config(&server, EncryptionMode::On), PoolOptions::default());

    let mut client = pool.get().await.unwrap();
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    drop(client);
    assert_eq!(pool.status().open, 0);

    let mut client = pool.get().await.unwrap();
    drop(client.bulk_insert("t").await.unwrap());
    drop(client);
    assert_eq!(pool.status().open, 0);

    let mut client = pool.get().await.unwrap();
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.commit().await.unwrap();
    drop(client);
    assert_eq!(pool.status().idle, 1);
}

/// Another MARS session of a connection outlives its place in the pool: whoever has it goes on, alone. The next user of
/// the pool would share the transaction and the temporary tables with them.
#[tokio::test]
async fn pool_keeps_no_connection_with_another_session() {
    let server = start_with(numbers(), |config| config.acceptor.mars = true);
    let mut config = config(&server, EncryptionMode::On);
    config.mars = true;
    let pool = pool_of(config, PoolOptions::default());

    let mut client = pool.get().await.unwrap();
    let mut other = client.new_session().unwrap();
    let spid = scalar_i32(&mut other, "SPID").await;
    assert_eq!(scalar_i32(&mut client, "SPID").await, spid);
    drop(client);
    assert_eq!(pool.status().open, 0);
    let mut client = pool.get().await.unwrap();
    assert_ne!(scalar_i32(&mut client, "SPID").await, spid);
    assert_eq!(scalar_i32(&mut other, "SPID").await, spid);

    // One that ended before leaves nothing behind.
    let spid = scalar_i32(&mut client, "SPID").await;
    drop(client.new_session().unwrap());
    drop(client);
    assert_eq!(pool.status().idle, 1);
    assert_eq!(scalar_i32(&mut pool.get().await.unwrap(), "SPID").await, spid);
}

/// The timeouts and the notification subscription one user of a pooled connection set are not the next one's; the
/// timeouts the pool's own connect function set are.
#[tokio::test]
async fn pool_does_not_hand_over_client_settings() {
    let server = start(Mock::new(|session, _| {
        let subscribed = session.query_notification().is_some();
        vec![Reply::scalar("subscribed", i32::from(subscribed))]
    }));
    let config = config(&server, EncryptionMode::On);
    let command_timeout = Some(Duration::from_secs(77));
    let pool = Pool::with_connect(PoolOptions::default(), move || {
        let config = config.clone();
        async move {
            let mut client = Client::connect(config).await?;
            client.set_command_timeout(command_timeout);
            Ok(client)
        }
    });

    let mut client = pool.get().await.unwrap();
    client.set_command_timeout(Some(Duration::from_millis(1)));
    client.set_cancel_timeout(None);
    client.subscribe_next(QueryNotification {
        notify_id: String::from("mine"),
        ssb_deployment: String::from("service=Changes"),
        timeout: None,
    });
    drop(client);

    let mut client = pool.get().await.unwrap();
    assert_eq!(client.command_timeout(), command_timeout);
    assert_eq!(client.cancel_timeout(), Some(Duration::from_secs(5)));
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 0, "not subscribed");
    assert_eq!(pool.status().open, 1, "the same connection");
}

#[tokio::test]
async fn routing() {
    let target = start(numbers());
    let port = target.address().port();
    let gateway = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port,
            database: None,
        })
    }));

    let mut client = Client::connect(config(&gateway, EncryptionMode::On)).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 9").await, 9);
    assert!(client.connection_info().routing.is_none());

    // A server that routes to itself forever is given up on.
    let looping_port = Arc::new(AtomicUsize::new(0));
    let port_of_self = Arc::clone(&looping_port);
    let looping = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port: u16::try_from(port_of_self.load(Ordering::Relaxed)).unwrap(),
            database: None,
        })
    }));
    looping_port.store(usize::from(looping.address().port()), Ordering::Relaxed);
    assert!(Client::connect(config(&looping, EncryptionMode::On)).await.is_err());
}

/// Enhanced Routing sends the client to another server and database, only when the client asked for it; the
/// client also describes itself with a `USERAGENT` the server accepts.
#[tokio::test]
async fn enhanced_routing_and_user_agent() {
    use ironsql_tokio::pdu::login7::{FeatureExt, feature_id};

    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let target = start(numbers().login(move |request| {
        let agent = request.login.features.iter().find_map(|feature| match feature {
            FeatureExt::Unknown { id, data } if *id == feature_id::USER_AGENT => Some(data.clone()),
            _ => None,
        });
        log.lock().unwrap().push((request.login.database.clone(), agent));
        LoginDecision::Accept
    }));
    let port = target.address().port();
    let gateway = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port,
            database: Some(String::from("sales")),
        })
    }));

    let mut client = Client::connect(config(&gateway, EncryptionMode::On)).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 9").await, 9);
    assert_eq!(client.database(), Some("sales"));
    assert_eq!(
        client.connection_info().feature(feature_id::USER_AGENT),
        Some(&[1u8][..])
    );
    let (database, agent) = seen.lock().unwrap().pop().unwrap();
    assert_eq!(database, "sales");
    // US_VARCHAR: a character count, then UTF-16LE.
    let agent = agent.unwrap();
    let text = String::from_utf16(
        &agent[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(text.starts_with("ironsql|"), "{text}");
    assert!(
        text.chars().all(|c| c.is_ascii_alphanumeric() || " .+_-|".contains(c)),
        "{text}"
    );

    // Without Enhanced Routing the server routes without the database (type 20), and no user agent is sent.
    let mut plain = config(&gateway, EncryptionMode::On);
    plain.features.enhanced_routing = false;
    plain.features.user_agent = false;
    let mut client = Client::connect(plain).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 9").await, 9);
    assert_eq!(seen.lock().unwrap().pop().unwrap(), (String::new(), None));
}

#[tokio::test]
async fn federated_authentication() {
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&tokens);
    let server = start(numbers().login(move |request| match &request.credentials {
        LoginCredentials::AccessToken(token) => {
            log.lock().unwrap().push(token.clone());
            LoginDecision::Accept
        }
        _ => LoginDecision::Reject(message_with(18456, 14, "token required")),
    }));

    let mut with_token = config(&server, EncryptionMode::On);
    with_token.credentials = Credentials::AccessToken(String::from("eyJ.token.one"));
    let mut client = Client::connect(with_token).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);

    let mut federated = config(&server, EncryptionMode::On);
    federated.credentials = Credentials::FederatedAuthentication {
        workflow: ironsql_tokio::pdu::login7::AdalWorkflow::Other,
    };
    let requested = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&requested);
    let stream = net::connect(server.address().port()).unwrap();
    let mut client = Client::connect_over_with_token_provider(stream, federated, move |info| {
        *seen.lock().unwrap() = Some(info);
        async { Ok(String::from("eyJ.token.two")) }
    })
    .await
    .unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 2").await, 2);
    let info = requested.lock().unwrap().clone().unwrap();
    assert_eq!(info.sts_url.as_deref(), Some("https://login.example.com/tenant"));
    assert_eq!(info.spn.as_deref(), Some("https://database.example.com/"));
    assert_eq!(*tokens.lock().unwrap(), ["eyJ.token.one", "eyJ.token.two"]);
}

#[tokio::test]
async fn mars_falls_back_when_the_server_declines() {
    let server = start(numbers());
    let mut config = config(&server, EncryptionMode::On);
    config.mars = true;
    let mut client = Client::connect(config).await.unwrap();
    assert!(!client.is_mars());
    assert!(client.new_session().is_err());
    assert_eq!(scalar_i32(&mut client, "SELECT 5").await, 5);
}

/// In memory: that many connections at once are more than a busy loopback interface always takes.
#[tokio::test]
async fn concurrent_clients() {
    let server_config = ServerConfig {
        tls: Some(pki().tls),
        ..ServerConfig::default()
    };
    let server = MemoryServer::start(server_config, numbers());
    let port = server.address().port();
    let tasks = (0..16)
        .map(|n| {
            let config = config_at(
                &format!("127.0.0.1,{port}"),
                if n % 2 == 0 {
                    EncryptionMode::On
                } else {
                    EncryptionMode::Strict
                },
            );
            tokio::spawn(async move {
                let mut client = Client::connect_over(net::connect(port).unwrap(), config).await.unwrap();
                for i in 0..20 {
                    assert_eq!(
                        scalar_i32(&mut client, &format!("SELECT {}", n * 100 + i)).await,
                        n * 100 + i
                    );
                }
            })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn invalid_packet_size_is_ignored() {
    // A server that sets a packet size no packet can be framed with: the client keeps the size of the login.
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "PACKET 0" => vec![
            Reply::EnvChange(EnvChange::PacketSize { old: 4096, new: 0 }),
            Reply::Done,
        ],
        _ => vec![Reply::scalar("n", 1i32)],
    }));
    let mut client = connect(&server).await;
    client.execute("PACKET 0", &[]).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
}

#[tokio::test]
async fn pool_get_cancelled_while_testing() {
    // The test query of an idle connection takes long: a caller gives up while it runs.
    let server = start(Mock::new(|_, query| match query.sql.as_str() {
        "SELECT 1" => vec![Reply::Delay(Duration::from_secs(5)), Reply::Done],
        _ => vec![Reply::Done],
    }));
    let pool = pool_of(
        config(&server, EncryptionMode::On),
        PoolOptions {
            max_size: 2,
            test_on_checkout: true,
            ..PoolOptions::default()
        },
    );
    drop(pool.get().await.unwrap());
    assert_eq!((pool.status().open, pool.status().idle), (1, 1));

    assert!(
        tokio::time::timeout(Duration::from_millis(200), pool.get())
            .await
            .is_err()
    );
    // The connection being tested was closed with the caller's future: it no longer counts.
    assert_eq!((pool.status().open, pool.status().idle), (0, 0));
}

/// A server that answers PRELOGIN without encryption, then answers LOGIN7 with a response that never ends: packets
/// without END_OF_MESSAGE, 16 MiB of them, then nothing. Returns its address.
fn endless_login_response() -> std::net::SocketAddr {
    use ironsql_server::pdu::packet::{PacketHeader, PacketStatus, PacketType, write_message};
    use ironsql_server::pdu::prelogin::{Encryption, PreLogin};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn read_message(tcp: &mut tokio::io::DuplexStream) {
        loop {
            let mut header = [0u8; 8];
            tcp.read_exact(&mut header).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[2], header[3]])) - 8];
            tcp.read_exact(&mut body).await.unwrap();
            if header[1] & 1 != 0 {
                return;
            }
        }
    }

    let mut listener = MemoryListener::bind();
    let address = listener.address();
    tokio::spawn(async move {
        let mut tcp = listener.accept().await;
        read_message(&mut tcp).await;
        let prelogin = ironsql_server::pdu::encode_vec(&PreLogin {
            encryption: Encryption::NotSupported,
            ..PreLogin::default()
        })
        .unwrap();
        let mut buf = ironsql_server::pdu::WriteBuf::new();
        let mut packet_id = 1;
        write_message(
            &mut buf,
            PacketType::TabularResult,
            &prelogin,
            4096,
            PacketStatus::empty(),
            &mut packet_id,
        );
        tcp.write_all(buf.as_slice()).await.unwrap();
        read_message(&mut tcp).await;
        let mut packet = ironsql_server::pdu::WriteBuf::new();
        PacketHeader::new(PacketType::TabularResult, PacketStatus::empty(), 32_767, 1).encode(&mut packet);
        packet.write_slice(&[0u8; 32_759]);
        for _ in 0..512 {
            if tcp.write_all(packet.as_slice()).await.is_err() {
                return;
            }
        }
        // Holds the connection open.
        let _ = tcp.read(&mut [0u8; 1]).await;
    });
    address
}

#[tokio::test]
async fn endless_login_response_is_refused() {
    let address = endless_login_response();
    let mut config = Config::new();
    config.set_server(&format!("127.0.0.1,{}", address.port())).unwrap();
    config.credentials = Credentials::SqlServer {
        username: String::from("app"),
        password: String::from(PASSWORD),
    };
    config.encryption = EncryptionMode::NotSupported;
    config.connect_timeout = Duration::from_secs(20);
    // The client gives up once the response is larger than a login response can be, not at the timeout.
    let error = Client::connect(config).await.unwrap_err();
    assert!(matches!(error, Error::Protocol(_)), "{error:?}");
}

/// A server that goes silent at any point of the login, between answers or inside of one: connecting ends at its timeout.
#[tokio::test]
async fn a_server_that_goes_silent_in_the_login_is_given_up() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // PRELOGIN: version 16.0, and whether the server encrypts (1 is always, 2 is never).
    const ALWAYS: u8 = 1;
    const NEVER: u8 = 2;
    let answer = |encryption: u8| {
        let mut answer = vec![
            4, 1, 0, 26, 0, 0, 1, 0, 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xFF, 16, 0, 0, 0, 0, 0,
        ];
        answer.push(encryption);
        answer
    };
    // The start of a packet of 256 bytes, and of a TLS record in it.
    let start = vec![4, 1, 1, 0, 0, 0, 1, 0, 0x16, 3, 3, 1, 0];
    for (when, encryption, answers) in [
        ("at PRELOGIN", NEVER, vec![]),
        ("in PRELOGIN", NEVER, vec![answer(NEVER)[..12].to_vec()]),
        ("at the TLS handshake", ALWAYS, vec![answer(ALWAYS)]),
        ("in the TLS handshake", ALWAYS, vec![answer(ALWAYS), start.clone()]),
        ("at the login", NEVER, vec![answer(NEVER)]),
        ("in the login", NEVER, vec![answer(NEVER), start.clone()]),
    ] {
        let mut config = Config::new();
        config.credentials = Credentials::SqlServer {
            username: String::from("app"),
            password: String::from(PASSWORD),
        };
        config.encryption = if encryption == ALWAYS {
            EncryptionMode::On
        } else {
            EncryptionMode::NotSupported
        };
        config.trust_server_certificate = true;
        config.connect_timeout = Duration::from_millis(500);
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let silent = tokio::spawn(async move {
            let mut request = [0u8; 4096];
            for answer in answers {
                assert_ne!(server.read(&mut request).await.unwrap(), 0);
                server.write_all(&answer).await.unwrap();
            }
            // Open, and silent.
            core::future::pending::<()>().await;
            drop(server);
        });
        let connected = tokio::time::timeout(Duration::from_secs(20), Client::connect_over(client, config)).await;
        let error = connected.unwrap_or_else(|_| panic!("{when}: no limit")).unwrap_err();
        assert!(matches!(error, Error::Timeout), "{when}: {error:?}");
        silent.abort();
    }
}

/// A server that stops reading: a request too large for the buffers in between is given up at the command timeout.
#[tokio::test]
async fn a_server_that_stops_reading_is_given_up() {
    let server = start(Mock::new(|_, _| vec![Reply::scalar("x", 1)]));
    let (near, mut far) = tokio::io::duplex(4096);
    let mut upstream = net::connect(server.address().port()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let tunnel = tokio::spawn(async move {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut far, &mut upstream) => {}
            _ = stopped => {}
        }
        // Open, and nothing is read any more.
        core::future::pending::<()>().await;
        drop((far, upstream));
    });
    let mut client = Client::connect_over(near, config(&server, EncryptionMode::NotSupported))
        .await
        .unwrap();
    client.execute("SELECT 1", &[]).await.unwrap();
    client.set_command_timeout(Some(Duration::from_millis(300)));
    stop.send(()).unwrap();

    let text = "x".repeat(1_000_000);
    let sent = tokio::time::timeout(Duration::from_secs(20), client.execute("SELECT @P1", &[&text])).await;
    let error = sent.expect("no limit").unwrap_err();
    assert!(matches!(error, Error::Timeout), "{error:?}");
    assert!(client.is_broken());
    tunnel.abort();
}

/// A client that stops anywhere before the end of its login does not hold its connection for ever; one that logged in
/// has no such limit.
#[tokio::test]
async fn the_server_gives_up_on_a_client_that_does_not_log_in() {
    use tokio::io::AsyncWriteExt as _;

    for sent in [&[][..], &[0x12, 1, 0, 47, 0], &[0x16, 3, 1]] {
        let config = server_config(|config| config.login_timeout = Duration::from_millis(300));
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(sent).await.unwrap();
        let handler = Arc::new(Mock::new(|_, _| Vec::new()));
        let served = ironsql_server::serve_stream(server, &config, handler);
        let error = tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .unwrap_or_else(|_| panic!("still waiting after {} bytes", sent.len()))
            .unwrap_err();
        assert!(error.to_string().contains("did not log in in time"), "{error}");
    }

    let handler = Mock::new(|_, _| vec![Reply::scalar("x", 1)]);
    let server = start_with(handler, |config| config.login_timeout = Duration::from_secs(2));
    let mut client = Client::connect(config(&server, EncryptionMode::On)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    client.simple_query("SELECT 1").await.unwrap().into_row().await.unwrap();
}

/// Logs in without encryption with a LOGIN7 larger than [MS-TDS] 2.2.6.4 allows (128K-1 bytes), sent in packets
/// without END_OF_MESSAGE: `true` when the peer closes the connection instead of buffering the message.
async fn refuses_oversized_login(port: u16) -> bool {
    use ironsql_server::pdu::packet::{PacketHeader, PacketStatus, PacketType, write_message};
    use ironsql_server::pdu::prelogin::{Encryption, PreLogin};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut tcp = net::connect(port).unwrap();
    let prelogin = ironsql_server::pdu::encode_vec(&PreLogin {
        encryption: Encryption::NotSupported,
        ..PreLogin::default()
    })
    .unwrap();
    let mut buf = ironsql_server::pdu::WriteBuf::new();
    let mut packet_id = 1;
    write_message(
        &mut buf,
        PacketType::PreLogin,
        &prelogin,
        4096,
        PacketStatus::empty(),
        &mut packet_id,
    );
    tcp.write_all(buf.as_slice()).await.unwrap();
    let mut header = [0u8; 8];
    tcp.read_exact(&mut header).await.unwrap();
    let mut response = vec![0u8; usize::from(u16::from_be_bytes([header[2], header[3]])) - 8];
    tcp.read_exact(&mut response).await.unwrap();

    let mut packet = ironsql_server::pdu::WriteBuf::new();
    PacketHeader::new(PacketType::Login7, PacketStatus::empty(), 32_767, 1).encode(&mut packet);
    packet.write_slice(&[0u8; 32_759]);
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..8 {
            if tcp.write_all(packet.as_slice()).await.is_err() {
                return true;
            }
        }
        let mut byte = [0u8; 1];
        matches!(tcp.read(&mut byte).await, Ok(0) | Err(_))
    })
    .await;
    closed == Ok(true)
}

#[tokio::test]
async fn oversized_login_is_refused() {
    let server = start(numbers());
    assert!(refuses_oversized_login(server.address().port()).await);
}

/// Answers `USE <db>`, `SET X <n>` (session state 7), `UNSAFE` (unrecoverable state) and `STATE`
/// (database, state 7, session id, whether the session was recovered).
fn stateful() -> Mock {
    Mock::new(|session, query| {
        let sql = query.sql.as_str();
        if let Some(database) = sql.strip_prefix("USE ") {
            let old = session.database().to_owned();
            return vec![
                Reply::EnvChange(EnvChange::Database {
                    old,
                    new: database.to_owned(),
                }),
                Reply::Done,
            ];
        }
        if let Some(n) = sql.strip_prefix("SET X ").and_then(|n| n.parse::<u8>().ok()) {
            session.set_session_state(7, vec![n]);
            return vec![Reply::Done];
        }
        match sql {
            "UNSAFE" => {
                session.set_recoverable(false);
                vec![Reply::Done]
            }
            "STATE" => vec![Reply::rows(
                &["db", "x", "spid", "recovered"],
                vec![vec![
                    SqlValue::from(session.database()),
                    SqlValue::Int(session.session_state(7).map_or(-1, |v| i32::from(v[0]))),
                    SqlValue::Int(i32::from(session.id())),
                    SqlValue::Bit(session.recovered().is_some()),
                ]],
            )],
            "SELECT @P1" => vec![Reply::scalar("", query.param("P1").cloned().unwrap_or(SqlValue::Null))],
            _ => vec![Reply::Done],
        }
    })
}

async fn state(client: &mut Client) -> (String, i32, i32, bool) {
    let row = client
        .query("STATE", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    (
        row.get::<String>("db").unwrap(),
        row.get("x").unwrap(),
        row.get("spid").unwrap(),
        row.get("recovered").unwrap(),
    )
}

/// Drops the server's connections and lets the client's runtime see them closed.
async fn outage(server: &MemoryServer) {
    server.drop_connections();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn reconnects_and_restores_the_session() {
    let server = start(stateful());
    let mut client = connect(&server).await;
    assert!(client.is_recoverable());
    client.execute("USE inventory", &[]).await.unwrap();
    client.execute("SET X 5", &[]).await.unwrap();
    let statement = client.prepare("SELECT @P1");
    client
        .query_prepared(&statement, &[&1])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let (database, x, spid, recovered) = state(&mut client).await;
    assert_eq!((database.as_str(), x, recovered), ("inventory", 5, false));

    outage(&server).await;
    let (database, x, new_spid, recovered) = state(&mut client).await;
    assert_eq!((database.as_str(), x, recovered), ("inventory", 5, true));
    assert_ne!(new_spid, spid, "a new connection");
    assert_eq!(client.reconnections(), 1);
    assert_eq!(client.database(), Some("inventory"));

    // A reset on the recovered connection goes back to the first login's session, not to what was recovered.
    client.reset_connection();
    let (database, x, _, _) = state(&mut client).await;
    assert_eq!((database.as_str(), x), ("master", -1));
    assert_eq!(client.database(), Some("master"));
    client.execute("USE inventory", &[]).await.unwrap();

    // Prepared statements are prepared again on the new connection.
    outage(&server).await;
    let row = client
        .query_prepared(&statement, &[&2])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 2);
    assert_eq!(client.reconnections(), 2);

    // Changes made on a recovered connection are recovered too.
    client.execute("SET X 6", &[]).await.unwrap();
    outage(&server).await;
    let (database, x, _, _) = state(&mut client).await;
    assert_eq!((database.as_str(), x), ("inventory", 6));
}

#[tokio::test]
async fn reset_returns_to_the_initial_session() {
    let server = start(stateful());
    let mut client = connect(&server).await;
    client.execute("USE inventory", &[]).await.unwrap();
    client.execute("SET X 5", &[]).await.unwrap();
    client.reset_connection();
    // State 7 is not part of the initial session.
    let (database, x, _, _) = state(&mut client).await;
    assert_eq!((database.as_str(), x), ("master", -1));

    // A reset not sent yet when the connection dies: the recovered session is the initial one.
    client.execute("USE inventory", &[]).await.unwrap();
    client.execute("SET X 9", &[]).await.unwrap();
    client.reset_connection();
    outage(&server).await;
    let (database, x, _, recovered) = state(&mut client).await;
    assert_eq!((database.as_str(), x, recovered), ("master", -1, true));
}

/// `RESETCONNECTIONSKIPTRAN` resets the session and keeps its transaction, unlike `RESETCONNECTION`.
#[tokio::test]
async fn a_reset_that_skips_the_transaction_keeps_it() {
    use ironsql_server::pdu::headers::AllHeaders;
    use ironsql_server::pdu::packet::{PacketStatus, PacketType};
    use ironsql_server::pdu::sql_batch::SqlBatch;

    let started = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let begun = Arc::clone(&started);
    let server = start(Mock::new(move |session, query| match query.sql.as_str() {
        "BEGIN" => {
            let change = session.begin_transaction();
            begun.store(session.transaction().unwrap(), Ordering::SeqCst);
            vec![change, Reply::Done]
        }
        _ => vec![Reply::Count(1)],
    }));
    let stream = net::connect(server.address().port()).unwrap();
    let mut raw = ironsql_tokio::RawConnection::connect_over(stream, config(&server, EncryptionMode::On))
        .await
        .unwrap();
    // The number of the error 3989: the transaction of the request is not that of the session.
    let mismatch = 3989i32.to_le_bytes();
    for (sql, transaction, status, accepted) in [
        ("BEGIN", false, PacketStatus::empty(), true),
        ("x", true, PacketStatus::RESET_CONNECTION_SKIP_TRAN, true),
        ("x", true, PacketStatus::empty(), true),
        ("x", false, PacketStatus::RESET_CONNECTION, true),
        ("x", true, PacketStatus::empty(), false),
    ] {
        let batch = SqlBatch {
            headers: AllHeaders {
                transaction_descriptor: if transaction { started.load(Ordering::SeqCst) } else { 0 },
                ..AllHeaders::default()
            },
            sql: sql.into(),
        };
        let payload = ironsql_server::pdu::encode_vec(&batch).unwrap();
        raw.send(PacketType::SqlBatch, status, &payload).await.unwrap();
        let (_, _, response) = raw.read_message().await.unwrap();
        let refused = response.windows(4).any(|window| window == mismatch);
        assert_eq!(refused, !accepted, "{sql} {transaction} {status:?}");
    }
}

/// A reset brings back the login's language on the test server too, as `sp_reset_connection` does.
#[tokio::test]
async fn reset_returns_to_the_initial_language() {
    let server = start(Mock::new(|session, query| match query.sql.as_str() {
        "FRENCH" => vec![
            Reply::EnvChange(EnvChange::Language {
                old: session.language().to_owned(),
                new: String::from("Français"),
            }),
            Reply::Done,
        ],
        _ => vec![Reply::scalar("language", session.language().to_owned())],
    }));
    let mut client = connect(&server).await;
    let language = async |client: &mut Client| -> String {
        let row = client.query("LANGUAGE", &[]).await.unwrap().into_row().await;
        row.unwrap().unwrap().get(0).unwrap()
    };
    let initial = language(&mut client).await;
    client.execute("FRENCH", &[]).await.unwrap();
    assert_eq!(language(&mut client).await, "Français");
    client.reset_connection();
    assert_eq!(language(&mut client).await, initial);
}

#[tokio::test]
async fn does_not_reconnect_when_unsafe() {
    async fn fails_after_outage(server: &MemoryServer, client: &mut Client) {
        outage(server).await;
        let result = match client.query("STATE", &[]).await {
            Ok(stream) => stream.into_results().await.map(drop),
            Err(error) => Err(error),
        };
        assert!(result.is_err());
        assert_eq!(client.reconnections(), 0);
    }

    let server = start(stateful());

    // An open transaction cannot be recovered.
    let mut client = connect(&server).await;
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    assert!(!client.is_recoverable());
    fails_after_outage(&server, &mut client).await;

    // The server marked the session state unrecoverable.
    let mut client = connect(&server).await;
    client.execute("UNSAFE", &[]).await.unwrap();
    assert!(!client.is_recoverable());
    fails_after_outage(&server, &mut client).await;

    // Reconnection turned off.
    let mut config = config(&server, EncryptionMode::On);
    config.connect_retry_count = 0;
    let mut client = Client::connect(config).await.unwrap();
    assert!(!client.is_recoverable());
    fails_after_outage(&server, &mut client).await;

    // A server without session recovery.
    let old = start_with(stateful(), |c| c.acceptor.session_recovery = false);
    let mut client = connect(&old).await;
    assert!(!client.is_recoverable());
    fails_after_outage(&old, &mut client).await;
}

#[tokio::test]
async fn retries_the_reconnection() {
    let recoveries = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&recoveries);
    let handler = stateful().login(move |request| {
        let recovering = request.login.features.iter().any(|feature| {
            matches!(feature, ironsql_server::pdu::login7::FeatureExt::SessionRecovery(data) if !data.is_empty())
        });
        // The first recovery login fails, as if the server were still starting.
        if recovering && seen.fetch_add(1, Ordering::Relaxed) == 0 {
            return LoginDecision::Reject(message_with(18456, 14, "Login failed: server starting."));
        }
        LoginDecision::Accept
    });
    let server = start(handler);

    let mut config = config(&server, EncryptionMode::On);
    config.connect_retry_count = 2;
    config.connect_retry_interval = Duration::from_millis(300);
    let mut client = Client::connect(config.clone()).await.unwrap();
    client.execute("SET X 3", &[]).await.unwrap();
    outage(&server).await;
    let started = std::time::Instant::now();
    assert_eq!(state(&mut client).await.1, 3);
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(recoveries.load(Ordering::Relaxed), 2);

    // One attempt only: the rejected recovery is the error.
    recoveries.store(0, Ordering::Relaxed);
    config.connect_retry_count = 1;
    let mut client = Client::connect(config).await.unwrap();
    outage(&server).await;
    match client.query("STATE", &[]).await {
        Err(Error::Connector(ConnectorError::Login(message))) => assert_eq!(message.number, 18456),
        other => panic!("expected the recovery login to fail, got {:?}", other.map(|_| ())),
    }
}

/// Over TCP, as it is about the addresses of a name.
#[tokio::test]
async fn multi_subnet_failover_connects() {
    let server = Server::bind("127.0.0.1:0", server_config(|_| {}), numbers())
        .await
        .unwrap()
        .spawn()
        .unwrap();
    let mut config = config_at(&format!("localhost,{}", server.local_addr().port()), EncryptionMode::On);
    config.multi_subnet_failover = true;
    let mut client = Client::connect(config).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 4").await, 4);
}

/// Always Encrypted against a test server that holds the column encryption key: the client asks which parameters
/// to encrypt, encrypts them (deterministically, so equal plaintexts give equal ciphertexts), and decrypts
/// encrypted columns, with the key it decrypts with the column master key of its key store provider.
#[tokio::test]
async fn always_encrypted() {
    use ironsql_tokio::connector::column_encryption::{
        CERTIFICATE_STORE, CellKey, ColumnEncryption, RSA_OAEP, RsaKeyStoreProvider, encrypt_column_encryption_key,
    };
    use ironsql_tokio::pdu::encryption::{
        AEAD_AES_256_CBC_HMAC_SHA256, CryptoMetadata, EncryptionKeyInfo, EncryptionKeyValue, EncryptionType,
        ciphertext_type, denormalize, normalize,
    };
    use ironsql_tokio::{ColumnMetadata, ParamValue};

    const PATH: &str = "CurrentUser/My/00112233445566778899AABBCCDDEEFF00112233";
    let master = PrivateKey::generate_rsa(2048).unwrap();
    let cek = [5u8; 32];
    let key = Arc::new(EncryptionKeyInfo {
        database_id: 7,
        cek_id: 1,
        cek_version: 1,
        cek_md_version: 0x1122_3344_5566_7788,
        values: vec![EncryptionKeyValue {
            encrypted_key: encrypt_column_encryption_key(PATH, &cek, &master).unwrap(),
            key_store_name: String::from(CERTIFICATE_STORE),
            key_path: String::from(PATH),
            algorithm: String::from(RSA_OAEP),
        }],
    });
    let ssn_type = param_type_info(&SqlValue::String(String::new()));

    let stored = Arc::new(Mutex::new(Vec::<(Vec<u8>, String, i32)>::new()));
    let table = Arc::clone(&stored);
    let cell = CellKey::new(&cek).unwrap();
    let select_key = Arc::clone(&key);
    let select_type = ssn_type.clone();
    let mut mock = Mock::new(move |session, query| {
        assert!(session.column_encryption());
        if query.sql.starts_with("INSERT") {
            let ssn = &query.params.iter().find(|p| p.name == "@P1").unwrap();
            assert!(ssn.status.contains(ParamStatus::ENCRYPTED));
            let ParamValue::Encrypted { ciphertext, cipher } = &ssn.value else {
                return vec![Reply::error(33299, "the parameter is not encrypted")];
            };
            assert_eq!(cipher.encryption_type, EncryptionType::Deterministic);
            assert_eq!(
                (cipher.database_id, cipher.cek_id, cipher.cek_md_version),
                (7, 1, 0x1122_3344_5566_7788)
            );
            let ciphertext = ciphertext.clone().unwrap();
            let plaintext = denormalize(&cell.decrypt(&ciphertext).unwrap(), &cipher.base_type).unwrap();
            let SqlValue::String(plaintext) = plaintext else {
                panic!("{plaintext:?}");
            };
            let Some(SqlValue::Int(id)) = query.param("P2") else {
                panic!("plaintext parameter");
            };
            table.lock().unwrap().push((ciphertext, plaintext, *id));
            return vec![Reply::Count(1)];
        }
        let crypto = CryptoMetadata {
            ordinal: 0,
            user_type: 0,
            base_type: select_type.clone(),
            algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
            algorithm_name: None,
            encryption_type: EncryptionType::Deterministic,
            normalization_version: 1,
            key: None,
        };
        if query.sql.starts_with("SELECT @P1 =") {
            // An encrypted output parameter: its metadata names no key, the client knows it from
            // sp_describe_parameter_encryption.
            let Some(SqlValue::Int(id)) = query.param("P2") else {
                panic!("plaintext parameter");
            };
            let output = query.params.iter().find(|p| p.name == "@P1").unwrap();
            assert!(output.status.contains(ParamStatus::BY_REF | ParamStatus::ENCRYPTED));
            let ciphertext = table.lock().unwrap().iter().find(|row| row.2 == *id).unwrap().0.clone();
            return vec![Reply::Output(Box::new(ReturnValue {
                ordinal: 0,
                name: String::from("@P1"),
                status: ReturnValueStatus::OutputParameter,
                user_type: 0,
                flags: ColumnFlags::NULLABLE | ColumnFlags::ENCRYPTED,
                type_info: ciphertext_type(),
                crypto: Some(crypto),
                value: SqlValue::Binary(ciphertext),
            }))];
        }
        // SELECT id, ssn: the ssn column is encrypted.
        let mut ssn = ColumnMetadata::new("ssn", ciphertext_type());
        ssn.flags |= ColumnFlags::ENCRYPTED;
        ssn.crypto = Some(CryptoMetadata {
            ordinal: 0,
            user_type: 0,
            base_type: select_type.clone(),
            algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
            algorithm_name: None,
            encryption_type: EncryptionType::Deterministic,
            normalization_version: 1,
            key: Some(Arc::clone(&select_key)),
        });
        let columns = vec![ColumnMetadata::new("id", param_type_info(&SqlValue::Int(0))), ssn];
        let rows = table
            .lock()
            .unwrap()
            .iter()
            .map(|(ciphertext, _, id)| vec![SqlValue::Int(*id), SqlValue::Binary(ciphertext.clone())])
            .chain([vec![SqlValue::Int(0), SqlValue::Null]])
            .collect();
        vec![Reply::EncryptedRows {
            keys: vec![Arc::clone(&select_key)],
            columns,
            rows,
        }]
    });
    let describe_key = Arc::clone(&key);
    mock.procedure = Some(Box::new(move |_session, call| {
        assert_eq!(call.name, "sp_describe_parameter_encryption");
        let value = &describe_key.values[0];
        let keys = Reply::rows(
            &[
                "column_encryption_key_ordinal",
                "database_id",
                "column_encryption_key_id",
                "column_encryption_key_version",
                "column_encryption_key_metadata_version",
                "column_encryption_key_encrypted_value",
                "column_master_key_store_provider_name",
                "column_master_key_path",
                "column_encryption_key_encryption_algorithm_name",
            ],
            vec![vec![
                SqlValue::Int(1),
                SqlValue::Int(7),
                SqlValue::Int(1),
                SqlValue::Int(1),
                SqlValue::Binary(describe_key.cek_md_version.to_le_bytes().to_vec()),
                SqlValue::Binary(value.encrypted_key.clone()),
                SqlValue::String(value.key_store_name.clone()),
                SqlValue::String(value.key_path.clone()),
                SqlValue::String(value.algorithm.clone()),
            ]],
        );
        let params = Reply::rows(
            &[
                "parameter_ordinal",
                "parameter_name",
                "column_encryption_algorithm",
                "column_encryption_type",
                "column_encryption_key_ordinal",
                "column_encryption_normalization_rule_version",
            ],
            vec![
                vec![
                    SqlValue::Int(1),
                    SqlValue::String(String::from("@P1")),
                    SqlValue::TinyInt(2),
                    SqlValue::TinyInt(1),
                    SqlValue::Int(1),
                    SqlValue::TinyInt(1),
                ],
                vec![
                    SqlValue::Int(2),
                    SqlValue::String(String::from("@P2")),
                    SqlValue::TinyInt(0),
                    SqlValue::TinyInt(0),
                    SqlValue::Int(0),
                    SqlValue::TinyInt(0),
                ],
            ],
        );
        vec![keys, params]
    }));
    let server = start(mock);

    let with_key = |key: PrivateKey| {
        let mut config = config(&server, EncryptionMode::On);
        config.column_encryption = Some(ColumnEncryption::new().with_provider(Arc::new(
            RsaKeyStoreProvider::new(CERTIFICATE_STORE).with_key(PATH, key),
        )));
        config
    };
    let mut client = Client::connect(with_key(master.clone())).await.unwrap();
    for (id, ssn) in [(1, "123-45-6789"), (2, "987-65-4321")] {
        let count = client
            .execute("INSERT INTO people (ssn, id) VALUES (@P1, @P2)", &[&ssn, &id])
            .await
            .unwrap();
        assert_eq!(count.total(), 1);
    }
    // A prepared statement encrypts its parameters too, when it is prepared and when it runs again.
    let insert = client.prepare("INSERT INTO people (ssn, id) VALUES (@P1, @P2)");
    for (id, ssn) in [(3, "123-45-6789"), (4, "555-55-5555")] {
        let count = client.execute_prepared(&insert, &[&ssn, &id]).await.unwrap();
        assert_eq!(count.total(), 1);
    }
    assert!(client.is_prepared(&insert));
    stored.lock().unwrap().pop();
    {
        let rows = stored.lock().unwrap();
        assert_eq!(rows[0].1, "123-45-6789");
        assert_eq!(rows[0].0, rows[2].0, "deterministic encryption");
        assert_ne!(rows[0].0, rows[1].0);
        let normalized = normalize(&SqlValue::String(String::from("987-65-4321")), &ssn_type).unwrap();
        assert_eq!(CellKey::new(&cek).unwrap().decrypt(&rows[1].0).unwrap(), normalized);
    }

    // An encrypted output parameter is decrypted with the key sp_describe_parameter_encryption gave.
    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    call.params
        .push(RpcParam::new("", "SELECT @P1 = ssn FROM people WHERE id = @P2"));
    call.params.push(RpcParam::new("", "@P1 nvarchar(11) OUTPUT, @P2 int"));
    call.params.push(RpcParam::output(
        "@P1",
        ParamValue::Typed {
            type_info: ssn_type.clone(),
            value: SqlValue::Null,
        },
    ));
    call.params.push(RpcParam::new("@P2", 2));
    client.encrypt_parameters(&mut call).await.unwrap();
    let output = client.rpc(call).await.unwrap().into_procedure_output().await.unwrap();
    let ssn = output.output_param("P1").unwrap();
    assert_eq!(ssn.value, SqlValue::String(String::from("987-65-4321")));
    assert_eq!(ssn.type_info, ssn_type);

    let mut stream = client.query("SELECT id, ssn FROM people", &[]).await.unwrap();
    let mut rows = Vec::new();
    while let Some(row) = stream.next_row().await.unwrap() {
        assert_eq!(row.columns()[1].type_info, ssn_type, "the plaintext type");
        rows.push((row.get::<i32>(0).unwrap(), row.get::<Option<String>>(1).unwrap()));
    }
    assert_eq!(
        rows,
        [
            (1, Some(String::from("123-45-6789"))),
            (2, Some(String::from("987-65-4321"))),
            (3, Some(String::from("123-45-6789"))),
            (0, None),
        ]
    );
    drop(client);

    // Another column master key cannot decrypt the column encryption key.
    let mut client = Client::connect(with_key(PrivateKey::generate_rsa(2048).unwrap()))
        .await
        .unwrap();
    let error = client
        .query("SELECT id, ssn FROM people", &[])
        .await
        .unwrap()
        .next_row()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::ColumnEncryption(_)), "{error}");
}

/// MARS against the server's [MC-SMP] sessions: a large result read in part on one session while others run
/// (flow control), the shared session id and transaction, a request larger than the send window, concurrent
/// sessions, a cancelled request, and closing sessions; for each encryption mode.
#[tokio::test]
async fn mars_sessions() {
    let loads = Arc::new(Mutex::new(Vec::new()));
    let mut handler = Mock::new(|session, query| match query.sql.as_str() {
        "SPID" => vec![Reply::scalar("spid", i32::from(session.id()))],
        "TRANCOUNT" => vec![Reply::scalar("trancount", i32::from(session.transaction().is_some()))],
        "BIG" => vec![Reply::rows(
            &["n", "pad"],
            (0..20_000)
                .map(|n| vec![SqlValue::Int(n), SqlValue::String("x".repeat(100))])
                .collect(),
        )],
        "WAIT" => vec![Reply::Delay(Duration::from_secs(30)), Reply::scalar("late", 1)],
        sql if sql.starts_with("SELECT TOP 0 * FROM") => vec![Reply::typed_rows(
            vec![("n", param_type_info(&SqlValue::Int(0)))],
            Vec::new(),
        )],
        sql if sql.starts_with("INSERT BULK") => vec![Reply::Done],
        sql => match sql.strip_prefix("SELECT ").and_then(|n| n.parse::<i32>().ok()) {
            Some(n) => vec![Reply::scalar("", n)],
            None => vec![Reply::error(102, format!("Incorrect syntax near '{sql}'."))],
        },
    });
    handler.bulk = Some(Arc::clone(&loads));
    let server = start_with(handler, |config| config.acceptor.mars = true);

    for encryption in [EncryptionMode::On, EncryptionMode::Off, EncryptionMode::Strict] {
        let mut config = config(&server, encryption);
        config.mars = true;
        let mut first = Client::connect(config).await.unwrap();
        assert!(first.is_mars(), "{encryption:?}");
        let mut second = first.new_session().unwrap();
        let spid = scalar_i32(&mut first, "SPID").await;
        assert_eq!(scalar_i32(&mut second, "SPID").await, spid);

        // Part of a large result on the first session; the server holds the rest (the window is closed)
        // while the second session runs requests.
        let mut stream = first.query("BIG", &[]).await.unwrap();
        let mut rows = 0;
        while rows < 10 {
            if let ironsql_tokio::QueryItem::Row(_) = stream.try_next().await.unwrap().unwrap() {
                rows += 1;
            }
        }
        for n in 0..5 {
            assert_eq!(scalar_i32(&mut second, &format!("SELECT {n}")).await, n);
        }
        while let Some(item) = stream.try_next().await.unwrap() {
            if let ironsql_tokio::QueryItem::Row(_) = item {
                rows += 1;
            }
        }
        assert_eq!(rows, 20_000);

        // The transaction is the connection's.
        first.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
        assert!(second.in_transaction());
        assert_eq!(scalar_i32(&mut second, "TRANCOUNT").await, 1);
        first.rollback().await.unwrap();
        assert_eq!(scalar_i32(&mut second, "TRANCOUNT").await, 0);

        // A request larger than the send window.
        let mut bulk = second.bulk_insert("#mars").await.unwrap();
        for n in 0..20_000 {
            bulk.send(&[SqlValue::Int(n)]).await.unwrap();
        }
        assert_eq!(bulk.finalize().await.unwrap(), 20_000);
        assert_eq!(loads.lock().unwrap().pop().unwrap().rows.len(), 20_000);

        // Sessions on concurrent tasks.
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let mut session = first.new_session().unwrap();
                tokio::spawn(async move {
                    for j in 0..20 {
                        let n = i * 1000 + j;
                        assert_eq!(scalar_i32(&mut session, &format!("SELECT {n}")).await, n);
                    }
                    session.close().await.unwrap();
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }

        // Cancelling a request in one session leaves the others alone.
        second.set_command_timeout(Some(Duration::from_millis(300)));
        let error = second.query("WAIT", &[]).await.unwrap().into_row().await.unwrap_err();
        assert!(matches!(error, Error::Timeout), "{error}");
        second.set_command_timeout(None);
        assert_eq!(scalar_i32(&mut second, "SELECT 7").await, 7);
        assert_eq!(scalar_i32(&mut first, "SELECT 8").await, 8);

        // Closing a session keeps the connection; so does dropping the first one.
        second.close().await.unwrap();
        let mut third = first.new_session().unwrap();
        drop(first);
        assert_eq!(scalar_i32(&mut third, "SPID").await, spid);
    }
}

/// The server side of NTLM, alone (a token that starts with `NTLMSSP`) or in SPNEGO, on sspi-rs, for one
/// connection: records the users it authenticates.
struct NtlmAcceptor {
    context: Option<Context>,
    users: Arc<Mutex<Vec<String>>>,
}

enum Context {
    Ntlm(Box<(sspi::Ntlm, <sspi::Ntlm as sspi::SspiImpl>::CredentialsHandle)>),
    Negotiate(Box<(sspi::Negotiate, <sspi::Negotiate as sspi::SspiImpl>::CredentialsHandle)>),
}

/// The test user, with and without its domain: sspi-rs's SPNEGO server matches both exactly.
fn identities() -> Vec<sspi::AuthIdentity> {
    [None, Some("EXAMPLE")]
        .into_iter()
        .map(|domain| sspi::AuthIdentity {
            username: sspi::Username::new("alice", domain).unwrap(),
            password: String::from(PASSWORD).into(),
        })
        .collect()
}

fn inbound<S: sspi::Sspi>(context: &mut S, auth_data: &S::AuthenticationData) -> S::CredentialsHandle {
    context
        .acquire_credentials_handle()
        .with_credential_use(sspi::CredentialUse::Inbound)
        .with_auth_data(auth_data)
        .execute(context)
        .unwrap()
        .credentials_handle
}

/// One `AcceptSecurityContext` round: the status and the token to send.
fn accept<S>(
    context: &mut S,
    handle: &mut S::CredentialsHandle,
    token: &[u8],
) -> sspi::Result<(sspi::SecurityStatus, Vec<u8>)>
where
    S: sspi::Sspi + sspi::SspiImpl,
{
    let mut input = [sspi::SecurityBuffer::new(token.to_vec(), sspi::BufferType::Token)];
    let mut output = [sspi::SecurityBuffer::new(Vec::new(), sspi::BufferType::Token)];
    let builder = context
        .accept_security_context()
        .with_credentials_handle(handle)
        .with_context_requirements(sspi::ServerRequestFlags::ALLOCATE_MEMORY)
        .with_target_data_representation(sspi::DataRepresentation::Native)
        .with_input(&mut input)
        .with_output(&mut output);
    let mut status = context
        .accept_security_context_impl(builder)?
        .resolve_to_result()?
        .status;
    if matches!(
        status,
        sspi::SecurityStatus::CompleteAndContinue | sspi::SecurityStatus::CompleteNeeded
    ) {
        let completed = context.complete_auth_token(&mut output)?;
        status = if status == sspi::SecurityStatus::CompleteAndContinue {
            sspi::SecurityStatus::ContinueNeeded
        } else {
            completed
        };
    }
    Ok((status, core::mem::take(&mut output[0].buffer)))
}

impl NtlmAcceptor {
    fn new(users: Arc<Mutex<Vec<String>>>) -> Self {
        Self { context: None, users }
    }

    fn step(&mut self, token: &[u8]) -> sspi::Result<(sspi::SecurityStatus, Vec<u8>)> {
        use sspi::Sspi as _;

        let context = self.context.get_or_insert_with(|| {
            let ntlm_config = || sspi::ntlm::NtlmConfig::new(String::from("SQLTEST"));
            if token.starts_with(b"NTLMSSP\0") {
                let mut ntlm = sspi::Ntlm::with_config(ntlm_config());
                let handle = inbound(&mut ntlm, &identities().remove(0));
                Context::Ntlm(Box::new((ntlm, handle)))
            } else {
                let config = sspi::NegotiateConfig::new(
                    Box::new(ntlm_config()),
                    Some(String::from("ntlm,!kerberos")),
                    String::from("SQLTEST"),
                );
                let mut negotiate = sspi::Negotiate::new_server(config, identities()).unwrap();
                let handle = inbound(&mut negotiate, &sspi::Credentials::AuthIdentity(identities().remove(0)));
                Context::Negotiate(Box::new((negotiate, handle)))
            }
        });
        let (status, token) = match context {
            Context::Ntlm(ntlm) => {
                let (ntlm, handle) = &mut **ntlm;
                accept(ntlm, handle, token)?
            }
            Context::Negotiate(negotiate) => {
                let (negotiate, handle) = &mut **negotiate;
                accept(negotiate, handle, token)?
            }
        };
        if status == sspi::SecurityStatus::Ok {
            let names = match context {
                Context::Ntlm(ntlm) => ntlm.0.query_context_names()?,
                Context::Negotiate(negotiate) => negotiate.0.query_context_names()?,
            };
            self.users
                .lock()
                .unwrap()
                .push(names.username.account_name().to_owned());
        }
        Ok((status, token))
    }
}

impl Authenticator for NtlmAcceptor {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision {
        let LoginCredentials::Sspi(token) = &request.credentials else {
            return LoginDecision::Reject(message_with(18456, 14, "Login failed: Windows logins only."));
        };
        match self.step(token) {
            Ok((sspi::SecurityStatus::ContinueNeeded, token)) => LoginDecision::SspiContinue(token),
            Ok((sspi::SecurityStatus::Ok, _)) => LoginDecision::Accept,
            Ok((status, _)) => LoginDecision::Reject(message_with(18452, 14, format!("Login failed: {status:?}."))),
            Err(error) => LoginDecision::Reject(message_with(18452, 14, format!("Login failed: {error}."))),
        }
    }
}

/// Windows authentication (sspi-rs NTLM, and Negotiate, which picks NTLM) against the server's NTLM acceptor, in
/// each encryption mode; a wrong password is refused with 18452.
#[tokio::test]
async fn integrated_authentication() {
    let users = Arc::new(Mutex::new(Vec::new()));
    let mut handler = numbers();
    let seen = Arc::clone(&users);
    handler.authenticator = Some(Box::new(move || Box::new(NtlmAcceptor::new(Arc::clone(&seen)))));
    let server = start(handler);
    let sspi_config = |package: SspiPackage, username: &str, password: &str, encryption: EncryptionMode| {
        let mut config = config(&server, encryption);
        config.credentials = Credentials::Sspi(SspiCredentials {
            package,
            backend: SspiBackend::Portable,
            username: username.to_owned(),
            password: password.to_owned(),
            ..SspiCredentials::default()
        });
        config
    };

    for encryption in [EncryptionMode::On, EncryptionMode::Off, EncryptionMode::Strict] {
        for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
            for username in ["EXAMPLE\\alice", "alice"] {
                let config = sspi_config(package, username, PASSWORD, encryption);
                let mut client = Client::connect(config)
                    .await
                    .unwrap_or_else(|e| panic!("{package:?} {username} {encryption:?}: {e}"));
                assert_eq!(scalar_i32(&mut client, "SELECT 3").await, 3);
                client.close().await.unwrap();
            }
        }
    }
    assert!(users.lock().unwrap().iter().all(|user| user == "alice"), "{users:?}");
    assert_eq!(users.lock().unwrap().len(), 12);

    let error = Client::connect(sspi_config(
        SspiPackage::Ntlm,
        "EXAMPLE\\alice",
        "wrong",
        EncryptionMode::On,
    ))
    .await
    .unwrap_err();
    assert_eq!(error.code(), Some(18452), "{error}");
}

/// Accepts the first token of any Windows login: there is no password of the user who runs the tests to check.
#[cfg(windows)]
struct AnyWindowsUser;

#[cfg(windows)]
impl Authenticator for AnyWindowsUser {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision {
        assert!(matches!(request.credentials, LoginCredentials::Sspi(_)));
        LoginDecision::Accept
    }
}

/// Runs the thread as another user until it is dropped.
#[cfg(windows)]
struct Impersonated;

#[cfg(windows)]
#[expect(unsafe_code, reason = "impersonation")]
mod impersonation {
    use core::ptr;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ImpersonateAnonymousToken(thread: isize) -> i32;
        fn ImpersonateLoggedOnUser(token: isize) -> i32;
        fn LogonUserW(
            user: *const u16,
            domain: *const u16,
            password: *const u16,
            logon_type: u32,
            provider: u32,
            token: *mut isize,
        ) -> i32;
        fn OpenThreadToken(thread: isize, access: u32, as_self: i32, token: *mut isize) -> i32;
        fn GetTokenInformation(token: isize, class: i32, data: *mut u32, size: u32, len: *mut u32) -> i32;
        fn RevertToSelf() -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CloseHandle(handle: isize) -> i32;
    }

    const IMPERSONATION: u32 = 2;

    /// How far the thread may act as the user it impersonates.
    fn level() -> u32 {
        const CURRENT_THREAD: isize = -2;
        const TOKEN_QUERY: u32 = 8;
        const TOKEN_IMPERSONATION_LEVEL: i32 = 9;
        let (mut token, mut level, mut len) = (0, 0, 0);
        // SAFETY: the pseudo handle of this thread, and a valid pointer.
        let opened = unsafe { OpenThreadToken(CURRENT_THREAD, TOKEN_QUERY, 1, &mut token) };
        assert_ne!(opened, 0);
        // SAFETY: the level is 4 bytes, as large as the size says.
        let read = unsafe { GetTokenInformation(token, TOKEN_IMPERSONATION_LEVEL, &mut level, 4, &mut len) };
        assert_ne!(read, 0);
        // SAFETY: the token is open, and closed once.
        assert_ne!(unsafe { CloseHandle(token) }, 0);
        level
    }

    impl super::Impersonated {
        pub(super) fn anonymous() -> Self {
            const CURRENT_THREAD: isize = -2;
            // SAFETY: the pseudo handle of this thread.
            assert_ne!(unsafe { ImpersonateAnonymousToken(CURRENT_THREAD) }, 0);
            Self
        }

        /// The user who runs the tests, but `EXAMPLE\user` for servers, as with `runas /netonly`: Windows does not check
        /// the password. `None` when Windows only lets this process know who they are, not act as them: it takes the
        /// privilege of services and of elevated administrators.
        pub(super) fn for_network(user: &str, password: &str) -> Option<Self> {
            const NEW_CREDENTIALS: u32 = 9;
            const WINNT50: u32 = 3;
            let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
            let (user, domain, password) = (wide(user), wide("EXAMPLE"), wide(password));
            let mut token = 0;
            // SAFETY: the strings end with a NUL, and all pointers are valid for the call.
            let logged_on = unsafe {
                LogonUserW(
                    user.as_ptr(),
                    domain.as_ptr(),
                    password.as_ptr(),
                    NEW_CREDENTIALS,
                    WINNT50,
                    ptr::from_mut(&mut token),
                )
            };
            assert_ne!(logged_on, 0, "{}", std::io::Error::last_os_error());
            // SAFETY: the token is open.
            assert_ne!(unsafe { ImpersonateLoggedOnUser(token) }, 0);
            // SAFETY: it is closed once; the thread has its own.
            assert_ne!(unsafe { CloseHandle(token) }, 0);
            let impersonated = Self;
            (level() >= IMPERSONATION).then_some(impersonated)
        }
    }

    impl Drop for super::Impersonated {
        fn drop(&mut self) {
            // SAFETY: no arguments.
            assert_ne!(unsafe { RevertToSelf() }, 0);
        }
    }
}

/// A server of the Windows user `EXAMPLE\alice` alone, and how the current user logs in to it.
#[cfg(windows)]
async fn alice_only(mars: bool) -> (MemoryServer, Config) {
    let mut handler = Mock::new(|session, _| vec![Reply::scalar("spid", i32::from(session.id()))]);
    handler.authenticator = Some(Box::new(|| Box::new(NtlmAcceptor::new(Arc::default()))));
    let server = start(handler);
    let mut config = config(&server, EncryptionMode::On);
    config.credentials = Credentials::Sspi(SspiCredentials {
        package: SspiPackage::Ntlm,
        ..SspiCredentials::default()
    });
    config.connect_retry_count = 1;
    config.mars = mars;
    (server, config)
}

/// A connection is that of the user who opened it, also when it is made again after the thread stopped impersonating
/// them, or while it impersonates another.
#[cfg(windows)]
#[tokio::test]
async fn reconnects_as_the_user_who_connected() {
    let (server, config) = alice_only(false).await;
    // Whoever runs the tests has no account there.
    assert!(Client::connect(config.clone()).await.is_err());

    let mut client = {
        let Some(_alice) = Impersonated::for_network("alice", PASSWORD) else {
            // Skipped.
            return;
        };
        Client::connect(config).await.unwrap()
    };
    let first = scalar_i32(&mut client, "SPID").await;
    outage(&server).await;
    let second = scalar_i32(&mut client, "SPID").await;
    assert_ne!(second, first);
    outage(&server).await;
    let _bob = Impersonated::for_network("bob", "x");
    assert_ne!(scalar_i32(&mut client, "SPID").await, second);
    assert_eq!(client.reconnections(), 2);
}

/// A pool connects as the user who asked, not as the one the thread runs as once there is room.
#[cfg(windows)]
#[tokio::test]
async fn pool_connects_as_the_user_who_asked() {
    use core::task::{Context, Waker};

    let (_server, config) = alice_only(true).await;
    let options = PoolOptions {
        max_size: 1,
        ..PoolOptions::default()
    };
    let pool = Pool::new(config, options);
    let taken = {
        let Some(_alice) = Impersonated::for_network("alice", PASSWORD) else {
            // Skipped.
            return;
        };
        pool.get().await.unwrap()
    };
    let mut waiting = Box::pin(pool.get());
    {
        let _alice = Impersonated::for_network("alice", PASSWORD);
        let polled = waiting.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(polled.is_pending());
    }
    drop(taken);
    let mut client = waiting.await.unwrap();
    scalar_i32(&mut client, "SPID").await;
    drop(client);
    // The one at rest is not for whoever runs the tests.
    assert!(pool.get().await.is_err());
}

/// An application that impersonates its users: the connections of one do not go to another from the pool.
#[cfg(windows)]
#[tokio::test]
async fn connections_of_the_current_user_stay_theirs() {
    let mut handler = Mock::new(|session, _| vec![Reply::scalar("spid", i32::from(session.id()))]);
    handler.authenticator = Some(Box::new(|| Box::new(AnyWindowsUser)));
    let server = start(handler);
    let mut config = config(&server, EncryptionMode::On);
    config.credentials = Credentials::Sspi(SspiCredentials::default());
    config.connect_retry_count = 1;
    let pool = Pool::new(
        config,
        PoolOptions {
            max_size: 1,
            ..PoolOptions::default()
        },
    );

    let mut client = pool.get().await.unwrap();
    let spid = scalar_i32(&mut client, "SPID").await;
    drop(client);

    // The same user gets the same connection.
    let mut client = pool.get().await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SPID").await, spid);
    drop(client);

    // Another user does not, whether they can log in or not, and it makes room for theirs.
    {
        let _anonymous = Impersonated::anonymous();
        if let Ok(mut other) = pool.get().await {
            assert!(other.connection_info().belongs_to_current_user());
            assert_ne!(scalar_i32(&mut other, "SPID").await, spid);
        }
        assert!(pool.status().open <= 1);
    }
    let mut client = pool.get().await.unwrap();
    assert_ne!(scalar_i32(&mut client, "SPID").await, spid);
}

/// A table-valued parameter reaches the server whole: its type name and schema, column types and flags, rows with
/// NULLs; to `sp_executesql` and to a stored procedure.
#[tokio::test]
async fn table_valued_parameters() {
    use ironsql_tokio::pdu::types::DataType;
    use ironsql_tokio::{ParamValue, RpcParam, TableValuedParameter, TvpColumn, TypeInfo, TypeLength};

    fn summary(params: &[RpcParam]) -> Vec<Reply> {
        let Some(ParamValue::Table(tvp)) = params.iter().find(|p| p.name == "@list").map(|p| &p.value) else {
            return vec![Reply::error(206, "no table-valued parameter @list")];
        };
        let sum: i32 = tvp
            .rows
            .iter()
            .map(|row| match row[0] {
                SqlValue::Int(n) => n,
                _ => 0,
            })
            .sum();
        let nulls = tvp.rows.iter().filter(|row| row[1] == SqlValue::Null).count();
        let shape = format!(
            "{}.{} {} columns, nullable {:?}, order {}",
            tvp.schema,
            tvp.type_name,
            tvp.columns.len(),
            tvp.columns.iter().map(|c| c.nullable).collect::<Vec<_>>(),
            tvp.order.len()
        );
        vec![Reply::rows(
            &["sum", "nulls", "shape"],
            vec![vec![
                SqlValue::Int(sum),
                SqlValue::Int(i32::try_from(nulls).unwrap()),
                SqlValue::String(shape),
            ]],
        )]
    }

    let mut handler = Mock::new(|_, query| summary(&query.params));
    handler.procedure = Some(Box::new(|_, call| summary(&call.params)));
    let server = start(handler);
    let mut client = connect(&server).await;

    let mut tvp = TableValuedParameter::new(
        "IdList",
        vec![
            TvpColumn {
                type_info: TypeInfo::new(DataType::IntN, TypeLength::Byte(4)),
                nullable: false,
                default: false,
            },
            TvpColumn {
                type_info: TypeInfo {
                    collation: Some(Default::default()),
                    ..TypeInfo::new(DataType::NVarChar, TypeLength::UShort(40))
                },
                nullable: true,
                default: false,
            },
        ],
    );
    tvp.schema = String::from("dbo");
    tvp.rows = (1..=10)
        .map(|i| {
            let label = if i % 3 == 0 {
                SqlValue::Null
            } else {
                SqlValue::String(format!("#{i}"))
            };
            vec![SqlValue::Int(i), label]
        })
        .collect();
    let list = RpcParam {
        name: String::from("@list"),
        status: Default::default(),
        value: ParamValue::Table(tvp),
    };

    let mut statement = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    statement.params.push(RpcParam::new("", "SELECT SUM(id) FROM @list"));
    statement.params.push(RpcParam::new("", "@list dbo.IdList READONLY"));
    statement.params.push(list.clone());
    let mut procedure = RpcCall::new(RpcProc::Name("dbo.sum_ids".into()));
    procedure.params.push(list);

    for call in [statement, procedure] {
        let rows = client.rpc(call).await.unwrap().into_first_result().await.unwrap();
        assert_eq!(rows[0].get::<i32>(0).unwrap(), 55);
        assert_eq!(rows[0].get::<i32>(1).unwrap(), 3);
        assert_eq!(
            rows[0].get::<&str>(2).unwrap(),
            "dbo.IdList 2 columns, nullable [false, true], order 0"
        );
    }
}

/// The `json` and `vector` types (SQL Server 2025): columns of both types, and a vector parameter sent back as is.
#[tokio::test]
async fn json_and_vector_types() {
    use ironsql_tokio::Vector;
    use ironsql_tokio::pdu::types::VectorElementType;

    let server = start(Mock::new(|_, query| {
        let json = SqlValue::Json(String::from("{\"a\":1}"));
        let stored = SqlValue::Vector(Vector {
            element_type: VectorElementType::Float32,
            values: vec![1.0, 2.5, -3.0],
        });
        let param = query.param("@P1").cloned().unwrap_or(SqlValue::Null);
        vec![Reply::typed_rows(
            vec![
                ("doc", param_type_info(&json)),
                ("embedding", param_type_info(&stored)),
                ("echo", param_type_info(&param)),
            ],
            vec![vec![json, stored, param]],
        )]
    }));
    let mut client = connect(&server).await;
    let sent = Vector {
        element_type: VectorElementType::Float32,
        values: vec![0.25, 4.0],
    };
    let row = client
        .query("SELECT doc, embedding, @P1", &[&sent])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<&str>(0).unwrap(), "{\"a\":1}");
    assert_eq!(row.get::<Vector>(1).unwrap().values, vec![1.0, 2.5, -3.0]);
    assert_eq!(row.get::<Vector>(2).unwrap().values, vec![0.25, 4.0]);
}

/// The current database follows `USE` (alone, or before a query in the same batch); a connection string sets the
/// database, packet size and application name; the login acknowledgement and UTF-8 support are reported; and a
/// large result dropped after one row is read to its end before the next request.
#[tokio::test]
async fn database_connection_string_and_server_info() {
    let server = start(Mock::new(|session, query| {
        let sql = query.sql.as_str();
        let database_change = |new: &str| {
            Reply::EnvChange(EnvChange::Database {
                old: session.database().to_owned(),
                new: new.to_owned(),
            })
        };
        if let Some(name) = sql.strip_prefix("USE ") {
            let (name, rest) = name.split_once(';').unwrap_or((name, ""));
            let mut replies = vec![database_change(name), Reply::Done];
            if rest.trim() == "SELECT DB_NAME()" {
                replies.push(Reply::scalar("", name));
            }
            return replies;
        }
        match sql {
            "SELECT DB_NAME()" => vec![Reply::scalar("", session.database().to_owned())],
            "SELECT APP_NAME()" => vec![Reply::scalar("", session.login().app_name.clone())],
            "BIG" => vec![Reply::rows(
                &["name"],
                (0..10_000)
                    .map(|n| vec![SqlValue::String(format!("object {n}"))])
                    .collect(),
            )],
            "SELECT 42" => vec![Reply::scalar("", 42)],
            other => vec![Reply::error(102, format!("Incorrect syntax near '{other}'."))],
        }
    }));

    let mut client = Client::connect_str(&format!(
        "Server=tcp:{};Database=appdb;User Id=app;Password={PASSWORD};Encrypt=Optional;\
         TrustServerCertificate=true;Packet Size=8000;Application Name=cs-test",
        address(&server)
    ))
    .await
    .unwrap();
    assert_eq!(client.database(), Some("appdb"));
    let info = client.connection_info();
    assert_eq!(info.packet_size, 8000);
    assert_eq!(info.login_ack.major, 16);
    assert!(info.tds_version().is_7_4_or_later());
    assert!(info.utf8_enabled());
    let app: String = client
        .query("SELECT APP_NAME()", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(app, "cs-test");

    client.execute("USE tempdb", &[]).await.unwrap();
    assert_eq!(client.database(), Some("tempdb"));
    let mut stream = client.simple_query("USE master; SELECT DB_NAME()").await.unwrap();
    let mut name = None;
    while let Some(item) = stream.try_next().await.unwrap() {
        if let ironsql_tokio::QueryItem::Row(row) = item {
            name = Some(row.get::<String>(0).unwrap());
        }
    }
    assert_eq!(name.as_deref(), Some("master"));
    assert_eq!(client.database(), Some("master"));

    let mut stream = client.simple_query("BIG").await.unwrap();
    stream.next_row().await.unwrap().unwrap();
    drop(stream);
    assert_eq!(scalar_i32(&mut client, "SELECT 42").await, 42);
}

/// Bulk insert options, as the server receives them: the columns chosen (identity kept or skipped, computed never,
/// names in any case and order), the `INSERT BULK` hints, the rows; refused columns; a bulk load the server
/// rejects.
#[tokio::test]
async fn bulk_insert_options() {
    use ironsql_server::pdu::token::ColumnMetadata;
    use ironsql_tokio::{BulkOptions, SortOrder};

    let statements = Arc::new(Mutex::new(Vec::<String>::new()));
    let loads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&statements);
    let mut handler = Mock::new(move |_, query| {
        let sql = query.sql.as_str();
        if sql == "SELECT TOP 0 * FROM #opts" {
            let column = |name: &str, value: SqlValue, flags: ColumnFlags| {
                let mut type_info = param_type_info(&value);
                if let SqlValue::String(text) = &value {
                    // nvarchar(n): n UTF-16 code units.
                    type_info.length = ironsql_tokio::TypeLength::UShort(u16::try_from(text.len() * 2).unwrap());
                }
                let mut column = ColumnMetadata::new(name, type_info);
                column.flags = flags;
                column
            };
            return vec![Reply::Rows {
                columns: vec![
                    column("id", SqlValue::Int(0), ColumnFlags::IDENTITY),
                    column("a", SqlValue::String("x".repeat(10)), ColumnFlags::NULLABLE),
                    column("b", SqlValue::Int(0), ColumnFlags::empty()),
                    column("c", SqlValue::Int(0), ColumnFlags::NULLABLE),
                    column("d", SqlValue::Int(0), ColumnFlags::COMPUTED | ColumnFlags::NULLABLE),
                ],
                rows: Vec::new(),
            }];
        }
        if sql.starts_with("INSERT BULK") {
            seen.lock().unwrap().push(sql.to_owned());
            return vec![Reply::Done];
        }
        vec![Reply::scalar("", 1)]
    });
    handler.bulk = Some(Arc::clone(&loads));
    // The server enforces the CHECK constraint `b >= 0` when asked to.
    let last = Arc::clone(&statements);
    handler.bulk_reply = Some(Box::new(move |load| {
        let checked = last
            .lock()
            .unwrap()
            .last()
            .is_some_and(|sql| sql.contains("CHECK_CONSTRAINTS"));
        let negative = load
            .rows
            .iter()
            .any(|row| row.iter().any(|v| matches!(v, SqlValue::Int(n) if *n < 0)));
        (checked && negative).then(|| {
            vec![Reply::error(
                547,
                "The INSERT statement conflicted with the CHECK constraint \"CK_b\".",
            )]
        })
    }));
    let server = start(handler);
    let mut client = connect(&server).await;

    // Identity values kept, NULLs kept over defaults, hints.
    let options = BulkOptions {
        keep_identity: true,
        keep_nulls: true,
        table_lock: true,
        check_constraints: true,
        fire_triggers: true,
        order: vec![(String::from("id"), SortOrder::Ascending)],
        rows_per_batch: Some(2),
        kilobytes_per_batch: Some(64),
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#opts", &options).await.unwrap();
    assert_eq!(bulk.columns().len(), 4);
    bulk.send(&[SqlValue::Int(10), SqlValue::Null, SqlValue::Int(1), SqlValue::Int(7)])
        .await
        .unwrap();
    bulk.send(&[SqlValue::Int(20), SqlValue::from("x"), SqlValue::Int(2), SqlValue::Null])
        .await
        .unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 2);

    // A subset of columns in another order, named in another case.
    let options = BulkOptions {
        columns: Some(vec![String::from("B"), String::from("a")]),
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#opts", &options).await.unwrap();
    bulk.send(&[SqlValue::Int(3), SqlValue::Null]).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);

    // By default, identity and computed columns are skipped.
    let mut bulk = client.bulk_insert("#opts").await.unwrap();
    assert_eq!(bulk.columns().len(), 3);
    bulk.send(&[SqlValue::from("y"), SqlValue::Int(4), SqlValue::Int(5)])
        .await
        .unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);

    let statements = statements.lock().unwrap().clone();
    assert_eq!(statements.len(), 3, "{statements:?}");
    assert!(
        statements[0].starts_with("INSERT BULK #opts ([id] int, [a] nvarchar(10), [b] int, [c] int) WITH ("),
        "{}",
        statements[0]
    );
    for hint in [
        "KEEP_NULLS",
        "TABLOCK",
        "CHECK_CONSTRAINTS",
        "FIRE_TRIGGERS",
        "ROWS_PER_BATCH = 2",
        "KILOBYTES_PER_BATCH = 64",
        "ORDER([id] ASC)",
    ] {
        assert!(statements[0].contains(hint), "{hint} in {}", statements[0]);
    }
    assert_eq!(statements[1], "INSERT BULK #opts ([b] int, [a] nvarchar(10))");
    assert_eq!(statements[2], "INSERT BULK #opts ([a] nvarchar(10), [b] int, [c] int)");
    let all_loads = Arc::clone(&loads);
    let loads = loads.lock().unwrap().drain(..).collect::<Vec<_>>();
    let names = |load: &BulkLoad| load.columns.iter().map(|c| c.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&loads[0]), ["id", "a", "b", "c"]);
    assert_eq!(
        loads[0].rows,
        [
            vec![SqlValue::Int(10), SqlValue::Null, SqlValue::Int(1), SqlValue::Int(7)],
            vec![SqlValue::Int(20), SqlValue::from("x"), SqlValue::Int(2), SqlValue::Null],
        ]
    );
    assert_eq!(names(&loads[1]), ["b", "a"]);
    assert_eq!(loads[1].rows, [vec![SqlValue::Int(3), SqlValue::Null]]);
    assert_eq!(names(&loads[2]), ["a", "b", "c"]);

    // A row the server rejects fails the bulk insert; the connection goes on.
    let options = BulkOptions {
        columns: Some(vec![String::from("b")]),
        check_constraints: true,
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("#opts", &options).await.unwrap();
    bulk.send(&[SqlValue::Int(-1)]).await.unwrap();
    let error = bulk.finalize().await.unwrap_err();
    assert_eq!(error.code(), Some(547), "{error}");

    // Dropped after packets went out: the next request abandons it (IGNORE), the server loads nothing, and the
    // connection is not broken.
    let mut bulk = client.bulk_insert("#opts").await.unwrap();
    for n in 0..5_000 {
        bulk.send(&[SqlValue::from("dropped"), SqlValue::Int(n), SqlValue::Int(n)])
            .await
            .unwrap();
    }
    drop(bulk);
    assert!(!client.is_broken());
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
    assert!(all_loads.lock().unwrap().is_empty());

    // Dropped before any packet went out: the server waits for the data all the same (error 4022 for anything else).
    for rows in 0..2 {
        let mut bulk = client.bulk_insert("#opts").await.unwrap();
        for n in 0..rows {
            bulk.send(&[SqlValue::from("dropped"), SqlValue::Int(n), SqlValue::Int(n)])
                .await
                .unwrap();
        }
        drop(bulk);
        assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1, "{rows} rows");
    }
    assert!(all_loads.lock().unwrap().is_empty());

    // Unknown, computed and (without keep_identity) identity columns are refused before anything is sent.
    for column in ["missing", "d", "id"] {
        let options = BulkOptions {
            columns: Some(vec![String::from(column)]),
            ..BulkOptions::default()
        };
        assert!(
            matches!(client.bulk_insert_with("#opts", &options).await, Err(Error::Usage(_))),
            "{column}"
        );
    }
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
}

/// Like SQL Server, the server reads exactly one TDS packet per TLS record from the client: a packet split over two
/// records, or two packets in one record, ends the connection.
#[tokio::test]
async fn one_packet_per_tls_record() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // PRELOGIN with only the VERSION option.
    let prelogin: Vec<u8> = vec![
        0x12, 0x01, 0x00, 0x14, 0x00, 0x00, 0x01, 0x00, // header: PRELOGIN, end of message, 20 bytes
        0x00, 0x00, 0x06, 0x00, 0x06, 0xff, // VERSION at offset 6, 6 bytes; terminator
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let server = start(numbers());
    let options = ironsql_tls::TlsOptions {
        server_name: String::from("localhost"),
        trust_server_certificate: true,
        alpn_tds8: true,
        ..ironsql_tls::TlsOptions::default()
    };
    let mut answers = Vec::new();
    for records in [
        vec![prelogin.clone()],
        vec![prelogin[..8].to_vec(), prelogin[8..].to_vec()],
        vec![[prelogin.clone(), prelogin.clone()].concat()],
    ] {
        let tcp = net::connect(server.address().port()).unwrap();
        let mut tls = ironsql_tls::connect(tcp, &options, false).await.unwrap();
        // tokio-rustls makes one record of each write.
        for record in &records {
            tls.write_all(record).await.unwrap();
        }
        tls.flush().await.unwrap();
        let mut header = [0u8; 8];
        let read = tokio::time::timeout(Duration::from_secs(30), tls.read_exact(&mut header))
            .await
            .unwrap();
        answers.push(read.is_ok().then_some(header[0]));
    }
    assert_eq!(
        answers,
        [Some(0x04), None, None],
        "a whole packet is answered, the others end the connection"
    );
}

/// `Authentication=ActiveDirectory...` as SqlClient: the FEDAUTH workflow byte of the method, the provider gets
/// the server's authority and resource with the connection string's `User ID` and `Password`, and a token is
/// reused until it nears expiry.
#[tokio::test]
async fn entra_authentication_methods() {
    use std::time::SystemTime;

    use ironsql_server::pdu::login7::{FeatureExt, feature_id};
    use ironsql_tokio::{AccessToken, AuthenticationParameters, EntraAuthenticator, EntraTokenProvider};

    struct Provider {
        seen: Arc<Mutex<Vec<AuthenticationParameters>>>,
        lifetime: Duration,
    }
    impl EntraTokenProvider for Provider {
        fn acquire<'a>(
            &'a self,
            parameters: &'a AuthenticationParameters,
        ) -> core::pin::Pin<Box<dyn Future<Output = ironsql_tokio::Result<AccessToken>> + Send + 'a>> {
            Box::pin(async move {
                let mut seen = self.seen.lock().unwrap();
                seen.push(parameters.clone());
                Ok(AccessToken {
                    token: format!("eyJ.{}", seen.len()),
                    expires_on: SystemTime::now() + self.lifetime,
                })
            })
        }
    }

    let logins = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&logins);
    let server = start(numbers().login(move |request| {
        let workflow = request.login.features.iter().find_map(|feature| match feature {
            // Options (library 0x02, MSAL, shifted left once), then the workflow byte.
            FeatureExt::Unknown { id, data } if *id == feature_id::FED_AUTH && data.first() == Some(&0x04) => {
                data.get(1).copied()
            }
            _ => None,
        });
        match &request.credentials {
            LoginCredentials::AccessToken(token) => {
                log.lock().unwrap().push((workflow, token.clone()));
                LoginDecision::Accept
            }
            _ => LoginDecision::Reject(message_with(18456, 14, "token required")),
        }
    }));
    let connection_string = |authentication: &str| {
        format!(
            "Server={};Authentication={authentication};User ID=app-id;Password=app-secret;Encrypt=true;\
             TrustServerCertificate=true",
            address(&server)
        )
    };

    for (authentication, workflow) in [
        ("ActiveDirectoryServicePrincipal", 0x01),
        ("Active Directory Password", 0x01),
        ("ActiveDirectoryIntegrated", 0x02),
        ("ActiveDirectoryManagedIdentity", 0x03),
        ("ActiveDirectoryMSI", 0x03),
        ("ActiveDirectoryDefault", 0x03),
        ("ActiveDirectoryWorkloadIdentity", 0x03),
        ("ActiveDirectoryDeviceCodeFlow", 0x03),
        ("ActiveDirectoryInteractive", 0x03),
    ] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let authenticator = EntraAuthenticator::new(Provider {
            seen: Arc::clone(&seen),
            lifetime: Duration::from_secs(3600),
        });
        let config = Config::from_connection_string(&connection_string(authentication)).unwrap();
        for _ in 0..2 {
            let mut client = Client::connect_with_entra(config.clone(), &authenticator)
                .await
                .unwrap();
            assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{authentication}: the token is reused");
        let parameters = &seen[0];
        assert_eq!(
            parameters.authority, "https://login.example.com/tenant",
            "{authentication}"
        );
        assert_eq!(
            parameters.scope(),
            "https://database.example.com/.default",
            "{authentication}"
        );
        assert_eq!(parameters.user_id.as_deref(), Some("app-id"), "{authentication}");
        assert_eq!(parameters.password.as_deref(), Some("app-secret"), "{authentication}");
        let logins = core::mem::take(&mut *logins.lock().unwrap());
        assert_eq!(
            logins,
            [
                (Some(workflow), String::from("eyJ.1")),
                (Some(workflow), String::from("eyJ.1"))
            ],
            "{authentication}"
        );
    }

    // A token within the refresh margin of its expiry is acquired again.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let authenticator = EntraAuthenticator::new(Provider {
        seen: Arc::clone(&seen),
        lifetime: Duration::from_secs(300),
    });
    let config = Config::from_connection_string(&connection_string("ActiveDirectoryDefault")).unwrap();
    for _ in 0..2 {
        Client::connect_with_entra(config.clone(), &authenticator)
            .await
            .unwrap();
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert!(
        Config::from_connection_string("Server=x;Authentication=ActiveDirectoryPassword;Access Token=eyJ").is_err()
    );
}

/// A stand-in for an STS and the managed identity endpoints: answers every HTTP request with a token
/// (`eyJ.<n>`), with `expires_on` for App Service requests and `expires_in` otherwise, and keeps the requests.
/// Device authorization requests get a device code, whose first poll is `authorization_pending`; client id
/// `bad-app` gets `invalid_client`.
async fn mock_sts() -> (u16, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut listener = MemoryListener::bind();
    let port = listener.address().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    tokio::spawn(async move {
        let mut polls = 0;
        loop {
            let mut stream = listener.accept().await;
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            let request = loop {
                let n = stream.read(&mut buf).await.unwrap();
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .map_or(0, |len| len.parse().unwrap());
                    if body.len() >= len {
                        break text;
                    }
                }
            };
            let n = {
                let mut log = log.lock().unwrap();
                log.push(request.clone());
                log.len()
            };
            let (status, body) = if request.contains("/oauth2/v2.0/devicecode ") {
                (
                    "200 OK",
                    String::from(
                        r#"{"device_code":"dev-123","user_code":"ABCD-EFGH","verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":0,"message":"To sign in, enter ABCD-EFGH"}"#,
                    ),
                )
            } else if request.contains("grant-type%3Adevice_code") && polls == 0 {
                polls += 1;
                ("400 Bad Request", String::from(r#"{"error":"authorization_pending"}"#))
            } else if request.contains("client_id=bad-app") {
                (
                    "401 Unauthorized",
                    String::from(
                        r#"{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret."}"#,
                    ),
                )
            } else if request.contains("X-IDENTITY-HEADER") {
                (
                    "200 OK",
                    format!(
                        r#"{{"access_token":"eyJ.{n}","expires_on":"4102444800","resource":"x","token_type":"Bearer"}}"#
                    ),
                )
            } else {
                (
                    "200 OK",
                    format!(r#"{{"token_type":"Bearer","expires_in":3599,"access_token":"eyJ.{n}"}}"#),
                )
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    (port, requests)
}

/// The built-in flows of feature `entra-flows` against a mock STS, whose URL the test server gives in FEDAUTHINFO:
/// the request each method sends (checked against the Microsoft identity platform's documented shapes), and the
/// token reaching the server.
#[tokio::test]
async fn entra_builtin_flows() {
    use ironsql_tokio::{BuiltinTokenProvider, EntraAuthenticator, WorkloadIdentity};

    let (sts_port, requests) = mock_sts().await;
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&tokens);
    let handler = numbers().login(move |request| match &request.credentials {
        LoginCredentials::AccessToken(token) => {
            log.lock().unwrap().push(token.clone());
            LoginDecision::Accept
        }
        _ => LoginDecision::Reject(message_with(18456, 14, "token required")),
    });
    let server = start_with(handler, |config| {
        config.acceptor.fed_auth_info.sts_url = Some(format!("http://127.0.0.1:{sts_port}/contoso/"));
    });
    let token_file = std::env::temp_dir().join(format!("ironsql-federated-token-{}", std::process::id()));
    std::fs::write(&token_file, "eyJ.federated\n").unwrap();

    let mut imds = BuiltinTokenProvider::default();
    imds.imds_endpoint = format!("http://127.0.0.1:{sts_port}/metadata/identity/oauth2/token");
    let mut app_service = BuiltinTokenProvider::default();
    app_service.app_service = Some((
        format!("http://127.0.0.1:{sts_port}/msi/token"),
        String::from("header-secret"),
    ));
    let mut workload = BuiltinTokenProvider::default();
    workload.workload_identity = Some(WorkloadIdentity {
        tenant_id: String::from("fabrikam"),
        client_id: String::from("wl-client"),
        token_file: token_file.clone(),
        authority_host: None,
    });
    let mut environment = BuiltinTokenProvider::default();
    environment.environment_secret = Some((
        String::from("fabrikam"),
        String::from("env-client"),
        String::from("env secret"),
    ));
    let scope = "scope=https%3A%2F%2Fdatabase.example.com%2F.default";
    let resource = "resource=https%3A%2F%2Fdatabase.example.com%2F";

    let cases: Vec<(&str, &str, BuiltinTokenProvider, String, Vec<String>)> = vec![
        (
            "ActiveDirectoryServicePrincipal",
            "User ID=app-id;Password=s3cret&x",
            BuiltinTokenProvider::default(),
            String::from("POST /contoso/oauth2/v2.0/token HTTP/1.1\r\n"),
            vec![format!(
                "\r\n\r\ngrant_type=client_credentials&client_id=app-id&client_secret=s3cret%26x&{scope}"
            )],
        ),
        (
            "ActiveDirectoryPassword",
            "User ID=user@contoso.com;Password=pa ss",
            BuiltinTokenProvider::default(),
            String::from("POST /contoso/oauth2/v2.0/token HTTP/1.1\r\n"),
            vec![format!(
                "\r\n\r\ngrant_type=password&client_id=2fd908ad-0664-4344-b9be-cd3e8b574c38&\
                 username=user%40contoso.com&password=pa%20ss&{scope}"
            )],
        ),
        (
            "ActiveDirectoryManagedIdentity",
            "User ID=mi-client",
            imds.clone(),
            format!(
                "GET /metadata/identity/oauth2/token?api-version=2018-02-01&{resource}&client_id=mi-client HTTP/1.1\r\n"
            ),
            vec![String::from("\r\nMetadata: true\r\n")],
        ),
        (
            "ActiveDirectoryMSI",
            "",
            app_service,
            format!("GET /msi/token?api-version=2019-08-01&{resource} HTTP/1.1\r\n"),
            vec![String::from("\r\nX-IDENTITY-HEADER: header-secret\r\n")],
        ),
        (
            "ActiveDirectoryWorkloadIdentity",
            "",
            workload.clone(),
            String::from("POST /fabrikam/oauth2/v2.0/token HTTP/1.1\r\n"),
            vec![format!(
                "\r\n\r\ngrant_type=client_credentials&client_id=wl-client&\
                 client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&\
                 client_assertion=eyJ.federated&{scope}"
            )],
        ),
        (
            "ActiveDirectoryDefault",
            "",
            workload,
            String::from("POST /fabrikam/oauth2/v2.0/token HTTP/1.1\r\n"),
            vec![String::from("client_assertion=eyJ.federated")],
        ),
        (
            "ActiveDirectoryDefault",
            "",
            environment,
            String::from("POST /fabrikam/oauth2/v2.0/token HTTP/1.1\r\n"),
            vec![format!(
                "\r\n\r\ngrant_type=client_credentials&client_id=env-client&client_secret=env%20secret&{scope}"
            )],
        ),
        (
            "ActiveDirectoryDefault",
            "",
            imds,
            format!("GET /metadata/identity/oauth2/token?api-version=2018-02-01&{resource} HTTP/1.1\r\n"),
            vec![String::from("\r\nMetadata: true\r\n")],
        ),
    ];
    for (n, (authentication, extra, provider, request_line, contains)) in cases.into_iter().enumerate() {
        let config = Config::from_connection_string(&format!(
            "Server={};Authentication={authentication};{extra};Encrypt=true;TrustServerCertificate=true",
            address(&server)
        ))
        .unwrap();
        let authenticator = EntraAuthenticator::new(provider);
        let mut client = Client::connect_with_entra(config, &authenticator).await.unwrap();
        assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
        let request = requests.lock().unwrap()[n].clone();
        assert!(request.starts_with(&request_line), "{authentication}: {request}");
        for part in contains {
            assert!(request.contains(&part), "{authentication}: {part} in {request}");
        }
        assert_eq!(tokens.lock().unwrap()[n], format!("eyJ.{}", n + 1), "{authentication}");
    }
    std::fs::remove_file(&token_file).unwrap();

    // Device code: the callback gets the code, the first poll is pending, the second gets the token.
    let shown = Arc::new(Mutex::new(Vec::new()));
    let mut device = BuiltinTokenProvider::default();
    let seen = Arc::clone(&shown);
    device.device_code_callback = Some(Arc::new(move |code: &ironsql_tokio::DeviceCode| {
        seen.lock().unwrap().push(code.clone());
    }));
    let first = requests.lock().unwrap().len();
    let config = Config::from_connection_string(&format!(
        "Server={};Authentication=ActiveDirectoryDeviceCodeFlow;Encrypt=true;TrustServerCertificate=true",
        address(&server)
    ))
    .unwrap();
    let mut client = Client::connect_with_entra(config, &EntraAuthenticator::new(device))
        .await
        .unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
    let shown = shown.lock().unwrap().clone();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].user_code, "ABCD-EFGH");
    assert_eq!(shown[0].verification_uri, "https://microsoft.com/devicelogin");
    let device_requests = requests.lock().unwrap()[first..].to_vec();
    assert_eq!(device_requests.len(), 3);
    assert!(device_requests[0].starts_with("POST /contoso/oauth2/v2.0/devicecode HTTP/1.1\r\n"));
    assert!(device_requests[0].ends_with(&format!(
        "\r\n\r\nclient_id=2fd908ad-0664-4344-b9be-cd3e8b574c38&{scope}"
    )));
    for poll in &device_requests[1..] {
        assert!(
            poll.starts_with("POST /contoso/oauth2/v2.0/token HTTP/1.1\r\n"),
            "{poll}"
        );
        assert!(
            poll.ends_with(
                "\r\n\r\ngrant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&\
             client_id=2fd908ad-0664-4344-b9be-cd3e8b574c38&device_code=dev-123"
            ),
            "{poll}"
        );
    }
    assert_eq!(tokens.lock().unwrap().last().unwrap(), &format!("eyJ.{}", first + 3));

    // A certificate assertion: an RS256 JWT for the token endpoint, signed by the application's key.
    let key = PrivateKey::generate_rsa(2048).unwrap();
    let validity = (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    let certificate = CertificateBuilder::new()
        .validity(validity.0, validity.1)
        .self_signed(DirectoryName::new_common_name("ironsql test application"), &key)
        .signature_hash_type(SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256))
        .build()
        .unwrap()
        .to_der()
        .unwrap();
    let mut with_certificate = BuiltinTokenProvider::default();
    with_certificate.client_certificate = Some(ironsql_tokio::ClientCertificate {
        certificate: certificate.clone(),
        private_key: key.clone(),
    });
    let first = requests.lock().unwrap().len();
    let config = Config::from_connection_string(&format!(
        "Server={};Authentication=ActiveDirectoryServicePrincipal;User ID=cert-app;Encrypt=true;\
         TrustServerCertificate=true",
        address(&server)
    ))
    .unwrap();
    Client::connect_with_entra(config, &EntraAuthenticator::new(with_certificate))
        .await
        .unwrap();
    let request = requests.lock().unwrap()[first].clone();
    let body = request.split_once("\r\n\r\n").unwrap().1;
    let prefix = "grant_type=client_credentials&client_id=cert-app&\
                  client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&\
                  client_assertion=";
    assert!(body.starts_with(prefix), "{body}");
    let (assertion, rest) = body.strip_prefix(prefix).unwrap().split_once('&').unwrap();
    assert_eq!(rest, scope);
    let parts: Vec<&str> = assertion.split('.').collect();
    assert_eq!(parts.len(), 3);
    let decode = |part: &str| -> Vec<u8> {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut bits, mut acc, mut out) = (0u32, 0u32, Vec::new());
        for c in part.bytes() {
            acc = (acc << 6) | alphabet.iter().position(|&a| a == c).unwrap() as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    };
    SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256)
        .verify(
            &key.to_public_key().unwrap(),
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &decode(parts[2]),
        )
        .unwrap();
    let header = String::from_utf8(decode(parts[0])).unwrap();
    let thumbprint = decode_x5t(&header, &decode);
    assert_eq!(thumbprint, HashAlgorithm::SHA1.digest(&certificate), "{header}");
    assert!(header.contains(r#""alg":"RS256""#), "{header}");
    let claims = String::from_utf8(decode(parts[1])).unwrap();
    assert!(
        claims.contains(&format!(
            r#""aud":"http://127.0.0.1:{sts_port}/contoso/oauth2/v2.0/token""#
        )),
        "{claims}"
    );
    assert!(
        claims.contains(r#""iss":"cert-app""#) && claims.contains(r#""sub":"cert-app""#),
        "{claims}"
    );
    assert!(
        claims.contains(r#""jti":""#) && claims.contains(r#""exp":"#),
        "{claims}"
    );

    // The identity platform's error reaches the caller.
    let config = Config::from_connection_string(&format!(
        "Server={};Authentication=ActiveDirectoryServicePrincipal;User ID=bad-app;Password=x;Encrypt=true;\
         TrustServerCertificate=true",
        address(&server)
    ))
    .unwrap();
    let error = Client::connect_with_entra(config, &EntraAuthenticator::new(BuiltinTokenProvider::default()))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("HTTP 401: invalid_client: AADSTS7000215"),
        "{error}"
    );

    // Methods that need a person or the Windows identity are left to a provider.
    let config = Config::from_connection_string(&format!(
        "Server={};Authentication=ActiveDirectoryInteractive;Encrypt=true;TrustServerCertificate=true",
        address(&server)
    ))
    .unwrap();
    let authenticator = EntraAuthenticator::new(BuiltinTokenProvider::default());
    let error = Client::connect_with_entra(config, &authenticator).await.unwrap_err();
    assert!(error.to_string().contains("EntraTokenProvider"), "{error}");
}

/// The server names a token endpoint without TLS: no credentials are sent there. The address is one reserved for
/// documentation (TEST-NET-1, RFC 5737).
#[tokio::test]
async fn entra_secrets_are_not_sent_over_http() {
    use ironsql_tokio::{BuiltinTokenProvider, EntraAuthenticator};

    let server = start_with(numbers(), |config| {
        config.acceptor.fed_auth_info.sts_url = Some(String::from("http://192.0.2.1/contoso/"));
    });
    let mut device = BuiltinTokenProvider::default();
    device.device_code_callback = Some(Arc::new(|_: &ironsql_tokio::DeviceCode| {}));
    for method in ["Password", "ServicePrincipal", "DeviceCodeFlow"] {
        let config = Config::from_connection_string(&format!(
            "Server={};Authentication=ActiveDirectory{method};User ID=user;Password=hunter2;Encrypt=true;\
             TrustServerCertificate=true;Connect Timeout=5",
            address(&server)
        ))
        .unwrap();
        let error = Client::connect_with_entra(config, &EntraAuthenticator::new(device.clone()))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("does not use https") && !error.contains("hunter2"),
            "{method}: {error}"
        );
    }
}

/// `Connect Timeout=0` is no limit, for every way to log in.
#[tokio::test]
async fn connect_timeout_zero_is_no_limit() {
    let server = start(numbers());
    let config = Config::from_connection_string(&format!(
        "Server={};User Id=app;Password={PASSWORD};TrustServerCertificate=true;Connect Timeout=0",
        address(&server)
    ))
    .unwrap();
    assert!(config.connect_timeout.is_zero());
    let mut client = Client::connect(config.clone()).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
    // Recovered after an idle disconnection, too.
    server.drop_connections();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(scalar_i32(&mut client, "SELECT 1").await, 1);
    assert_eq!(client.reconnections(), 1);
    let stream = net::connect(server.address().port()).unwrap();
    Client::connect_over(stream, config.clone()).await.unwrap();
    ironsql_tokio::RawConnection::connect(config).await.unwrap();
}

/// The `x5t` of a JWT header, decoded.
fn decode_x5t(header: &str, decode: &dyn Fn(&str) -> Vec<u8>) -> Vec<u8> {
    let (_, rest) = header.split_once(r#""x5t":""#).unwrap();
    decode(rest.split_once('"').unwrap().0)
}

/// Answers any batch or query with the length of its text and parameters, and takes bulk loads.
fn lengths() -> Mock {
    let mut handler = Mock::new(|_, query| match query.sql.as_str() {
        "WAIT" => vec![Reply::Delay(Duration::from_secs(30)), Reply::Done],
        "GRANT 32767" => vec![
            Reply::EnvChange(EnvChange::PacketSize { old: 4096, new: 32_767 }),
            Reply::Done,
        ],
        sql if sql.starts_with("SELECT TOP 0 * FROM") => vec![Reply::typed_rows(
            vec![("text", param_type_info(&SqlValue::String("x".repeat(3000))))],
            Vec::new(),
        )],
        sql if sql.starts_with("INSERT BULK") => vec![Reply::Done],
        sql => {
            let param = match query.param("P1") {
                Some(SqlValue::String(text)) => text.len(),
                _ => 0,
            };
            vec![Reply::scalar("length", i32::try_from(sql.len() + param).unwrap())]
        }
    });
    handler.bulk = Some(Arc::default());
    handler
}

/// The server refuses a TLS record that does not hold exactly one packet, as SQL Server does: no request is split,
/// whatever its size, the packet size asked for, the encryption and MARS.
#[tokio::test]
async fn requests_fit_in_tls_records() {
    let server = start_with(lengths(), |config| config.acceptor.mars = true);
    for (encryption, mars, limit) in [
        (EncryptionMode::On, false, 16_383),
        (EncryptionMode::On, true, 16_368),
        (EncryptionMode::Strict, false, 16_383),
        (EncryptionMode::Strict, true, 16_368),
        (EncryptionMode::Off, false, 32_767),
        (EncryptionMode::Off, true, 32_767),
    ] {
        for requested in [4_096, 16_383, 16_384, 32_767] {
            let case = format!("{encryption:?} mars={mars} {requested}");
            let mut config = config(&server, encryption);
            config.mars = mars;
            config.packet_size = requested;
            let mut client = Client::connect(config).await.unwrap();
            let size = client.connection_info().packet_size;
            assert_eq!(size, requested.min(limit), "{case}");
            send_requests(&mut client, usize::try_from(size).unwrap(), &case).await;
            if mars {
                let mut session = client.new_session().unwrap();
                send_requests(&mut session, usize::try_from(size).unwrap(), &case).await;
            }
        }
    }
}

/// A server that grants more than fits in a TLS record: packets stay small enough.
#[tokio::test]
async fn packet_size_set_later_fits_in_tls_records() {
    let server = start(lengths());
    for encryption in [EncryptionMode::On, EncryptionMode::Strict] {
        let mut client = Client::connect(config(&server, encryption)).await.unwrap();
        client.execute("GRANT 32767", &[]).await.unwrap();
        send_requests(&mut client, 16_383, "granted later").await;
    }
}

/// Every kind of request, with messages around 2048 bytes, `packet_size` and the size of a TLS record.
async fn send_requests(client: &mut Client, packet_size: usize, case: &str) {
    for around in [2_048, packet_size, 16_384, 2 * packet_size] {
        for offset in 0..6 {
            // UTF-16 after 22 bytes of headers: the packets end just before and after the limit, header included or
            // not.
            let text = "x".repeat((around - 30) / 2 + offset);
            let length = i32::try_from(text.len()).unwrap();
            let row = client.simple_query(&text).await.unwrap().into_row().await;
            assert_eq!(row.unwrap().unwrap().get::<i32>(0).unwrap(), length, "batch, {case}");
            let row = client.query("SELECT @P1", &[&text]).await.unwrap().into_row().await;
            assert_eq!(
                row.unwrap().unwrap().get::<i32>(0).unwrap(),
                length + 10,
                "call, {case}"
            );
        }
    }

    let mut bulk = client.bulk_insert("#t").await.unwrap();
    for _ in 0..40 {
        bulk.send(&[SqlValue::String("x".repeat(2_500))]).await.unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 40, "bulk load, {case}");

    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.commit().await.unwrap();

    let stream = client.query("WAIT", &[]).await.unwrap();
    stream.cancel().await.unwrap();
    assert!(
        client.simple_query("after").await.unwrap().into_row().await.is_ok(),
        "attention, {case}"
    );
}

/// A recovery after routing asks the server the caller named again: after a failover, the one it routed to at first may
/// be gone, and another one has the database.
#[tokio::test]
async fn recovery_follows_a_new_route() {
    let numbered = |n: i32| {
        Mock::new(move |session, query| match query.sql.as_str() {
            "RECOVERED" => vec![Reply::scalar("recovered", session.recovered().is_some())],
            _ => vec![Reply::scalar("server", n)],
        })
    };
    let first = start(numbered(1));
    let second = start(numbered(2));
    let port = Arc::new(AtomicUsize::new(usize::from(first.address().port())));
    let target = Arc::clone(&port);
    let gateway = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port: u16::try_from(target.load(Ordering::Relaxed)).unwrap(),
            database: None,
        })
    }));

    let mut client = Client::connect(config(&gateway, EncryptionMode::On)).await.unwrap();
    assert_eq!(scalar_i32(&mut client, "SERVER").await, 1);

    port.store(usize::from(second.address().port()), Ordering::Relaxed);
    first.drop_connections();
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(scalar_i32(&mut client, "SERVER").await, 2);
    assert_eq!(client.reconnections(), 1);
    let row = client
        .query("RECOVERED", &[])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert!(row.get::<bool>(0).unwrap());
}

/// A server that takes over but does not recover sessions: the request does not run in a new session, without the database
/// and the settings of the old one.
#[tokio::test]
async fn fails_when_the_session_is_not_recovered() {
    let first = start(stateful());
    let second = start_with(stateful(), |config| config.acceptor.session_recovery = false);
    let port = Arc::new(AtomicUsize::new(usize::from(first.address().port())));
    let target = Arc::clone(&port);
    let gateway = start(numbers().login(move |_| {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port: u16::try_from(target.load(Ordering::Relaxed)).unwrap(),
            database: None,
        })
    }));

    let mut client = Client::connect(config(&gateway, EncryptionMode::On)).await.unwrap();
    client.execute("SET X 5", &[]).await.unwrap();
    port.store(usize::from(second.address().port()), Ordering::Relaxed);
    outage(&first).await;
    let error = client.query("STATE", &[]).await.map(drop).unwrap_err();
    assert!(matches!(error, Error::Protocol(_)), "{error:?}");
    assert!(client.is_broken());
    assert_eq!(client.reconnections(), 0);
}

/// Leads each instance of the named pipe `path` to the server.
#[cfg(windows)]
fn serve_pipe(server: &MemoryServer, path: String) {
    use tokio::net::windows::named_pipe::ServerOptions;

    let port = server.address().port();
    let mut pipe = ServerOptions::new().create(&path).unwrap();
    tokio::spawn(async move {
        while pipe.connect().await.is_ok() {
            let mut client = core::mem::replace(&mut pipe, ServerOptions::new().create(&path).unwrap());
            tokio::spawn(async move {
                let mut server = net::connect(port).unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
}

#[cfg(windows)]
#[tokio::test]
async fn named_pipes() {
    let server = start_with(numbers(), |config| config.acceptor.mars = true);
    let instance = format!("SELFTEST{}", std::process::id());
    serve_pipe(&server, format!(r"\\.\pipe\MSSQL${instance}\sql\query"));

    let machine = std::env::var("COMPUTERNAME").unwrap();
    for name in [
        format!(r"(local)\{instance}"),
        format!(r".\{}", instance.to_lowercase()),
        format!(r"{machine}\{instance}"),
        format!(r"lpc:.\{instance}"),
        format!(r"np:\\.\pipe\MSSQL${instance}\sql\query"),
    ] {
        for mode in [EncryptionMode::Off, EncryptionMode::On, EncryptionMode::Strict] {
            for mars in [false, true] {
                let mut config = config(&server, mode);
                config.set_server(&name).unwrap();
                config.mars = mars;
                config.packet_size = 32767;
                let mut client = Client::connect(config).await.unwrap();
                // A large request, then an interrupted one.
                let long = format!("SELECT {}7", "0".repeat(100_000));
                assert_eq!(scalar_i32(&mut client, &long).await, 7, "{name} {mode:?} {mars}");
                assert_eq!(scalar_i32(&mut client, "SELECT 8").await, 8);
                client.close().await.unwrap();
            }
        }
    }
}
