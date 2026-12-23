//! `ironsql-async` against `ironsql-server`, over Tokio streams seen through futures I/O, with TLS on the pure-Rust
//! `rustls-rustcrypto` provider (the one a browser build uses).

#![expect(clippy::unwrap_used, reason = "tests")]

use std::sync::{Arc, OnceLock};

use futures_util::io::AsyncWriteExt as _;
use ironsql_async::{
    Client, Config, ConnectOptions, Credentials, EncryptionMode, Error, IsolationLevel, NegotiatedEncryption, RpcCall,
    RpcParam, RpcProc, RustlsConnector, SqlValue, TlsConnector as _, TlsOptions,
};
use ironsql_server::pdu::token::{ColumnFlags, ColumnMetadata, RoutingInfo};
use ironsql_server::pdu::types::param_type_info;
use ironsql_server::{
    AcceptorConfig, BulkLoad, Handler, LoginDecision, LoginRequest, Procedure, Query, Reply, Server, ServerConfig,
    ServerEncryption, ServerTlsConfig, Session,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tokio::io::DuplexStream;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

#[path = "../../ironsql-proxy/tests/common/net.rs"]
mod net;

use net::{MemoryListener, MemoryServer};

#[derive(Clone)]
struct Echo;

/// What the bulk test's loads reached the server as (one test uses them).
static BULK_STATEMENTS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static BULK_LOADS: std::sync::Mutex<Vec<BulkLoad>> = std::sync::Mutex::new(Vec::new());

impl Handler for Echo {
    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        if let Some(value) = query.param("P1") {
            return vec![Reply::scalar("p1", value.clone())];
        }
        match query.sql.as_str() {
            "PRINT" => vec![Reply::info(0, "hello"), Reply::scalar("n", 1i32)],
            "FAIL" => vec![Reply::error(50000, "it failed")],
            "TRAN" => vec![Reply::scalar("transaction", i64::from(session.transaction().is_some()))],
            "SUBSCRIBED" => vec![Reply::scalar(
                "subscribed",
                i64::from(session.query_notification().is_some()),
            )],
            "SPID" => vec![Reply::scalar("spid", session.id().to_string())],
            "RESETS" => vec![Reply::scalar("resets", i64::from(session.resets()))],
            "CLOSE" => vec![Reply::Close],
            "SELECT TOP 0 * FROM people" => {
                let column = |name: &str, value: SqlValue, flags: ColumnFlags| {
                    let mut column = ColumnMetadata::new(name, param_type_info(&value));
                    column.flags = flags;
                    column
                };
                vec![Reply::Rows {
                    columns: vec![
                        column("id", SqlValue::Int(0), ColumnFlags::IDENTITY),
                        column("name", SqlValue::String(String::new()), ColumnFlags::NULLABLE),
                        column("age", SqlValue::Int(0), ColumnFlags::NULLABLE),
                    ],
                    rows: Vec::new(),
                }]
            }
            sql if sql.starts_with("INSERT BULK people ") => {
                BULK_STATEMENTS.lock().unwrap().push(sql.to_owned());
                vec![Reply::Done]
            }
            "BIG" => vec![Reply::rows(
                &["n", "pad"],
                (0..50_000i32)
                    .map(|n| vec![SqlValue::Int(n), SqlValue::String("x".repeat(50))])
                    .collect(),
            )],
            // Rows, then an error: the rows come first, the error at the end.
            "PARTIAL" => vec![
                Reply::rows(&["n"], vec![vec![SqlValue::Int(1)], vec![SqlValue::Int(2)]]),
                Reply::error(1205, "deadlock victim"),
            ],
            // A row, then a long wait the client cancels.
            "SLOW" => vec![
                Reply::scalar("first", 1i32),
                Reply::Delay(std::time::Duration::from_secs(60)),
                Reply::scalar("late", 2i32),
            ],
            // Rows after half a second.
            "LATE" => vec![
                Reply::Delay(std::time::Duration::from_millis(500)),
                Reply::scalar("late", 7i32),
            ],
            // A transaction begins after a large result: a dropped stream still sees it.
            "BIG THEN BEGIN" => vec![
                Reply::rows(&["n"], (0..20_000i32).map(|n| vec![SqlValue::Int(n)]).collect()),
                session.begin_transaction(),
                Reply::Done,
            ],
            sql => vec![Reply::scalar("sql", sql.to_owned())],
        }
    }

    async fn bulk_load(&self, _session: &mut Session, load: BulkLoad) -> Vec<Reply> {
        // A negative age breaks a constraint.
        if load
            .rows
            .iter()
            .any(|row| row.iter().any(|v| matches!(v, SqlValue::Int(n) if *n < 0)))
        {
            return vec![Reply::error(
                547,
                "The INSERT statement conflicted with the CHECK constraint \"CK_age\".",
            )];
        }
        let count = load.rows.len() as u64;
        BULK_LOADS.lock().unwrap().push(load);
        vec![Reply::Count(count)]
    }

    async fn procedure(&self, _session: &mut Session, call: Procedure) -> Vec<Reply> {
        vec![Reply::scalar("procedure", call.name)]
    }
}

/// A self-signed certificate for localhost and 127.0.0.1, as DER, with its server TLS configuration.
///
/// The same for every test.
fn tls() -> (Vec<u8>, ServerTlsConfig) {
    static TLS: OnceLock<(Vec<u8>, ServerTlsConfig)> = OnceLock::new();
    TLS.get_or_init(create_tls).clone()
}

fn create_tls() -> (Vec<u8>, ServerTlsConfig) {
    let validity = (UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap());
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let names = GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap())
        .with_name(GeneralName::new_ip_address(vec![127, 0, 0, 1]));
    let certificate = CertificateBuilder::new()
        .validity(validity.0, validity.1)
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .subject_alt_name(names)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    let der = certificate.to_der().unwrap();
    let config = ServerTlsConfig::new(vec![der.clone()], key.to_pkcs8().unwrap()).unwrap();
    (der, config)
}

fn server(encryption: ServerEncryption, tls: Option<ServerTlsConfig>) -> MemoryServer {
    let config = ServerConfig {
        acceptor: AcceptorConfig {
            encryption,
            fed_auth_info: ironsql_pdu::token::FedAuthInfo {
                sts_url: Some(String::from("https://login.example.com/tenant")),
                spn: Some(String::from("https://database.example.com/")),
            },
            ..AcceptorConfig::default()
        },
        tls,
        ..ServerConfig::default()
    };
    MemoryServer::start(config, Echo)
}

fn config(address: &str, encryption: EncryptionMode) -> Config {
    let mut config = Config::new();
    config.set_server(address).unwrap();
    config.credentials = Credentials::SqlServer {
        username: String::from("sa"),
        password: String::from("Passw0rd"),
    };
    config.encryption = encryption;
    config.trust_server_certificate = true;
    if encryption == EncryptionMode::Strict {
        // It ignores `trust_server_certificate`.
        config.server_certificate_sha256 = Some(ironsql_async::connector::certificate::sha256(&tls().0));
    }
    config
}

fn address(handle: &MemoryServer) -> String {
    format!("127.0.0.1,{}", handle.address().port())
}

fn rustls() -> RustlsConnector {
    RustlsConnector::new(Arc::new(rustls_rustcrypto::provider()))
}

async fn connect(handle: &MemoryServer, config: Config, tls: Option<&RustlsConnector>) -> Result<Client, Error> {
    let stream = net::connect(handle.address().port()).unwrap();
    let stream = stream.compat();
    let options = ConnectOptions {
        tls: tls.map(|tls| tls as &dyn ironsql_async::TlsConnector),
        ..ConnectOptions::default()
    };
    Client::connect(stream, config, options).await
}

async fn scalar(client: &mut Client, sql: &str) -> String {
    let row = client.simple_query(sql).await.unwrap().into_row().unwrap();
    row.get::<String>(0).unwrap()
}

/// Queries, parameters, procedures, messages, errors and transactions on one connection.
async fn exercise(client: &mut Client) {
    assert_eq!(scalar(client, "SELECT 1").await, "SELECT 1");

    let row = client.query("SELECT @P1", &[&42i32]).await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 42);

    let results = client
        .rpc(RpcCall::new(RpcProc::Name("dbo.my_proc".into())))
        .await
        .unwrap();
    let row = results.into_row().unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "dbo.my_proc");

    let results = client.simple_query("PRINT").await.unwrap();
    assert_eq!(results.messages.len(), 1);
    assert_eq!(results.messages[0].message, "hello");

    let error = client.simple_query("FAIL").await.unwrap_err();
    assert_eq!(error.code(), Some(50000));
    // The connection is still usable after a server error.
    assert_eq!(scalar(client, "after").await, "after");

    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    let row = client.simple_query("TRAN").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 1);
    client.commit().await.unwrap();
    assert_eq!(client.transaction_descriptor(), 0);
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.rollback().await.unwrap();
    assert_eq!(client.transaction_descriptor(), 0);
}

#[tokio::test]
async fn without_encryption() {
    let handle = server(ServerEncryption::NotSupported, None);
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::NotSupported), None)
        .await
        .unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::None);
    assert!(!client.is_encrypted());
    exercise(&mut client).await;
    client.close().await.unwrap();
}

/// Over a socket, as an application would: the other tests are in memory.
#[tokio::test]
async fn over_a_socket() {
    let config = ServerConfig {
        tls: Some(tls().1),
        ..ServerConfig::default()
    };
    let server = Server::bind("127.0.0.1:0", config, Echo)
        .await
        .unwrap()
        .spawn()
        .unwrap();
    let stream = tokio::net::TcpStream::connect(server.local_addr()).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let connector = rustls();
    let options = ConnectOptions {
        tls: Some(&connector),
        ..ConnectOptions::default()
    };
    let config = self::config(&server.server(), EncryptionMode::On);
    let mut client = Client::connect(stream.compat(), config, options).await.unwrap();
    exercise(&mut client).await;
    client.close().await.unwrap();
}

#[tokio::test]
async fn tds7_full_encryption_inside_prelogin() {
    let (_, tls) = tls();
    let handle = server(ServerEncryption::Off, Some(tls));
    let connector = rustls();
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::On), Some(&connector))
        .await
        .unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Full);
    assert!(client.is_encrypted());
    exercise(&mut client).await;
    client.close().await.unwrap();
}

#[tokio::test]
async fn tds7_login_only_encryption() {
    let (_, tls) = tls();
    let handle = server(ServerEncryption::Off, Some(tls));
    let connector = rustls();
    let mut client = connect(
        &handle,
        config(&address(&handle), EncryptionMode::Off),
        Some(&connector),
    )
    .await
    .unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::LoginOnly);
    assert!(!client.is_encrypted());
    exercise(&mut client).await;
    client.close().await.unwrap();
}

#[tokio::test]
async fn tds8_strict_with_a_trusted_certificate() {
    let (certificate, tls) = tls();
    let handle = server(ServerEncryption::Required, Some(tls));
    let connector = rustls().with_roots([certificate]);
    let mut config = config(
        &format!("localhost,{}", handle.address().port()),
        EncryptionMode::Strict,
    );
    config.trust_server_certificate = false;
    config.server_certificate_sha256 = None;
    let mut client = connect(&handle, config, Some(&connector)).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Strict);
    exercise(&mut client).await;
    client.close().await.unwrap();
}

#[tokio::test]
async fn untrusted_certificates_are_refused() {
    let (_, tls) = tls();
    let handle = server(ServerEncryption::Required, Some(tls));
    let (other, _) = create_tls();
    let connector = rustls().with_roots([other]);
    let mut config = config(
        &format!("localhost,{}", handle.address().port()),
        EncryptionMode::Strict,
    );
    config.server_certificate_sha256 = None;
    // Strict encryption validates it even so.
    for trust in [false, true] {
        config.trust_server_certificate = trust;
        connect(&handle, config.clone(), Some(&connector)).await.unwrap_err();
    }

    // No root at all: refused before the handshake.
    let error = connect(&handle, config, Some(&rustls())).await.unwrap_err();
    assert!(error.to_string().contains("no trusted root"), "{error}");
}

/// A pinned certificate needs no root, in TDS 7.x and 8.0; another pin is refused.
#[tokio::test]
async fn pinned_certificate() {
    use ironsql_async::connector::certificate::sha256;

    let (certificate, tls) = tls();
    let handle = server(ServerEncryption::Required, Some(tls));
    for mode in [EncryptionMode::On, EncryptionMode::Strict] {
        let mut config = config(&format!("localhost,{}", handle.address().port()), mode);
        config.trust_server_certificate = false;
        config.server_certificate_sha256 = Some(sha256(&certificate));
        let mut client = connect(&handle, config.clone(), Some(&rustls())).await.unwrap();
        assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
        assert_eq!(client.connection_info().server_certificate.as_ref(), Some(&certificate));

        config.server_certificate_sha256 = Some([0; 32]);
        connect(&handle, config, Some(&rustls())).await.unwrap_err();
    }
}

#[tokio::test]
async fn encryption_needs_a_tls_connector() {
    let (_, tls) = tls();
    let handle = server(ServerEncryption::Off, Some(tls));
    let error = connect(&handle, config(&address(&handle), EncryptionMode::On), None)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Usage(_)), "{error}");
}

/// A stand-in for Devolutions Gateway `/jet/fwd/tls`: it runs TLS to the server and hands the client the plaintext,
/// so the client, told `transport_is_tls`, sends TDS 8.0 without a TLS layer of its own.
#[tokio::test]
async fn strict_over_a_transport_that_already_is_tls() {
    let (certificate, tls) = tls();
    let handle = server(ServerEncryption::Required, Some(tls));
    let mut listener = MemoryListener::bind();
    let gateway_address = listener.address();
    let server_address = handle.address();

    let gateway = async move {
        let client_side = listener.accept().await;
        let upstream = net::connect(server_address.port()).unwrap().compat();
        let connector = rustls().with_roots([certificate]);
        let options = TlsOptions {
            server_name: String::from("localhost"),
            alpn_tds8: true,
            ..TlsOptions::default()
        };
        let framed = ironsql_async::PreloginFramed::new(Box::new(upstream) as ironsql_async::BoxStream, false);
        let tls = connector.connect(framed, &options).await.unwrap();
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

    let client = async move {
        let stream = net::connect(gateway_address.port()).unwrap().compat();
        let mut config = config(&format!("localhost,{}", server_address.port()), EncryptionMode::Strict);
        config.trust_server_certificate = false;
        config.server_certificate_sha256 = None; // The gateway checks the certificate.
        config.packet_size = 32_767;
        let options = ConnectOptions {
            transport_is_tls: true,
            ..ConnectOptions::default()
        };
        let mut client = Client::connect(stream, config, options).await.unwrap();
        assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Strict);
        // The transport's TLS records limit the packets.
        assert_eq!(client.connection_info().packet_size, 16_383);
        exercise(&mut client).await;
        client.close().await.unwrap();
    };

    futures_util::future::join(gateway, client).await;
}

#[tokio::test]
async fn sql_values_round_trip() {
    let handle = server(ServerEncryption::NotSupported, None);
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::NotSupported), None)
        .await
        .unwrap();
    let row = client
        .query("SELECT @P1", &[&"héllo"])
        .await
        .unwrap()
        .into_row()
        .unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "héllo");
}

/// Always Encrypted test server: `sp_describe_parameter_encryption` says `@P1` targets a deterministically encrypted
/// `nvarchar` column, and `SELECT @P1 = ...` returns `@P1` encrypted, as SQL Server does.
#[derive(Clone)]
struct Encrypted {
    key: Arc<ironsql_async::pdu::encryption::EncryptionKeyInfo>,
    cek: [u8; 32],
}

impl Handler for Encrypted {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        use ironsql_async::connector::column_encryption::CellKey;
        use ironsql_async::pdu::encryption::{
            AEAD_AES_256_CBC_HMAC_SHA256, CryptoMetadata, EncryptionType, ciphertext_type, normalize,
        };
        use ironsql_async::pdu::rpc::ParamStatus;
        use ironsql_async::pdu::token::{ColumnFlags, ReturnValue, ReturnValueStatus};
        use ironsql_async::pdu::types::param_type_info;

        let output = query.params.iter().find(|p| p.name == "@P1").unwrap();
        assert!(output.status.contains(ParamStatus::BY_REF | ParamStatus::ENCRYPTED));
        let base_type = param_type_info(&SqlValue::String(String::new()));
        let plaintext = normalize(&SqlValue::String(String::from("987-65-4321")), &base_type).unwrap();
        let ciphertext = CellKey::new(&self.cek)
            .unwrap()
            .encrypt(&plaintext, EncryptionType::Deterministic)
            .unwrap();
        vec![Reply::Output(Box::new(ReturnValue {
            ordinal: 0,
            name: String::from("@P1"),
            status: ReturnValueStatus::OutputParameter,
            user_type: 0,
            flags: ColumnFlags::NULLABLE | ColumnFlags::ENCRYPTED,
            type_info: ciphertext_type(),
            crypto: Some(CryptoMetadata {
                ordinal: 0,
                user_type: 0,
                base_type,
                algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
                algorithm_name: None,
                encryption_type: EncryptionType::Deterministic,
                normalization_version: 1,
                key: None,
            }),
            value: SqlValue::Binary(ciphertext),
        }))]
    }

    async fn procedure(&self, _session: &mut Session, call: Procedure) -> Vec<Reply> {
        assert_eq!(call.name, "sp_describe_parameter_encryption");
        let value = &self.key.values[0];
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
                SqlValue::Binary(self.key.cek_md_version.to_le_bytes().to_vec()),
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
            vec![vec![
                SqlValue::Int(1),
                SqlValue::String(String::from("@P1")),
                SqlValue::TinyInt(2),
                SqlValue::TinyInt(1),
                SqlValue::Int(1),
                SqlValue::TinyInt(1),
            ]],
        );
        vec![keys, params]
    }
}

#[tokio::test]
async fn encrypted_output_parameter() {
    use ironsql_async::connector::column_encryption::{
        CERTIFICATE_STORE, ColumnEncryption, RSA_OAEP, RsaKeyStoreProvider, encrypt_column_encryption_key,
    };
    use ironsql_async::pdu::encryption::{EncryptionKeyInfo, EncryptionKeyValue};
    use ironsql_async::pdu::rpc::ParamValue;
    use ironsql_async::pdu::types::TypeInfo;

    const PATH: &str = "CurrentUser/My/00112233445566778899AABBCCDDEEFF00112233";
    let master = PrivateKey::generate_rsa(2048).unwrap();
    let cek = [9u8; 32];
    let key = Arc::new(EncryptionKeyInfo {
        database_id: 7,
        cek_id: 1,
        cek_version: 1,
        cek_md_version: 42,
        values: vec![EncryptionKeyValue {
            encrypted_key: encrypt_column_encryption_key(PATH, &cek, &master).unwrap(),
            key_store_name: String::from(CERTIFICATE_STORE),
            key_path: String::from(PATH),
            algorithm: String::from(RSA_OAEP),
        }],
    });
    let handle = MemoryServer::start(ServerConfig::default(), Encrypted { key, cek });
    let mut config = config(&address(&handle), EncryptionMode::NotSupported);
    config.column_encryption = Some(ColumnEncryption::new().with_provider(Arc::new(
        RsaKeyStoreProvider::new(CERTIFICATE_STORE).with_key(PATH, master),
    )));
    let mut client = connect(&handle, config, None).await.unwrap();

    let ssn_type = TypeInfo::from_sql_type("nvarchar(11)").unwrap();
    let mut call = RpcCall::new(RpcProc::Id(ironsql_async::ProcId::SpExecuteSql));
    call.params
        .push(RpcParam::new("", "SELECT @P1 = ssn FROM people WHERE id = @P2"));
    call.params.push(RpcParam::new("", "@P1 nvarchar(11) OUTPUT, @P2 int"));
    call.params.push(RpcParam::output(
        "@P1",
        ParamValue::Typed {
            type_info: ssn_type,
            value: SqlValue::Null,
        },
    ));
    call.params.push(RpcParam::new("@P2", 2));
    client.encrypt_parameters(&mut call).await.unwrap();
    let results = client.rpc(call).await.unwrap();
    let ssn = results.output.iter().find(|p| p.name == "@P1").unwrap();
    assert_eq!(ssn.value, SqlValue::String(String::from("987-65-4321")));
    assert!(ssn.crypto.is_none());
}

/// A table with encrypted columns, for bulk inserts: `ssn` and `ratio` have the second key.
#[derive(Clone)]
struct EncryptedTable {
    keys: Vec<Arc<ironsql_async::pdu::encryption::EncryptionKeyInfo>>,
    statements: Arc<std::sync::Mutex<Vec<String>>>,
    loads: Arc<std::sync::Mutex<Vec<BulkLoad>>>,
}

impl Handler for EncryptedTable {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        use ironsql_async::pdu::encryption::{AEAD_AES_256_CBC_HMAC_SHA256, CryptoMetadata, EncryptionType};
        use ironsql_async::pdu::token::{ColumnFlags, ColumnMetadata};
        use ironsql_async::pdu::types::TypeInfo;

        self.statements.lock().unwrap().push(query.sql.clone());
        if !query.sql.contains("TOP 0") {
            return vec![Reply::Done];
        }
        let encrypted = |name: &str, ty: &str, ordinal: u16, encryption_type| {
            let mut column = ColumnMetadata::new(name, TypeInfo::from_sql_type("varbinary(81)").unwrap());
            column.flags |= ColumnFlags::ENCRYPTED;
            column.crypto = Some(CryptoMetadata {
                ordinal,
                user_type: 0,
                base_type: TypeInfo::from_sql_type(ty).unwrap(),
                algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
                algorithm_name: None,
                encryption_type,
                normalization_version: 1,
                key: None,
            });
            column
        };
        vec![Reply::EncryptedRows {
            keys: self.keys.clone(),
            columns: vec![
                ColumnMetadata::new("id", TypeInfo::from_sql_type("int").unwrap()),
                encrypted("other", "int", 0, EncryptionType::Randomized),
                encrypted("ssn", "varchar(5)", 1, EncryptionType::Deterministic),
                encrypted("ratio", "real", 1, EncryptionType::Randomized),
            ],
            rows: Vec::new(),
        }]
    }

    async fn bulk_load(&self, _session: &mut Session, load: BulkLoad) -> Vec<Reply> {
        let count = load.rows.len() as u64;
        self.loads.lock().unwrap().push(load);
        vec![Reply::Count(count)]
    }
}

/// Values of encrypted columns are encrypted; those that do not fit, which no server can check, and a key out of reach
/// are errors that name the column, the latter before anything is sent.
#[tokio::test]
async fn bulk_insert_into_encrypted_columns() {
    use ironsql_async::BulkOptions;
    use ironsql_async::connector::column_encryption::{
        CellKey, ColumnEncryption, RSA_OAEP, RsaKeyStoreProvider, encrypt_column_encryption_key,
    };
    use ironsql_async::pdu::encryption::{EncryptionKeyInfo, EncryptionKeyValue};

    const STORE: &str = "TEST_STORE";
    const PATH: &str = "key";
    let master = PrivateKey::generate_rsa(2048).unwrap();
    let cek = [9u8; 32];
    let key = |cek_id| {
        Arc::new(EncryptionKeyInfo {
            database_id: 7,
            cek_id,
            cek_version: 1,
            cek_md_version: 42,
            values: vec![EncryptionKeyValue {
                encrypted_key: encrypt_column_encryption_key(PATH, &cek, &master).unwrap(),
                key_store_name: String::from(STORE),
                key_path: String::from(PATH),
                algorithm: String::from(RSA_OAEP),
            }],
        })
    };
    let table = EncryptedTable {
        keys: vec![key(1), key(2)],
        statements: Arc::default(),
        loads: Arc::default(),
    };
    let handle = MemoryServer::start(ServerConfig::default(), table.clone());
    let config_with = |master| {
        let mut config = config(&address(&handle), EncryptionMode::NotSupported);
        config.column_encryption = Some(
            ColumnEncryption::new().with_provider(Arc::new(RsaKeyStoreProvider::new(STORE).with_key(PATH, master))),
        );
        config
    };
    let options = BulkOptions {
        columns: Some(["id", "ssn", "ratio"].map(String::from).to_vec()),
        ..BulkOptions::default()
    };

    // Without the key.
    let mut client = connect(&handle, config_with(PrivateKey::generate_rsa(2048).unwrap()), None)
        .await
        .unwrap();
    match client.bulk_insert_with("t", &options).await {
        Err(Error::ColumnEncryption(error)) => assert!(error.0.starts_with("column ssn: "), "{error}"),
        other => panic!("{other:?}"),
    }
    client.simple_query("next").await.unwrap();
    assert_eq!(
        *table.statements.lock().unwrap(),
        ["SELECT TOP 0 * FROM t", "next"],
        "no INSERT BULK"
    );

    let mut client = connect(&handle, config_with(master), None).await.unwrap();
    let mut bulk = client.bulk_insert_with("t", &options).await.unwrap();
    let row = |id, ssn: &str, ratio| [SqlValue::Int(id), SqlValue::from(ssn), SqlValue::Float(ratio)];
    bulk.send(&row(1, "abc", 1.5)).await.unwrap();
    for (row, name) in [(row(0, "abcdef", 1.5), "ssn"), (row(0, "abc", 1e300), "ratio")] {
        match bulk.send(&row).await {
            Err(Error::ColumnEncryption(error)) => assert!(error.0.contains(name), "{error}"),
            other => panic!("{other:?}"),
        }
    }
    bulk.send(&row(2, "abc", 1.5)).await.unwrap();
    bulk.send(&[SqlValue::Int(3), SqlValue::Null, SqlValue::Null])
        .await
        .unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 3);
    assert_eq!(
        table.statements.lock().unwrap().last().unwrap(),
        "INSERT BULK t ([id] int, [ssn] varbinary(81), [ratio] varbinary(81))"
    );

    let loads = table.loads.lock().unwrap();
    let [BulkLoad { columns, rows }] = loads.as_slice() else {
        panic!("{loads:?}")
    };
    for column in &columns[1..] {
        let crypto = column.crypto.as_ref().unwrap();
        let key = crypto.key.as_ref().unwrap();
        assert_eq!((crypto.ordinal, key.cek_id, key.values.len()), (0, 2, 0));
    }
    let cell = |row: usize, column: usize| match &rows[row][column] {
        SqlValue::Binary(cell) => cell.as_slice(),
        other => panic!("{other:?}"),
    };
    let cells = CellKey::new(&cek).unwrap();
    assert_eq!(cells.decrypt(cell(0, 1)).unwrap(), b"abc");
    assert_eq!(cells.decrypt(cell(0, 2)).unwrap(), 1.5f32.to_le_bytes());
    assert_eq!(cell(0, 1), cell(1, 1), "deterministic");
    assert_ne!(cell(0, 2), cell(1, 2), "randomized");
    assert_eq!(rows[2], [SqlValue::Int(3), SqlValue::Null, SqlValue::Null]);
}

/// A large result read as it arrives; a stream dropped half-read, whose session changes still count; rows before an
/// error; a cancelled request; and the connection goes on after each.
#[tokio::test]
async fn streaming_and_cancellation() {
    use ironsql_async::QueryItem;

    let handle = server(ServerEncryption::NotSupported, None);
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::NotSupported), None)
        .await
        .unwrap();

    let mut stream = client.simple_query_stream("BIG").await.unwrap();
    let mut rows = 0;
    let mut items = Vec::new();
    while let Some(item) = stream.next().await.unwrap() {
        match item {
            QueryItem::Row(row) => {
                assert_eq!(row.get::<i32>(0).unwrap(), rows);
                rows += 1;
            }
            other => items.push(format!("{other:?}").split(['(', ' ']).next().unwrap().to_owned()),
        }
    }
    assert_eq!(rows, 50_000);
    assert_eq!(items, ["Metadata", "Done"]);

    // Dropped after one row: the rest is read before the next request, transaction included.
    let mut stream = client.simple_query_stream("BIG THEN BEGIN").await.unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), 0);
    drop(stream);
    let row = client.simple_query("TRAN").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 1);
    assert_ne!(client.transaction_descriptor(), 0);
    client.rollback().await.unwrap();

    // The rows that came before an error, then the error.
    let mut stream = client.simple_query_stream("PARTIAL").await.unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), 1);
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), 2);
    let error = loop {
        match stream.next().await {
            Ok(Some(QueryItem::Row(row))) => panic!("{row:?}"),
            Ok(Some(_)) => {}
            Ok(None) => panic!("no error"),
            Err(error) => break error,
        }
    };
    assert!(
        matches!(&error, Error::Server(message) if message.number == 1205),
        "{error}"
    );
    assert!(matches!(client.simple_query("PARTIAL").await, Err(Error::Server(_))));

    // Cancelled while the server waits; the server stops at once.
    let started = std::time::Instant::now();
    let mut stream = client.query_stream("SLOW", &[]).await.unwrap();
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), 1);
    stream.cancel().await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(scalar(&mut client, "after").await, "after");

    // Detached and attached again, as JavaScript bindings do; a later request makes it stale.
    let stream = client.simple_query_stream("BIG").await.unwrap();
    let detached = stream.detach();
    let mut stream = detached.attach(&mut client).unwrap();
    assert!(matches!(stream.next().await.unwrap(), Some(QueryItem::Metadata(_))));
    assert_eq!(stream.next_row().await.unwrap().unwrap().get::<i32>(0).unwrap(), 0);
    let detached = stream.detach();
    assert_eq!(scalar(&mut client, "between").await, "between");
    assert!(matches!(detached.attach(&mut client), Err(Error::Usage(_))));

    // Cancelling a stream that already ended needs no attention.
    let mut stream = client.simple_query_stream("done").await.unwrap();
    while stream.next().await.unwrap().is_some() {}
    stream.cancel().await.unwrap();
    assert_eq!(scalar(&mut client, "again").await, "again");
    client.close().await.unwrap();
}

/// A forwarder in front of `server` that can hold back what goes through it, to choose when it arrives.
struct Link {
    address: std::net::SocketAddr,
    held: tokio::sync::watch::Sender<bool>,
}

impl Link {
    async fn new(server: std::net::SocketAddr) -> Self {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn pump(
            mut from: tokio::io::ReadHalf<DuplexStream>,
            mut to: tokio::io::WriteHalf<DuplexStream>,
            mut held: tokio::sync::watch::Receiver<bool>,
        ) {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let open = held.wait_for(|held| !*held).await.is_ok();
                if !open || to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = to.shutdown().await;
        }

        let mut listener = MemoryListener::bind();
        let address = listener.address();
        let (held, watch) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            loop {
                let client = listener.accept().await;
                let server = net::connect(server.port()).unwrap();
                let (client_read, client_write) = tokio::io::split(client);
                let (server_read, server_write) = tokio::io::split(server);
                // Requests always go through; `held` is for the responses.
                let (_, open) = tokio::sync::watch::channel(false);
                tokio::spawn(pump(client_read, server_write, open));
                tokio::spawn(pump(server_read, client_write, watch.clone()));
            }
        });
        Self { address, held }
    }

    /// Holds back what the server sends, or lets it go.
    fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }
}

/// A cancellation given up before its acknowledgement: the next request does not take it for its response.
#[tokio::test]
async fn abandoned_cancellation() {
    use std::time::Duration;

    let handle = server(ServerEncryption::NotSupported, None);
    let link = Link::new(handle.address()).await;
    let stream = net::connect(link.address.port()).unwrap().compat();
    let config = config(&address(&handle), EncryptionMode::NotSupported);
    let mut client = Client::connect(stream, config, ConnectOptions::default())
        .await
        .unwrap();

    link.hold(true);
    let stream = client.simple_query_stream("first").await.unwrap();
    // The server is done with the request when the attention comes: it acknowledges it in a message of its own.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), stream.cancel())
            .await
            .is_err()
    );
    link.hold(false);
    for sql in ["second", "third"] {
        let row = client.simple_query(sql).await.unwrap().into_row();
        assert_eq!(row.expect(sql).get::<String>(0).unwrap(), sql);
    }
}

/// A reset asked for before the rest of a dropped response was read ends the transaction that response began.
#[tokio::test]
async fn reset_after_a_dropped_response() {
    let handle = server(ServerEncryption::NotSupported, None);
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::NotSupported), None)
        .await
        .unwrap();
    let mut stream = client.simple_query_stream("BIG THEN BEGIN").await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    drop(stream);
    client.reset_connection();
    let row = client.simple_query("TRAN").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 0);
}

/// A request given up while it was being written leaves the connection out of step: nothing more is sent on it.
#[tokio::test]
async fn half_written_request_closes_the_connection() {
    let handle = server(ServerEncryption::NotSupported, None);
    // The login goes through; a request larger than the pipe does not, as nothing reads the rest.
    let (near, far) = tokio::io::duplex(64 * 1024);
    let backend = handle.address();
    let stop = Arc::new(tokio::sync::Notify::new());
    let stopped = Arc::clone(&stop);
    tokio::spawn(async move {
        let mut far = far;
        let mut server = net::connect(backend.port()).unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut far, &mut server) => {}
            () = stopped.notified() => {}
        }
        std::future::pending::<()>().await;
    });
    let config = config(&address(&handle), EncryptionMode::NotSupported);
    let mut client = Client::connect(near.compat(), config, ConnectOptions::default())
        .await
        .unwrap();
    stop.notify_one();

    let large = "x".repeat(1024 * 1024);
    let timeout = std::time::Duration::from_millis(500);
    assert!(
        tokio::time::timeout(timeout, client.simple_query(&large))
            .await
            .is_err()
    );
    assert!(client.is_broken());
    let next = tokio::time::timeout(timeout * 10, client.simple_query("SELECT 1")).await;
    assert!(matches!(next, Ok(Err(Error::Closed))), "{next:?}");
}

/// Bulk inserts: a load spanning many packets, options, a load the server rejects, and one dropped half sent,
/// which the next request abandons (IGNORE) before going on.
#[tokio::test]
async fn bulk_insert() {
    use ironsql_async::{BulkOptions, SortOrder};

    let handle = server(ServerEncryption::NotSupported, None);
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::NotSupported), None)
        .await
        .unwrap();

    let mut bulk = client.bulk_insert("people").await.unwrap();
    assert_eq!(bulk.columns().len(), 2);
    for n in 0..5_000 {
        let name = if n % 7 == 0 {
            SqlValue::Null
        } else {
            SqlValue::String(format!("person {n}"))
        };
        bulk.send(&[name, SqlValue::Int(n)]).await.unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 5_000);

    let options = BulkOptions {
        columns: Some(vec![String::from("age"), String::from("id")]),
        keep_identity: true,
        table_lock: true,
        order: vec![(String::from("id"), SortOrder::Ascending)],
        ..BulkOptions::default()
    };
    let mut bulk = client.bulk_insert_with("people", &options).await.unwrap();
    bulk.send(&[SqlValue::Int(30), SqlValue::Int(100)]).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);

    let statements = BULK_STATEMENTS.lock().unwrap().clone();
    assert_eq!(
        statements,
        [
            "INSERT BULK people ([name] nvarchar(4000), [age] int)",
            "INSERT BULK people ([age] int, [id] int) WITH (TABLOCK, ORDER([id] ASC))",
        ]
    );
    {
        let loads = BULK_LOADS.lock().unwrap();
        assert_eq!(loads[0].rows.len(), 5_000);
        assert_eq!(loads[0].rows[0], [SqlValue::Null, SqlValue::Int(0)]);
        assert_eq!(
            loads[0].rows[4_999],
            [SqlValue::from("person 4999"), SqlValue::Int(4_999)]
        );
        assert_eq!(loads[1].rows, [vec![SqlValue::Int(30), SqlValue::Int(100)]]);
    }

    // The server rejects the load; the connection goes on.
    let mut bulk = client.bulk_insert("people").await.unwrap();
    bulk.send(&[SqlValue::from("x"), SqlValue::Int(-1)]).await.unwrap();
    let error = bulk.finalize().await.unwrap_err();
    assert_eq!(error.code(), Some(547), "{error}");
    assert_eq!(scalar(&mut client, "after rejection").await, "after rejection");

    // Dropped after packets went out: the next request abandons the load, which the server never runs.
    let mut bulk = client.bulk_insert("people").await.unwrap();
    for n in 0..5_000 {
        bulk.send(&[SqlValue::from("dropped"), SqlValue::Int(n)]).await.unwrap();
    }
    drop(bulk);
    assert_eq!(scalar(&mut client, "after drop").await, "after drop");
    assert_eq!(BULK_LOADS.lock().unwrap().len(), 2);
    // Before any packet went out, the server waits for the data all the same (error 4022 for anything else).
    for rows in 0..2 {
        let mut bulk = client.bulk_insert("people").await.unwrap();
        for n in 0..rows {
            bulk.send(&[SqlValue::from("dropped"), SqlValue::Int(n)]).await.unwrap();
        }
        drop(bulk);
        assert_eq!(
            scalar(&mut client, "after an early drop").await,
            "after an early drop",
            "{rows} rows"
        );
    }
    assert_eq!(BULK_LOADS.lock().unwrap().len(), 2);

    // Columns that cannot be inserted are refused before anything is sent.
    let options = BulkOptions {
        columns: Some(vec![String::from("id")]),
        ..BulkOptions::default()
    };
    assert!(matches!(
        client.bulk_insert_with("people", &options).await,
        Err(Error::Usage(_))
    ));
    client.close().await.unwrap();

    // With column encryption, the columns of the rows have a table of keys, even without an encrypted column.
    let mut config = config(&address(&handle), EncryptionMode::NotSupported);
    config.column_encryption = Some(Default::default());
    let mut client = connect(&handle, config, None).await.unwrap();
    assert!(client.connection_info().column_encryption_version() > 0);
    let mut bulk = client.bulk_insert("people").await.unwrap();
    bulk.send(&[SqlValue::from("x"), SqlValue::Int(1)]).await.unwrap();
    assert_eq!(bulk.finalize().await.unwrap(), 1);
}

/// Prepared statements (prepared on first use, then run by handle, prepared again when parameter types change,
/// their handle kept when a stream is dropped) and savepoints.
#[tokio::test]
async fn prepared_statements_and_savepoints() {
    let handle = server(ServerEncryption::NotSupported, None);
    let mut client = connect(&handle, config(&address(&handle), EncryptionMode::NotSupported), None)
        .await
        .unwrap();
    let first = |results: ironsql_async::Results| results.into_row().unwrap().values()[0].clone();

    let statement = client.prepare("SELECT @P1");
    assert!(!client.is_prepared(&statement));
    let results = client.query_prepared(&statement, &[&5i32]).await.unwrap();
    assert_eq!(first(results), SqlValue::Int(5));
    assert!(client.is_prepared(&statement));
    let results = client.query_prepared(&statement, &[&6i32]).await.unwrap();
    assert_eq!(first(results), SqlValue::Int(6));

    // Other parameter types: prepared again.
    let results = client.query_prepared(&statement, &[&"text"]).await.unwrap();
    assert_eq!(first(results), SqlValue::from("text"));
    assert!(client.is_prepared(&statement));

    // A stream dropped after its first row: its handle, after the rows, is read before the next request.
    let other = client.prepare("SELECT @P1 + 1");
    let mut stream = client.query_prepared_stream(&other, &[&1i64]).await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    drop(stream);
    client.simple_query("next request").await.unwrap();
    assert!(client.is_prepared(&other));
    let mut stream = client.query_prepared_stream(&other, &[&2i64]).await.unwrap();
    assert_eq!(
        stream.next_row().await.unwrap().unwrap().values()[0],
        SqlValue::BigInt(2)
    );
    // The handle is not one of the caller's outputs.
    let results = client.query_prepared(&other, &[&3i64]).await.unwrap();
    assert!(results.output.is_empty());

    client.unprepare(&statement).await.unwrap();
    assert!(!client.is_prepared(&statement));
    let results = client.query_prepared(&statement, &[&7i32]).await.unwrap();
    assert_eq!(first(results), SqlValue::Int(7));

    // Savepoints keep the transaction.
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.save_transaction("sp1").await.unwrap();
    client.rollback_to("sp1").await.unwrap();
    assert_ne!(client.transaction_descriptor(), 0);
    client.commit().await.unwrap();
    assert_eq!(client.transaction_descriptor(), 0);
    client.close().await.unwrap();
}

/// Routes every login to `port` (and `database`, for Enhanced Routing).
#[derive(Clone)]
struct Router {
    port: u16,
    database: Option<String>,
}

impl Handler for Router {
    fn login(&self, _request: &LoginRequest) -> LoginDecision {
        LoginDecision::Route(RoutingInfo {
            host: String::from("127.0.0.1"),
            port: self.port,
            database: self.database.clone(),
        })
    }

    async fn query(&self, _session: &mut Session, _query: Query) -> Vec<Reply> {
        vec![Reply::error(50000, "routed servers answer nothing")]
    }
}

fn router(port: u16, database: Option<&str>) -> MemoryServer {
    let handler = Router {
        port,
        database: database.map(str::to_owned),
    };
    MemoryServer::start(ServerConfig::default(), handler)
}

/// A routing redirection is an error carrying the target with `connect`; `connect_following` opens a stream to
/// the target and logs in there, and gives up on a server that routes in circles.
#[tokio::test]
async fn routing() {
    let target = server(ServerEncryption::NotSupported, None);
    let gateway = router(target.address().port(), None);
    let config = || config(&address(&gateway), EncryptionMode::NotSupported);

    match connect(&gateway, config(), None).await {
        Err(Error::Routed(routing)) => assert_eq!(routing.port, target.address().port()),
        other => panic!("{other:?}"),
    }

    let mut opened = Vec::new();
    let mut client = Client::connect_following(config(), ConnectOptions::default(), |config: &Config| {
        opened.push(config.port.unwrap());
        let port = config.port.unwrap();
        async move { Ok(net::connect(port)?.compat()) }
    })
    .await
    .unwrap();
    assert_eq!(opened, [gateway.address().port(), target.address().port()]);
    assert_eq!(scalar(&mut client, "routed").await, "routed");
    client.close().await.unwrap();

    // Enhanced Routing also names the database.
    let to_sales = router(target.address().port(), Some("sales"));
    let mut seen = None;
    let client = Client::connect_following(config_for(&to_sales), ConnectOptions::default(), |config: &Config| {
        seen = config.database.clone();
        let port = config.port.unwrap();
        async move { Ok(net::connect(port)?.compat()) }
    })
    .await
    .unwrap();
    assert_eq!(seen.as_deref(), Some("sales"));
    client.close().await.unwrap();

    // A server routing to itself is given up on.
    let looping = router(0, None);
    let port = looping.address().port();
    let error = Client::connect_following(
        config_for(&looping),
        ConnectOptions::default(),
        |_: &Config| async move { Ok(net::connect(port)?.compat()) },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&error, Error::Protocol(reason) if reason.contains("redirections")),
        "{error}"
    );
}

fn config_for(handle: &MemoryServer) -> Config {
    config(&address(handle), EncryptionMode::NotSupported)
}

/// MARS: sessions on one connection, driven by whichever is polled. One waits on a slow query while another runs
/// twenty queries and reads a large result; they share the transaction; closing one leaves the others.
#[tokio::test]
async fn mars_sessions() {
    let server_config = ServerConfig {
        acceptor: AcceptorConfig {
            encryption: ServerEncryption::NotSupported,
            mars: true,
            ..AcceptorConfig::default()
        },
        tls: None,
        ..ServerConfig::default()
    };
    let handle = MemoryServer::start(server_config, Echo);
    let mut config = config(&address(&handle), EncryptionMode::NotSupported);
    config.mars = true;
    let mut first = connect(&handle, config, None).await.unwrap();
    assert!(first.is_mars());
    let mut second = first.new_session().unwrap();
    assert_eq!(scalar(&mut first, "first").await, "first");
    assert_eq!(scalar(&mut second, "second").await, "second");

    // The first session waits on the server while the second runs: nothing runs in the background, so the
    // second session's polls move the bytes of both.
    let mut slow = first.query_stream("SLOW", &[]).await.unwrap();
    let work = async {
        for n in 0..20 {
            let sql = format!("query {n}");
            assert_eq!(scalar(&mut second, &sql).await, sql);
        }
        let mut stream = second.simple_query_stream("BIG").await.unwrap();
        let mut rows = 0;
        while stream.next_row().await.unwrap().is_some() {
            rows += 1;
        }
        rows
    };
    // `SLOW` sends a row, then waits a minute.
    let slow_reader = async {
        let mut items = 0;
        while slow.next().await.unwrap().is_some() {
            items += 1;
        }
        items
    };
    let rows = tokio::select! {
        items = slow_reader => panic!("the slow query ended after {items} items"),
        rows = work => rows,
    };
    assert_eq!(rows, 50_000);
    slow.cancel().await.unwrap();
    assert_eq!(scalar(&mut first, "after cancel").await, "after cancel");

    // The sessions share the transaction.
    first.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    let row = second.simple_query("TRAN").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 1);
    assert_eq!(second.transaction_descriptor(), first.transaction_descriptor());
    second.rollback().await.unwrap();
    assert_eq!(first.transaction_descriptor(), 0);

    // Closing a session leaves the others; a third opens after.
    second.close().await.unwrap();
    assert_eq!(scalar(&mut first, "still here").await, "still here");
    let mut third = first.new_session().unwrap();
    assert_eq!(scalar(&mut third, "third").await, "third");
    drop(third);
    assert_eq!(scalar(&mut first, "after drop").await, "after drop");
    first.close().await.unwrap();

    // Without MARS, there are no other sessions.
    let plain = connect(&handle, config_for(&handle), None).await.unwrap();
    assert!(!plain.is_mars());
    assert!(matches!(plain.new_session(), Err(Error::Usage(_))));
}

/// Two tasks each drive a MARS session. The one that polled last gives up on its request and goes on to something
/// else, with its session open: the other still gets its response.
#[tokio::test]
async fn mars_session_outlives_an_abandoned_poll() {
    use std::time::Duration;

    let server_config = ServerConfig {
        acceptor: AcceptorConfig {
            encryption: ServerEncryption::NotSupported,
            mars: true,
            ..AcceptorConfig::default()
        },
        tls: None,
        ..ServerConfig::default()
    };
    let handle = MemoryServer::start(server_config, Echo);
    let mut config = config_for(&handle);
    config.mars = true;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(Box::pin(async {
            let mut first = connect(&handle, config, None).await.unwrap();
            let mut second = first.new_session().unwrap();
            let late = tokio::task::spawn_local(async move {
                let row = second.simple_query("LATE").await.unwrap().into_row().unwrap();
                row.get::<i32>(0).unwrap()
            });
            tokio::task::spawn_local(async move {
                let mut slow = first.query_stream("SLOW", &[]).await.unwrap();
                assert!(slow.next_row().await.unwrap().is_some());
                let next = tokio::time::timeout(Duration::from_millis(100), slow.next_row()).await;
                assert!(next.is_err(), "{next:?}");
                // The session stays open, and nothing polls it.
                core::future::pending::<()>().await;
                drop(first);
            });
            let late = tokio::time::timeout(Duration::from_secs(10), late).await;
            assert_eq!(late.expect("the second session was never woken").unwrap(), 7);
        }))
        .await;
}

/// A server that answers PRELOGIN without encryption, then answers LOGIN7 with a response that never ends: packets
/// without END_OF_MESSAGE, 16 MiB of them, then nothing. Returns its address.
fn endless_login_response() -> std::net::SocketAddr {
    use ironsql_server::pdu::packet::{PacketHeader, PacketStatus, PacketType, write_message};
    use ironsql_server::pdu::prelogin::{Encryption, PreLogin};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn read_message(tcp: &mut DuplexStream) {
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
    let stream = net::connect(address.port()).unwrap().compat();
    let config = config(&format!("127.0.0.1,{}", address.port()), EncryptionMode::NotSupported);
    // The client gives up once the response is larger than a login response can be.
    let connect = Client::connect(stream, config, ConnectOptions::default());
    let error = tokio::time::timeout(std::time::Duration::from_secs(20), connect)
        .await
        .expect("the client gives up before the timeout")
        .unwrap_err();
    assert!(matches!(error, Error::Protocol(_)), "{error:?}");
}

/// An application that impersonates its users: the connections of one do not go to another from the pool, and stay those of
/// the user who opened them.
#[cfg(windows)]
#[expect(unsafe_code, reason = "impersonation")]
#[tokio::test]
async fn connections_of_the_current_user_stay_theirs() {
    use ironsql_async::connector::SspiCredentials;
    use ironsql_async::{Pool, PoolOptions};

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ImpersonateAnonymousToken(thread: isize) -> i32;
        fn RevertToSelf() -> i32;
    }
    const CURRENT_THREAD: isize = -2;

    let handle = server(ServerEncryption::NotSupported, None);
    let (address, mut config) = (handle.address(), config_for(&handle));
    config.credentials = Credentials::Sspi(SspiCredentials::default());
    let options = PoolOptions {
        max_size: 1,
        ..PoolOptions::default()
    };
    let pool = Pool::new(options, move || {
        let config = config.clone();
        async move {
            let stream = net::connect(address.port()).map_err(Error::Io)?.compat();
            Client::connect(stream, config, ConnectOptions::default()).await
        }
    });
    let mut client = pool.get().await.unwrap();
    let spid = scalar(&mut client, "SPID").await;
    assert!(client.is_recoverable());
    drop(client);
    let mut client = pool.get().await.unwrap();
    assert_eq!(scalar(&mut client, "SPID").await, spid);

    // SAFETY: the pseudo handle of this thread, which runs the whole test.
    assert_ne!(unsafe { ImpersonateAnonymousToken(CURRENT_THREAD) }, 0);
    let recoverable = client.is_recoverable();
    drop(client);
    let other = match pool.get().await {
        Ok(mut other) => Some(scalar(&mut other, "SPID").await),
        // Windows may have no credentials for them.
        Err(_) => None,
    };
    // SAFETY: no arguments.
    assert_ne!(unsafe { RevertToSelf() }, 0);

    assert!(recoverable);
    assert_ne!(other.as_ref(), Some(&spid));
    let mut client = pool.get().await.unwrap();
    assert_ne!(scalar(&mut client, "SPID").await, spid);
}

/// A connection at rest has no locks: a transaction left open would keep them until the next user.
#[tokio::test]
async fn pool_keeps_no_open_transaction() {
    use ironsql_async::{Pool, PoolOptions};

    let handle = server(ServerEncryption::NotSupported, None);
    let (address, config) = (handle.address(), config_for(&handle));
    let pool = Pool::new(PoolOptions::default(), move || {
        let config = config.clone();
        async move {
            let stream = net::connect(address.port()).map_err(Error::Io)?.compat();
            Client::connect(stream, config, ConnectOptions::default()).await
        }
    });
    let mut client = pool.get().await.unwrap();
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    drop(client);
    assert_eq!(pool.status().open, 0);

    let mut client = pool.get().await.unwrap();
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.rollback().await.unwrap();
    drop(client);
    assert_eq!(pool.status().idle, 1);
}

/// The server closed connections while they rested in the pool: the next user gets another one, with MARS too, where the
/// end of another session may still arrive then.
#[tokio::test]
async fn pool_finds_out_what_the_server_closed() {
    use ironsql_async::{Pool, PoolOptions};

    for mars in [false, true] {
        let server_config = ServerConfig {
            acceptor: AcceptorConfig {
                encryption: ServerEncryption::NotSupported,
                mars,
                ..AcceptorConfig::default()
            },
            tls: None,
            ..ServerConfig::default()
        };
        let handle = MemoryServer::start(server_config, Echo);
        let (address, mut config) = (handle.address(), config_for(&handle));
        config.mars = mars;
        let pool = Pool::new(PoolOptions::default(), move || {
            let config = config.clone();
            async move {
                let stream = net::connect(address.port()).map_err(Error::Io)?.compat();
                Client::connect(stream, config, ConnectOptions::default()).await
            }
        });
        let mut client = pool.get().await.unwrap();
        let first = scalar(&mut client, "SPID").await;
        if mars {
            let mut other = client.new_session().unwrap();
            assert_eq!(scalar(&mut other, "other").await, "other");
        }
        drop(client);

        let mut client = pool.get().await.unwrap();
        assert_eq!(scalar(&mut client, "SPID").await, first);
        drop(client);

        handle.drop_connections();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut client = pool.get().await.unwrap();
        assert_ne!(scalar(&mut client, "SPID").await, first, "mars={mars}");
    }
}

/// Another MARS session of a connection outlives its place in the pool: whoever has it goes on, alone. The next user of
/// the pool would share the transaction and the temporary tables with them.
#[tokio::test]
async fn pool_keeps_no_connection_with_another_session() {
    use ironsql_async::{Pool, PoolOptions};

    let server_config = ServerConfig {
        acceptor: AcceptorConfig {
            encryption: ServerEncryption::NotSupported,
            mars: true,
            ..AcceptorConfig::default()
        },
        tls: None,
        ..ServerConfig::default()
    };
    let handle = MemoryServer::start(server_config, Echo);
    let (address, mut config) = (handle.address(), config_for(&handle));
    config.mars = true;
    let pool = Pool::new(PoolOptions::default(), move || {
        let config = config.clone();
        async move {
            let stream = net::connect(address.port()).map_err(Error::Io)?.compat();
            Client::connect(stream, config, ConnectOptions::default()).await
        }
    });
    let mut client = pool.get().await.unwrap();
    let mut other = client.new_session().unwrap();
    let first = scalar(&mut client, "SPID").await;
    assert_eq!(scalar(&mut other, "SPID").await, first);
    drop(client);
    assert_eq!(pool.status().open, 0);
    let mut client = pool.get().await.unwrap();
    assert_ne!(scalar(&mut client, "SPID").await, first);
    assert_eq!(scalar(&mut other, "SPID").await, first);
}

/// A caller that gives up while an idle connection is tested gives the connection's count back.
#[tokio::test]
async fn pool_get_cancelled_while_testing() {
    use futures_util::FutureExt as _;
    use ironsql_async::{Pool, PoolOptions};

    let handle = server(ServerEncryption::NotSupported, None);
    let (address, config) = (handle.address(), config_for(&handle));
    let options = PoolOptions {
        max_size: 2,
        test_on_checkout: true,
        ..PoolOptions::default()
    };
    let pool = Pool::new(options, move || {
        let config = config.clone();
        async move {
            let stream = net::connect(address.port()).unwrap().compat();
            Client::connect(stream, config, ConnectOptions::default()).await
        }
    });
    drop(pool.get().await.unwrap());
    assert_eq!((pool.status().open, pool.status().idle), (1, 1));

    // Dropped while the idle connection runs its test query: that connection is closed.
    assert!(pool.get().now_or_never().is_none());
    assert_eq!((pool.status().open, pool.status().idle), (0, 0));
}

/// The pool: connections reused and reset, callers beyond the limit served in turn (and leaving the queue when
/// they give up), an unread response cancelled before reuse, broken and expired connections closed.
#[tokio::test]
async fn pool() {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use futures_util::FutureExt as _;
    use ironsql_async::{Pool, PoolOptions, PoolStatus};

    let handle = server(ServerEncryption::NotSupported, None);
    let connects = Rc::new(Cell::new(0));
    let open = {
        let (address, config, connects) = (handle.address(), config_for(&handle), Rc::clone(&connects));
        move || {
            let config = config.clone();
            connects.set(connects.get() + 1);
            async move {
                let stream = net::connect(address.port()).unwrap().compat();
                Client::connect(stream, config, ConnectOptions::default()).await
            }
        }
    };
    let options = PoolOptions {
        max_size: 2,
        ..PoolOptions::default()
    };
    let pool = Pool::new(options.clone(), open.clone());
    let status = |open, idle, waiting| (open, idle, waiting);
    let counts = |status: PoolStatus| (status.open, status.idle, status.waiting);

    let first = pool.get().await.unwrap();
    let second = pool.get().await.unwrap();
    assert_eq!(counts(pool.status()), status(2, 0, 0));

    // A third caller waits; one that gives up leaves the queue.
    let mut third = std::pin::pin!(pool.get());
    assert!((&mut third).now_or_never().is_none());
    {
        let mut fourth = std::pin::pin!(pool.get());
        assert!((&mut fourth).now_or_never().is_none());
        assert_eq!(counts(pool.status()), status(2, 0, 2));
    }
    assert_eq!(counts(pool.status()), status(2, 0, 1));

    // The first connection comes back reset, as the server saw.
    drop(first);
    let mut third = third.await.unwrap();
    let row = third.simple_query("RESETS").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 1);
    assert_eq!(connects.get(), 2);

    // A subscription no request took is not the next user's.
    third.subscribe_next(ironsql_async::pdu::headers::QueryNotification {
        notify_id: String::from("mine"),
        ssb_deployment: String::from("service=Changes"),
        timeout: None,
    });
    drop(third);
    let mut third = pool.get().await.unwrap();
    let row = third.simple_query("SUBSCRIBED").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i64>(0).unwrap(), 0);
    assert_eq!(connects.get(), 2);

    // A response left unread is cancelled before the connection is handed out again.
    let mut stream = third.simple_query_stream("BIG").await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    drop(stream);
    drop(third);
    let mut again = pool.get().await.unwrap();
    assert_eq!(scalar(&mut again, "after").await, "after");
    assert_eq!(connects.get(), 2);

    // A connection the server closed is broken, and is not kept.
    assert!(again.simple_query("CLOSE").await.is_err());
    assert!(again.is_broken());
    drop(again);
    assert_eq!(counts(pool.status()), status(1, 0, 0));
    drop(second);
    assert_eq!(counts(pool.status()), status(1, 1, 0));

    // A discarded connection is closed; a detached one leaves the pool's count.
    pool.get().await.unwrap().discard();
    assert_eq!(counts(pool.status()), status(0, 0, 0));
    let detached = pool.get().await.unwrap().detach();
    assert_eq!(counts(pool.status()), status(0, 0, 0));
    drop(detached);

    // With a clock, idle connections expire.
    let now = Rc::new(Cell::new(Duration::ZERO));
    let clock = {
        let now = Rc::clone(&now);
        Rc::new(move || now.get())
    };
    let options = PoolOptions {
        idle_timeout: Some(Duration::from_secs(10)),
        ..options
    };
    let pool = Pool::with_clock(options, clock, open);
    let before = connects.get();
    drop(pool.get().await.unwrap());
    now.set(Duration::from_secs(5));
    drop(pool.get().await.unwrap());
    assert_eq!(connects.get(), before + 1);
    now.set(Duration::from_secs(16));
    let mut fresh = pool.get().await.unwrap();
    assert_eq!(connects.get(), before + 2);
    assert_eq!(scalar(&mut fresh, "fresh").await, "fresh");
    assert_eq!(counts(pool.status()), status(1, 0, 0));
}

/// Answers `USE <db>`, `SET X <n>` (session state 7), `UNSAFE` (unrecoverable state) and `STATE` (database,
/// state 7, whether the session was recovered).
#[derive(Clone)]
struct Stateful;

impl Handler for Stateful {
    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        use ironsql_server::pdu::token::EnvChange;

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
                &["db", "x", "recovered"],
                vec![vec![
                    SqlValue::from(session.database()),
                    SqlValue::Int(session.session_state(7).map_or(-1, |v| i32::from(v[0]))),
                    SqlValue::Bit(session.recovered().is_some()),
                ]],
            )],
            "SELECT @P1" => vec![Reply::scalar("", query.param("P1").cloned().unwrap_or(SqlValue::Null))],
            _ => vec![Reply::Done],
        }
    }
}

/// Session recovery: a connection the server closed while idle is seen without waiting, and replaced on a new
/// stream with its database and session state; one that failed in use, or holds unrecoverable state, is not.
#[tokio::test]
async fn recovers_the_session() {
    async fn state(client: &mut Client) -> (String, i32, bool) {
        let row = client.simple_query("STATE").await.unwrap().into_row().unwrap();
        (
            row.get("db").unwrap(),
            row.get("x").unwrap(),
            row.get("recovered").unwrap(),
        )
    }
    let server = MemoryServer::start(ServerConfig::default(), Stateful);
    let open = || async { net::connect(server.address().port()).unwrap().compat() };
    let mut client = connect(&server, config_for(&server), None).await.unwrap();
    client.simple_query("USE inventory").await.unwrap();
    client.simple_query("SET X 5").await.unwrap();
    assert_eq!(state(&mut client).await, (String::from("inventory"), 5, false));
    assert!(client.check_alive());
    assert!(client.is_recoverable());

    outage(&server, &mut client).await;
    assert!(!client.check_alive());
    assert!(client.is_recoverable());
    client.recover(open().await, ConnectOptions::default()).await.unwrap();
    assert_eq!(client.reconnections(), 1);
    assert_eq!(client.database(), Some("inventory"));
    assert_eq!(state(&mut client).await, (String::from("inventory"), 5, true));

    // Prepared statements are prepared again on the new connection.
    let row = client.query("SELECT @P1", &[&1i32]).await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 1);

    // A reset on the recovered connection goes back to the first login's session, not to what was recovered.
    client.reset_connection();
    assert_eq!(state(&mut client).await, (String::from("master"), -1, true));
    assert_eq!(client.database(), Some("master"));

    // A reset not sent yet when the connection dies: the recovered session is the initial one.
    client.reset_connection();
    outage(&server, &mut client).await;
    assert!(!client.check_alive());
    client.recover(open().await, ConnectOptions::default()).await.unwrap();
    assert_eq!(state(&mut client).await, (String::from("master"), -1, true));

    // A connection that failed in use is not recovered.
    server.drop_connections();
    while client.simple_query("STATE").await.is_ok() {}
    assert!(client.is_broken());
    assert!(!client.is_recoverable());
    assert!(matches!(
        client.recover(open().await, ConnectOptions::default()).await,
        Err(Error::Usage(_))
    ));

    // Nor is a session the server marked unrecoverable.
    let mut client = connect(&server, config_for(&server), None).await.unwrap();
    client.simple_query("UNSAFE").await.unwrap();
    assert!(!client.is_recoverable());
}

/// With a reconnector, a request that finds the connection closed while idle recovers the session first, with no
/// call from the caller; a failed attempt is retried up to `ConnectRetryCount` times.
#[tokio::test]
async fn a_server_that_does_not_recover_sessions() {
    let server = MemoryServer::start(ServerConfig::default(), Stateful);
    let other = ServerConfig {
        acceptor: AcceptorConfig {
            session_recovery: false,
            ..AcceptorConfig::default()
        },
        ..ServerConfig::default()
    };
    let other = MemoryServer::start(other, Stateful);
    let open = || net::connect(other.address().port()).unwrap().compat();
    for reset in [false, true] {
        let mut client = connect(&server, config_for(&server), None).await.unwrap();
        client.simple_query("USE inventory").await.unwrap();
        outage(&server, &mut client).await;
        assert!(!client.check_alive());
        if reset {
            // Nothing of the session was to be kept.
            client.reset_connection();
            client.recover(open(), ConnectOptions::default()).await.unwrap();
            assert_eq!(client.database(), Some("master"));
        } else {
            let result = client.recover(open(), ConnectOptions::default()).await;
            assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
            assert!(client.simple_query("STATE").await.is_err());
            assert_eq!(client.reconnections(), 0);
        }
    }
}

#[tokio::test]
async fn reconnects_before_a_request() {
    use std::cell::Cell;
    use std::rc::Rc;

    use ironsql_async::{BoxStream, LocalBoxFuture, Reconnector};

    struct Opener {
        addr: std::net::SocketAddr,
        /// Attempts to fail before one succeeds, and attempts made.
        failures: Rc<Cell<u32>>,
        attempts: Rc<Cell<u32>>,
    }
    impl Reconnector for Opener {
        fn open(&self) -> LocalBoxFuture<'_, std::io::Result<BoxStream>> {
            Box::pin(async move {
                self.attempts.set(self.attempts.get() + 1);
                if self.failures.get() > 0 {
                    self.failures.set(self.failures.get() - 1);
                    return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
                }
                let stream: BoxStream = Box::new(net::connect(self.addr.port())?.compat());
                Ok(stream)
            })
        }
        fn options(&self) -> ConnectOptions<'_> {
            ConnectOptions::default()
        }
    }
    async fn state(client: &mut Client) -> (String, i32, bool) {
        let row = client.simple_query("STATE").await.unwrap().into_row().unwrap();
        (
            row.get("db").unwrap(),
            row.get("x").unwrap(),
            row.get("recovered").unwrap(),
        )
    }
    let server = MemoryServer::start(ServerConfig::default(), Stateful);
    let mut config = config_for(&server);
    config.connect_retry_count = 2;
    let mut client = connect(&server, config, None).await.unwrap();
    let (failures, attempts) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    client.set_reconnector(Opener {
        addr: server.address(),
        failures: Rc::clone(&failures),
        attempts: Rc::clone(&attempts),
    });
    client.simple_query("USE inventory").await.unwrap();
    client.simple_query("SET X 5").await.unwrap();
    assert_eq!(state(&mut client).await, (String::from("inventory"), 5, false));
    assert_eq!(attempts.get(), 0, "a live connection is kept");

    outage(&server, &mut client).await;
    assert_eq!(state(&mut client).await, (String::from("inventory"), 5, true));
    assert_eq!((client.reconnections(), attempts.get()), (1, 1));

    // A statement prepared on the lost connection has nothing to release on the new one.
    let statement = client.prepare("SELECT @P1");
    client.query_prepared(&statement, &[&1i32]).await.unwrap();
    outage(&server, &mut client).await;
    client.unprepare(&statement).await.unwrap();
    assert!(!client.is_prepared(&statement));
    let (reconnections, before) = (client.reconnections(), attempts.get());

    // One failed attempt, then a second that works; prepared statements and transactions go through too.
    outage(&server, &mut client).await;
    failures.set(1);
    let row = client.query("SELECT @P1", &[&7i32]).await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<i32>(0).unwrap(), 7);
    assert_eq!(
        (client.reconnections(), attempts.get()),
        (reconnections + 1, before + 2)
    );
    outage(&server, &mut client).await;
    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.rollback().await.unwrap();
    assert_eq!(client.reconnections(), reconnections + 2);

    // Every attempt fails: the request gets the last error, and the connection stays closed.
    outage(&server, &mut client).await;
    failures.set(2);
    assert!(matches!(client.simple_query("STATE").await, Err(Error::Io(_))));
    assert_eq!(client.reconnections(), reconnections + 2);
}

/// The server drops its connections, and the client sees it: over a busy loopback interface, that may take a while.
async fn outage(server: &MemoryServer, client: &mut Client) {
    use std::time::Duration;

    server.drop_connections();
    tokio::time::timeout(Duration::from_secs(60), async {
        while client.check_alive() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

/// `Authentication=ActiveDirectory...` with a token source (a page's MSAL.js in a browser): it gets the
/// authority and resource the server named, and the login carries its token.
#[tokio::test]
async fn entra_login_with_a_token_source() {
    use std::sync::Mutex;

    use ironsql_async::{AuthenticationParameters, LocalBoxFuture, TokenSource};

    struct Source(Mutex<Vec<AuthenticationParameters>>);
    impl TokenSource for Source {
        fn token(&self, parameters: AuthenticationParameters) -> LocalBoxFuture<'_, ironsql_async::Result<String>> {
            self.0.lock().unwrap().push(parameters);
            Box::pin(async { Ok(String::from("eyJ.page")) })
        }
    }

    // `Encrypt=Optional` is raised to full encryption: the token would be sent in clear text.
    let handle = server(ServerEncryption::Off, Some(tls().1));
    let config = Config::from_connection_string(&format!(
        "Server={};Authentication=ActiveDirectoryInteractive;User ID=user@contoso.com;Encrypt=Optional;\
         TrustServerCertificate=true",
        address(&handle)
    ))
    .unwrap();
    let rustls = rustls();

    // Without a token source, the login stops with a usage error.
    let error = connect(&handle, config.clone(), Some(&rustls)).await.unwrap_err();
    assert!(error.to_string().contains("token source"), "{error}");

    let source = Source(Mutex::default());
    let stream = net::connect(handle.address().port()).unwrap().compat();
    let options = ConnectOptions {
        tls: Some(&rustls),
        token_source: Some(&source),
        ..ConnectOptions::default()
    };
    let mut client = Client::connect(stream, config, options).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Full);
    assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
    let seen = source.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].authority, "https://login.example.com/tenant");
    assert_eq!(seen[0].scope(), "https://database.example.com/.default");
    assert_eq!(seen[0].user_id.as_deref(), Some("user@contoso.com"));
}

/// Takes every request `requests_fit_in_tls_records` sends; the query answers with the length of its text.
struct Lengths;

impl Handler for Lengths {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        match query.sql.as_str() {
            "WAIT" => vec![
                Reply::scalar("first", 1i32),
                Reply::Delay(std::time::Duration::from_secs(60)),
            ],
            "GRANT 32767" => vec![
                Reply::EnvChange(ironsql_server::pdu::token::EnvChange::PacketSize { old: 4096, new: 32_767 }),
                Reply::Done,
            ],
            "SELECT TOP 0 * FROM t" => vec![Reply::typed_rows(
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
        }
    }

    async fn bulk_load(&self, _session: &mut Session, load: BulkLoad) -> Vec<Reply> {
        vec![Reply::Count(load.rows.len() as u64)]
    }
}

/// The server refuses a TLS record that does not hold exactly one packet, as SQL Server does: no request is split,
/// whatever its size, the packet size asked for, the encryption and MARS, nor when the server grants more later.
#[tokio::test]
async fn requests_fit_in_tls_records() {
    let server_config = ServerConfig {
        acceptor: AcceptorConfig {
            mars: true,
            ..AcceptorConfig::default()
        },
        tls: Some(tls().1),
        ..ServerConfig::default()
    };
    let handle = MemoryServer::start(server_config, Lengths);
    let rustls = rustls();
    for (encryption, mars, limit) in [
        (EncryptionMode::On, false, 16_383),
        (EncryptionMode::On, true, 16_368),
        (EncryptionMode::Strict, false, 16_383),
        (EncryptionMode::Strict, true, 16_368),
        (EncryptionMode::Off, false, 32_767),
    ] {
        for requested in [16_383, 16_384, 32_767] {
            let case = format!("{encryption:?} mars={mars} {requested}");
            let mut config = config(&address(&handle), encryption);
            config.mars = mars;
            config.packet_size = requested;
            let mut client = connect(&handle, config, Some(&rustls)).await.unwrap();
            let size = client.connection_info().packet_size;
            assert_eq!(size, requested.min(limit), "{case}");
            let size = usize::try_from(size).unwrap();
            send_requests(&mut client, size, &case).await;
            if mars {
                send_requests(&mut client.new_session().unwrap(), size, &case).await;
            }
            client.simple_query("GRANT 32767").await.unwrap();
            send_requests(&mut client, size, &case).await;
        }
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
            let row = client.simple_query(&text).await.unwrap().into_row().unwrap();
            assert_eq!(row.get::<i32>(0).unwrap(), length, "batch, {case}");
            let row = client.query("SELECT @P1", &[&text]).await.unwrap().into_row().unwrap();
            assert_eq!(row.get::<i32>(0).unwrap(), length + 10, "call, {case}");
        }
    }

    let mut bulk = client.bulk_insert("t").await.unwrap();
    for _ in 0..40 {
        bulk.send(&[SqlValue::String("x".repeat(2_500))]).await.unwrap();
    }
    assert_eq!(bulk.finalize().await.unwrap(), 40, "bulk load, {case}");

    client.begin_transaction(IsolationLevel::ReadCommitted).await.unwrap();
    client.commit().await.unwrap();

    let mut stream = client.simple_query_stream("WAIT").await.unwrap();
    assert!(stream.next_row().await.unwrap().is_some());
    stream.cancel().await.unwrap();
    assert!(client.simple_query("after").await.is_ok(), "attention, {case}");
}
