//! End to end: `ironsql-tokio` clients through the relay and the terminating proxy to `ironsql-server`.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::sync::{Arc, Mutex, OnceLock};

use ironsql_proxy::pdu::rpc::RpcProc;
use ironsql_proxy::pdu::sql_batch::SqlBatch;
use ironsql_proxy::pdu::token::ServerMessage;
use ironsql_proxy::{
    Content, Direction, ForwardAll, LoginCredentials, LoginDecision, Message, RelayOptions, TerminateConfig, Verdict,
};
use ironsql_server::{
    Handler, LoginRequest, Procedure, Query, Reply, Server, ServerConfig, ServerTlsConfig, Session, message_with,
};
use ironsql_tokio::{Client, Config, Credentials, EncryptionMode, NegotiatedEncryption, RpcCall};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tokio::io::DuplexStream;
use tokio::net::TcpListener;

#[path = "common/net.rs"]
mod net;

use net::{MemoryListener, MemoryServer};

/// The server's own login.
const SERVER_USER: &str = "sa";
const SERVER_PASSWORD: &str = "Server-Passw0rd";
/// The login clients use with the terminating proxy.
const PROXY_USER: &str = "alice";
const PROXY_PASSWORD: &str = "Proxy-Passw0rd";

/// What the server saw of the last login.
#[derive(Debug, Default, Clone)]
struct SeenLogin {
    username: String,
    app_name: String,
    database: String,
    packet_size: u32,
    read_only: bool,
}

impl SeenLogin {
    fn new(username: String, request: &LoginRequest) -> Self {
        Self {
            username,
            app_name: request.login.app_name.clone(),
            database: request.login.database.clone(),
            packet_size: request.login.packet_size,
            read_only: request
                .login
                .type_flags
                .contains(ironsql_proxy::pdu::login7::TypeFlags::READ_ONLY_INTENT),
        }
    }
}

/// Echoes the SQL text it receives, names the procedures it is called with, and records logins.
#[derive(Default, Clone)]
struct Echo {
    login: Arc<Mutex<Option<SeenLogin>>>,
}

impl Handler for Echo {
    fn login(&self, request: &LoginRequest) -> LoginDecision {
        if let LoginCredentials::AccessToken(token) = &request.credentials {
            *self.login.lock().unwrap() = Some(SeenLogin::new(format!("token:{token}"), request));
            return LoginDecision::Accept;
        }
        let LoginCredentials::SqlServer { username, password } = &request.credentials else {
            return LoginDecision::Reject(message_with(18456, 14, "Login failed."));
        };
        *self.login.lock().unwrap() = Some(SeenLogin::new(username.clone(), request));
        if username == SERVER_USER && password == SERVER_PASSWORD {
            LoginDecision::Accept
        } else {
            LoginDecision::Reject(message_with(18456, 14, format!("Login failed for user '{username}'.")))
        }
    }

    async fn query(&self, session: &mut Session, query: Query) -> Vec<Reply> {
        if query.sql == "RECOVERED" {
            return vec![Reply::scalar("recovered", session.recovered().is_some())];
        }
        if query.sql == "RESETS" {
            return vec![Reply::scalar("resets", session.resets().to_string())];
        }
        vec![Reply::scalar("sql", query.sql)]
    }

    async fn procedure(&self, _session: &mut Session, call: Procedure) -> Vec<Reply> {
        vec![Reply::scalar("procedure", call.name)]
    }
}

fn tls() -> ServerTlsConfig {
    tls_and_certificate().0
}

/// A self-signed `localhost` certificate and its DER, the same for every test.
fn tls_and_certificate() -> (ServerTlsConfig, Vec<u8>) {
    static TLS: OnceLock<(ServerTlsConfig, Vec<u8>)> = OnceLock::new();
    TLS.get_or_init(other_tls_and_certificate).clone()
}

/// Another certificate each time.
fn other_tls_and_certificate() -> (ServerTlsConfig, Vec<u8>) {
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
    (
        ServerTlsConfig::new(vec![der.clone()], key.to_pkcs8().unwrap()).unwrap(),
        der,
    )
}

fn server(handler: Echo) -> MemoryServer {
    server_with_tls(handler, tls())
}

fn server_with_tls(handler: Echo, tls: ServerTlsConfig) -> MemoryServer {
    let mut config = ServerConfig {
        tls: Some(tls),
        ..ServerConfig::default()
    };
    config.acceptor.fed_auth_info = ironsql_tokio::FedAuthInfo {
        sts_url: Some(String::from("https://login.example.com/tenant")),
        spn: Some(String::from("https://database.example.com/")),
    };
    MemoryServer::start(config, handler)
}

fn client_config(address: &str, encryption: EncryptionMode, username: &str, password: &str) -> Config {
    let mut config = Config::new();
    config.set_server(address).unwrap();
    config.credentials = Credentials::SqlServer {
        username: username.to_owned(),
        password: password.to_owned(),
    };
    config.encryption = encryption;
    config.trust_server_certificate = true;
    if encryption == EncryptionMode::Strict {
        // It ignores `trust_server_certificate`.
        config.server_certificate_sha256 =
            Some(ironsql_tokio::connector::certificate::sha256(&tls_and_certificate().1));
    }
    config.connect_retry_count = 0;
    config
}

/// What a filter saw: the kinds of content, in order.
type Log = Arc<Mutex<Vec<String>>>;

fn kind(direction: Direction, content: &Content) -> String {
    let name = match content {
        Content::PreLogin(_) => "prelogin",
        Content::Login(_) => "login",
        Content::SqlBatch(_) => "batch",
        Content::Rpc(_) => "rpc",
        Content::TransactionManager(_) => "tm",
        Content::Attention => "attention",
        Content::BulkLoad => "bulk",
        Content::Sspi => "sspi",
        Content::FedAuthToken => "fedauth",
        Content::Response => "response",
        Content::Other => "other",
    };
    match direction {
        Direction::ClientToServer => format!("> {name}"),
        Direction::ServerToClient => format!("< {name}"),
    }
}

/// The filter of the tests: logs what it sees, rewrites `SELECT 'old'`, renames `dbo.old_name`, denies `DROP`,
/// and renames the application at login.
fn test_filter(log: Log) -> impl FnMut(Direction, &Message, &Content) -> Verdict + Send + 'static {
    move |direction, message, content| {
        log.lock().unwrap().push(kind(direction, content));
        match content {
            Content::Login(login) => {
                let mut login = login.clone();
                login.app_name = String::from("rewritten by the proxy");
                Verdict::Rewrite(message.with_payload(&*login).unwrap())
            }
            Content::SqlBatch(batch) if batch.sql.contains("DROP") => Verdict::Deny(denied()),
            Content::SqlBatch(batch) if batch.sql == "SELECT 'old'" => Verdict::Rewrite(
                message
                    .with_payload(&SqlBatch {
                        headers: batch.headers.clone(),
                        sql: "SELECT 'new'".into(),
                    })
                    .unwrap(),
            ),
            Content::Rpc(request) => {
                let mut request = request.clone();
                for call in &mut request.calls {
                    if call.proc == RpcProc::Name("dbo.old_name".into()) {
                        call.proc = RpcProc::Name("dbo.new_name".into());
                    }
                }
                Verdict::Rewrite(message.with_payload(&request).unwrap())
            }
            _ => Verdict::Forward,
        }
    }
}

fn denied() -> ServerMessage {
    ServerMessage {
        number: 50001,
        state: 1,
        class: 16,
        message: String::from("Statement denied by the proxy."),
        server: String::from("proxy"),
        procedure: String::new(),
        line: 1,
    }
}

/// A relay in front of `upstream`, serving each connection with the test filter; returns its address and log.
fn relay_proxy(upstream: std::net::SocketAddr, options: RelayOptions) -> (String, Log) {
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    let log = Log::default();
    let shared = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let filter = test_filter(Arc::clone(&shared));
            let options = options.clone();
            tokio::spawn(async move {
                if let Err(error) =
                    ironsql_proxy::relay_streams(client, net::connect(upstream.port()).unwrap(), options, filter).await
                {
                    tracing::debug!(%error, "relay ended");
                }
            });
        }
    });
    (format!("127.0.0.1,{}", address.port()), log)
}

/// As [`Client::connect`], in memory.
async fn connect(config: Config) -> ironsql_tokio::Result<Client> {
    Client::connect_over(net::connect(config.port.unwrap())?, config).await
}

/// As [`ironsql_proxy::terminate`], in memory.
async fn terminate<S, A, F>(
    client: S,
    config: &TerminateConfig,
    authenticator: A,
    filter: F,
) -> Result<F, ironsql_proxy::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    A: ironsql_proxy::Authenticator,
    F: ironsql_proxy::MessageFilter,
{
    let upstream = net::connect(config.upstream.port.unwrap())?;
    ironsql_proxy::terminate_streams(client, upstream, config, authenticator, filter).await
}

fn address(server: &MemoryServer) -> String {
    format!("127.0.0.1,{}", server.address().port())
}

async fn scalar(client: &mut Client, sql: &str) -> String {
    let row = client.query(sql, &[]).await.unwrap().into_row().await.unwrap().unwrap();
    row.get::<String>(0).unwrap()
}

/// What the other tests do in memory works over sockets: the relay and the proxy connect to the server, and the client to
/// them.
#[tokio::test]
async fn dials_over_sockets() {
    let config = ServerConfig {
        tls: Some(tls()),
        ..ServerConfig::default()
    };
    let server = Server::bind("127.0.0.1:0", config, Echo::default())
        .await
        .unwrap()
        .spawn()
        .unwrap();
    let port = server.local_addr().port();
    let upstream = client_config(&server.server(), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let config = TerminateConfig::new(upstream).with_tls(tls());
    for terminates in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("127.0.0.1,{}", listener.local_addr().unwrap().port());
        let config = config.clone();
        let served = tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            client.set_nodelay(true).unwrap();
            if terminates {
                ironsql_proxy::terminate(client, &config, proxy_authenticator, ForwardAll).await
            } else {
                ironsql_proxy::relay(client, "127.0.0.1", port, RelayOptions::default(), ForwardAll).await
            }
        });
        let (user, password) = if terminates {
            (PROXY_USER, PROXY_PASSWORD)
        } else {
            (SERVER_USER, SERVER_PASSWORD)
        };
        let mut client = Client::connect(client_config(&proxy, EncryptionMode::On, user, password))
            .await
            .unwrap();
        assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
        client.close().await.unwrap();
        served.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn relay_filters_everything_without_encryption() {
    let echo = Echo::default();
    let server = server(echo.clone());
    let (proxy, log) = relay_proxy(server.address(), RelayOptions::default());

    let mut config = client_config(&proxy, EncryptionMode::NotSupported, SERVER_USER, SERVER_PASSWORD);
    config.database = Some(String::from("app"));
    let mut client = connect(config).await.unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::None);

    // The login went through the filter, which renamed the application.
    let seen = echo.login.lock().unwrap().clone().unwrap();
    assert_eq!(seen.app_name, "rewritten by the proxy");
    assert_eq!(seen.database, "app");

    assert_eq!(scalar(&mut client, "SELECT 'old'").await, "SELECT 'new'");
    assert_eq!(scalar(&mut client, "SELECT 'other'").await, "SELECT 'other'");

    let error = client.execute("DROP TABLE t", &[]).await.unwrap_err();
    assert_eq!(error.code(), Some(50001), "{error}");
    // The connection goes on after a denied statement.
    assert_eq!(scalar(&mut client, "SELECT 'after'").await, "SELECT 'after'");

    let row = client
        .rpc(RpcCall::new(RpcProc::Name("dbo.old_name".into())))
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "dbo.new_name");

    // Parameterized queries are RPC requests too (sp_executesql): they keep working through the rewrite.
    let row = client
        .query("SELECT @P1", &[&42i32])
        .await
        .unwrap()
        .into_row()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "SELECT @P1");

    client.close().await.unwrap();
    let log = log.lock().unwrap().clone();
    assert_eq!(&log[..2], ["> prelogin", "< prelogin"]);
    assert!(log.contains(&String::from("> login")), "{log:?}");
    assert!(log.contains(&String::from("> rpc")), "{log:?}");
}

/// What the relay sees for each encryption mode.
#[tokio::test]
async fn relay_sees_what_encryption_leaves_visible() {
    let server = server(Echo::default());
    let options = RelayOptions {
        filter_responses: true,
        ..RelayOptions::default()
    };
    for (mode, expected) in [
        // Login only: LOGIN7 is hidden, the rest is visible.
        (
            EncryptionMode::Off,
            &["> prelogin", "< prelogin", "< response", "> batch", "< response"][..],
        ),
        // Full: PRELOGIN only.
        (EncryptionMode::On, &["> prelogin", "< prelogin"][..]),
        // Strict: nothing.
        (EncryptionMode::Strict, &[][..]),
    ] {
        let (proxy, log) = relay_proxy(server.address(), options.clone());
        let mut client = connect(client_config(&proxy, mode, SERVER_USER, SERVER_PASSWORD))
            .await
            .unwrap();
        // The filter rewrites this only where it sees it.
        let expected_sql = if mode == EncryptionMode::Off {
            "SELECT 'new'"
        } else {
            "SELECT 'old'"
        };
        assert_eq!(scalar(&mut client, "SELECT 'old'").await, expected_sql, "{mode:?}");
        client.close().await.unwrap();
        let log = log.lock().unwrap().clone();
        assert_eq!(log, expected, "{mode:?}");
    }
}

#[tokio::test]
async fn relay_refuses_opaque_traffic_when_asked() {
    let server = server(Echo::default());
    let options = RelayOptions {
        allow_opaque: false,
        ..RelayOptions::default()
    };
    let (proxy, _) = relay_proxy(server.address(), options);
    for mode in [EncryptionMode::On, EncryptionMode::Strict] {
        let result = connect(client_config(&proxy, mode, SERVER_USER, SERVER_PASSWORD)).await;
        assert!(result.is_err(), "{mode:?}");
    }
    // Login-only encryption hides LOGIN7 only, which the relay tolerates.
    let mut client = connect(client_config(&proxy, EncryptionMode::Off, SERVER_USER, SERVER_PASSWORD))
        .await
        .unwrap();
    assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
}

#[tokio::test]
async fn relay_turns_mars_off() {
    let mut config = ServerConfig {
        tls: Some(tls()),
        ..ServerConfig::default()
    };
    config.acceptor.mars = true;
    let server = MemoryServer::start(config, Echo::default());
    let (proxy, _) = relay_proxy(server.address(), RelayOptions::default());
    let mut config = client_config(&proxy, EncryptionMode::NotSupported, SERVER_USER, SERVER_PASSWORD);
    config.mars = true;
    let mut client = connect(config).await.unwrap();
    assert!(!client.is_mars());
    assert_eq!(scalar(&mut client, "SELECT 'old'").await, "SELECT 'new'");
}

/// The proxy's own login: alice with her proxy password.
fn proxy_authenticator(request: &LoginRequest) -> LoginDecision {
    match &request.credentials {
        LoginCredentials::SqlServer { username, password } if username == PROXY_USER && password == PROXY_PASSWORD => {
            LoginDecision::Accept
        }
        _ => LoginDecision::Reject(message_with(18456, 14, "Login failed: unknown proxy user.")),
    }
}

/// A terminating proxy in front of `upstream`, logging in there as the server's own user.
fn terminating_proxy(upstream: &MemoryServer, filter_responses: bool) -> (String, Log) {
    let mut upstream_config = client_config(&address(upstream), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    upstream_config.application_name = String::from("proxy");
    let mut config = TerminateConfig::new(upstream_config).with_tls(tls());
    config.filter_responses = filter_responses;

    let mut listener = MemoryListener::bind();
    let address = listener.address();
    let log = Log::default();
    let shared = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let config = config.clone();
            let filter = test_filter(Arc::clone(&shared));
            tokio::spawn(async move {
                if let Err(error) = terminate(client, &config, proxy_authenticator, filter).await {
                    tracing::debug!(%error, "proxy ended");
                }
            });
        }
    });
    (format!("127.0.0.1,{}", address.port()), log)
}

/// Logs in without encryption with a LOGIN7 larger than [MS-TDS] 2.2.6.4 allows (128K-1 bytes), sent in packets
/// without END_OF_MESSAGE: `true` when the peer closes the connection instead of buffering the message.
async fn refuses_oversized_login(address: std::net::SocketAddr) -> bool {
    use ironsql_proxy::pdu::packet::{PacketHeader, PacketStatus, PacketType, write_message};
    use ironsql_proxy::pdu::prelogin::{Encryption, PreLogin};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut tcp = net::connect(address.port()).unwrap();
    let prelogin = ironsql_proxy::pdu::encode_vec(&PreLogin {
        encryption: Encryption::NotSupported,
        ..PreLogin::default()
    })
    .unwrap();
    let mut buf = ironsql_proxy::pdu::WriteBuf::new();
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

    let mut packet = ironsql_proxy::pdu::WriteBuf::new();
    PacketHeader::new(PacketType::Login7, PacketStatus::empty(), 32_767, 1).encode(&mut packet);
    packet.write_slice(&[0u8; 32_759]);
    let closed = tokio::time::timeout(std::time::Duration::from_secs(10), async {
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
async fn terminate_refuses_an_oversized_login() {
    let server = server(Echo::default());
    let (proxy, _) = terminating_proxy(&server, false);
    let port = proxy.rsplit(',').next().unwrap().parse::<u16>().unwrap();
    assert!(refuses_oversized_login(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await);
}

#[tokio::test]
async fn terminate_injects_credentials_and_sees_everything() {
    let echo = Echo::default();
    let server = server(echo.clone());
    let (proxy, log) = terminating_proxy(&server, true);
    for mode in [
        EncryptionMode::Strict,
        EncryptionMode::On,
        EncryptionMode::Off,
        EncryptionMode::NotSupported,
    ] {
        let mut config = client_config(&proxy, mode, PROXY_USER, PROXY_PASSWORD);
        config.database = Some(String::from("sales"));
        config.application_name = String::from("report");
        let mut client = connect(config).await.unwrap();

        // The server saw the proxy's credentials, with the client's database and application.
        let seen = echo.login.lock().unwrap().clone().unwrap();
        assert_eq!(seen.username, SERVER_USER);
        assert_eq!(seen.database, "sales");
        assert_eq!(seen.app_name, "report");
        assert_eq!(client.database(), Some("sales"));

        // Whatever the client's encryption, the filter sees and rewrites requests.
        assert_eq!(scalar(&mut client, "SELECT 'old'").await, "SELECT 'new'", "{mode:?}");
        let error = client.execute("DROP TABLE t", &[]).await.unwrap_err();
        assert_eq!(error.code(), Some(50001));
        let row = client
            .rpc(RpcCall::new(RpcProc::Name("dbo.old_name".into())))
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.get::<String>(0).unwrap(), "dbo.new_name");
        client.close().await.unwrap();
    }
    let log = log.lock().unwrap().clone();
    assert!(log.contains(&String::from("< response")), "{log:?}");
    // The proxy authenticates the client itself: the filter never sees LOGIN7.
    assert!(!log.contains(&String::from("> login")), "{log:?}");
}

/// A pooled connection's reset, asked for on a request the filter denies, still happens.
#[tokio::test]
async fn terminate_resets_the_session_after_a_denied_request() {
    let server = server(Echo::default());
    let (proxy, _) = terminating_proxy(&server, false);
    let mut client = connect(client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD))
        .await
        .unwrap();
    assert_eq!(scalar(&mut client, "RESETS").await, "0");
    client.reset_connection();
    let error = client.execute("DROP TABLE t", &[]).await.unwrap_err();
    assert_eq!(error.code(), Some(50001), "{error}");
    assert_eq!(scalar(&mut client, "RESETS").await, "1");
    assert_eq!(scalar(&mut client, "RESETS").await, "1");
}

/// A connection to a proxy on `port` whose messages the test writes itself, without encryption.
struct RawClient(DuplexStream);

impl RawClient {
    async fn connect(proxy: &str) -> Self {
        use ironsql_proxy::pdu::packet::PacketType;
        use ironsql_proxy::pdu::prelogin::{Encryption, PreLogin};

        let port = proxy.rsplit(',').next().unwrap().parse::<u16>().unwrap();
        let mut client = Self(net::connect(port).unwrap());
        let prelogin = PreLogin {
            encryption: Encryption::NotSupported,
            ..PreLogin::default()
        };
        client
            .exchange(
                PacketType::PreLogin,
                0,
                &ironsql_proxy::pdu::encode_vec(&prelogin).unwrap(),
            )
            .await;
        client
    }

    /// Sends a message of one packet, and gives the tokens of the answer as text.
    async fn exchange(&mut self, ty: ironsql_proxy::pdu::packet::PacketType, status: u8, payload: &[u8]) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let length = u16::try_from(payload.len() + 8).unwrap().to_be_bytes();
        let mut packet = vec![ty as u8, status | 1, length[0], length[1], 0, 0, 1, 0];
        packet.extend_from_slice(payload);
        self.0.write_all(&packet).await.unwrap();
        let mut answer = Vec::new();
        loop {
            let mut header = [0u8; 8];
            self.0.read_exact(&mut header).await.unwrap();
            let mut data = vec![0u8; usize::from(u16::from_be_bytes([header[2], header[3]])) - 8];
            self.0.read_exact(&mut data).await.unwrap();
            answer.extend(data);
            if header[1] & 1 != 0 {
                break;
            }
        }
        match ironsql_proxy::decode_tokens(&answer, ironsql_proxy::pdu::TdsVersion::V7_4) {
            Ok(tokens) => format!("{tokens:?}"),
            Err(error) => error.to_string(),
        }
    }

    async fn login(&mut self, change: impl FnOnce(&mut ironsql_proxy::pdu::login7::Login7)) -> String {
        let mut login = ironsql_proxy::pdu::login7::Login7 {
            username: String::from(PROXY_USER),
            password: String::from(PROXY_PASSWORD),
            ..Default::default()
        };
        change(&mut login);
        let login = ironsql_proxy::pdu::encode_vec(&login).unwrap();
        self.exchange(ironsql_proxy::pdu::packet::PacketType::Login7, 0, &login)
            .await
    }
}

/// The reset asked for by a request the client abandons is still to be done.
#[tokio::test]
async fn terminate_resets_the_session_after_an_abandoned_request() {
    use ironsql_proxy::pdu::packet::PacketType;
    use ironsql_proxy::pdu::sql_batch::SqlBatch;

    let server = server(Echo::default());
    let (proxy, _) = terminating_proxy(&server, false);
    let mut client = RawClient::connect(&proxy).await;
    let answer = client.login(|_| {}).await;
    assert!(answer.contains("LoginAck"), "{answer}");
    let batch = |sql: &'static str| {
        ironsql_proxy::pdu::encode_vec(&SqlBatch {
            headers: Default::default(),
            sql: sql.into(),
        })
        .unwrap()
    };
    // RESETCONNECTION and IGNORE.
    client
        .exchange(PacketType::SqlBatch, 0x08 | 0x02, &batch("SELECT 1"))
        .await;
    let answer = client.exchange(PacketType::SqlBatch, 0, &batch("RESETS")).await;
    assert!(answer.contains("String(\"1\")"), "{answer}");
}

/// What the server would not do must not look done.
#[tokio::test]
async fn terminate_refuses_logins_it_cannot_pass_on() {
    let echo = Echo::default();
    let server = server(echo.clone());
    let (proxy, _) = terminating_proxy(&server, false);
    for (what, reason) in [("version", "TDS 7.3"), ("password", "passwords"), ("file", "databases")] {
        let answer = RawClient::connect(&proxy)
            .await
            .login(|login| match what {
                "version" => login.tds_version = ironsql_proxy::pdu::TdsVersion::V7_1,
                "password" => login.change_password = String::from("new"),
                _ => login.attach_db_file = String::from("c:\\data.mdf"),
            })
            .await;
        assert!(answer.contains(reason), "{answer}");
    }
    assert!(echo.login.lock().unwrap().is_none());
}

/// The client gets the features the server acknowledged, not those the proxy's own acceptor knows: with column
/// encryption, say, it would look for key tables the server does not send.
#[tokio::test]
async fn terminate_acknowledges_the_servers_features() {
    for supported in [false, true] {
        let mut config = ServerConfig {
            tls: Some(tls()),
            ..ServerConfig::default()
        };
        if !supported {
            config.acceptor.feature_acks = Some(Vec::new());
        }
        let server = MemoryServer::start(config, Echo::default());
        let (proxy, _) = terminating_proxy(&server, false);

        let mut config = client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD);
        config.column_encryption = Some(Default::default());
        config.features.data_classification = true;
        config.features.json = false;
        let mut client = connect(config).await.unwrap();
        let info = client.connection_info();
        assert_eq!(info.column_encryption_version(), u8::from(supported));
        assert_eq!(info.data_classification_version(), u8::from(supported));
        assert_eq!(info.utf8_enabled(), supported);
        assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
    }
}

#[tokio::test]
async fn terminate_rejects_unknown_clients_and_streams_responses() {
    let server = server(Echo::default());
    let (proxy, log) = terminating_proxy(&server, false);

    // The server's own credentials mean nothing to the proxy.
    let error = connect(client_config(&proxy, EncryptionMode::On, SERVER_USER, SERVER_PASSWORD))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(18456), "{error}");

    let mut client = connect(client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD))
        .await
        .unwrap();
    // A response larger than many packets streams through.
    let long = format!("SELECT '{}'", "x".repeat(100_000));
    assert_eq!(scalar(&mut client, &long).await, long);
    client.close().await.unwrap();
    let log = log.lock().unwrap().clone();
    assert!(!log.contains(&String::from("< response")), "{log:?}");
}

/// The client is not told the account of the proxy, which the server names in its errors, but it is told that its
/// database cannot be opened.
#[tokio::test]
async fn terminate_hides_the_account_the_server_refuses() {
    #[derive(Clone)]
    struct Refuses(i32, &'static str);

    impl Handler for Refuses {
        fn login(&self, _request: &LoginRequest) -> LoginDecision {
            LoginDecision::Reject(message_with(self.0, 14, self.1))
        }

        async fn query(&self, _session: &mut Session, _query: Query) -> Vec<Reply> {
            Vec::new()
        }
    }

    const REFUSED: &str = "Login failed: the server refused the login of the proxy.";
    const NO_DATABASE: &str = "Cannot open database \"sales\" requested by the login. The login failed.";
    for (number, message, expected) in [
        (18456, "Login failed for user 'vault-account'.", REFUSED),
        (
            916,
            "The server principal \"vault-account\" is not able to access the database \"sales\".",
            REFUSED,
        ),
        (4060, NO_DATABASE, NO_DATABASE),
    ] {
        let server = MemoryServer::start(ServerConfig::default(), Refuses(number, message));
        let upstream = client_config(
            &address(&server),
            EncryptionMode::NotSupported,
            "vault-account",
            "secret",
        );
        let config = TerminateConfig::new(upstream).with_tls(tls());
        let mut listener = MemoryListener::bind();
        let proxy = format!("127.0.0.1,{}", listener.address().port());
        let served = tokio::spawn(async move {
            let client = listener.accept().await;
            let _ = terminate(client, &config, proxy_authenticator, ForwardAll).await;
        });
        let error = connect(client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD))
            .await
            .unwrap_err();
        assert_eq!(error.server_message().unwrap().message, expected);
        assert_eq!(error.code(), Some(18456));
        served.await.unwrap();
    }
}

/// The proxy's login to the target checks the target's certificate against a pinned SHA-256 thumbprint: the
/// pinned target is reached, and with another pin the client's login fails.
#[tokio::test]
async fn terminate_checks_a_pinned_target_certificate() {
    use ironsql_tokio::connector::certificate::sha256;

    let (tls, certificate) = tls_and_certificate();
    let server = server_with_tls(Echo::default(), tls);
    for (pin, accepted) in [(sha256(&certificate), true), ([7; 32], false)] {
        let mut upstream = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
        upstream.trust_server_certificate = false;
        upstream.server_certificate_sha256 = Some(pin);
        let config = TerminateConfig::new(upstream).with_tls(self::tls());
        let mut listener = MemoryListener::bind();
        let address = listener.address();
        let target = server.address();
        tokio::spawn(async move {
            let client = listener.accept().await;
            let stream = net::connect(target.port()).unwrap();
            let filter = test_filter(Log::default());
            let _ = ironsql_proxy::terminate_streams(client, stream, &config, proxy_authenticator, filter).await;
        });
        let proxy = format!("127.0.0.1,{}", address.port());
        let result = connect(client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD)).await;
        match result {
            Ok(mut client) => {
                assert!(accepted);
                assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
            }
            Err(error) => assert!(!accepted, "{error}"),
        }
    }
}

/// A filter that forwards everything leaves the protocol untouched.
#[tokio::test]
async fn forward_all_is_transparent() {
    let server = server(Echo::default());
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    let upstream = server.address();
    tokio::spawn(async move {
        let client = listener.accept().await;
        let upstream = net::connect(upstream.port()).unwrap();
        ironsql_proxy::relay_streams(client, upstream, RelayOptions::default(), ForwardAll)
            .await
            .unwrap();
    });
    let proxy = format!("127.0.0.1,{}", address.port());
    let mut client = connect(client_config(
        &proxy,
        EncryptionMode::NotSupported,
        SERVER_USER,
        SERVER_PASSWORD,
    ))
    .await
    .unwrap();
    let long = format!("SELECT '{}'", "y".repeat(50_000));
    assert_eq!(scalar(&mut client, &long).await, long);
}

/// A statement policy denies what it should however the client sends it: as a batch, a parameterized query
/// (`sp_executesql`), a prepared statement (`sp_prepexec`, then `sp_execute` of an allowed one) or by naming a
/// system procedure; the rest goes through.
#[tokio::test]
async fn statement_policy_sees_batches_rpcs_and_prepared_statements() {
    use ironsql_proxy::{Decision, Statement, StatementFilter, procedure_name};

    let server = server(Echo::default());
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    let seen = Log::default();
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let seen = Arc::clone(&shared);
            let filter = StatementFilter::new(move |statement: &Statement<'_>| {
                seen.lock().unwrap().push(format!("{statement:?}"));
                let deny = match statement {
                    Statement::Sql { text, .. } | Statement::Prepare { text, .. } => text.contains("secret"),
                    Statement::Procedure { name } => procedure_name(name) == "xp_cmdshell",
                    Statement::Unreadable { .. } => true,
                    Statement::ExecutePrepared { .. } | Statement::Housekeeping(_) => false,
                };
                if deny {
                    Decision::Deny(denied())
                } else {
                    Decision::Allow
                }
            });
            let upstream = server.address();
            tokio::spawn(async move {
                let _ = ironsql_proxy::relay_streams(
                    client,
                    net::connect(upstream.port()).unwrap(),
                    RelayOptions::default(),
                    filter,
                )
                .await;
            });
        }
    });
    let proxy = format!("127.0.0.1,{}", address.port());
    let mut client = connect(client_config(
        &proxy,
        EncryptionMode::NotSupported,
        SERVER_USER,
        SERVER_PASSWORD,
    ))
    .await
    .unwrap();

    let denied = |error: ironsql_tokio::Error| assert_eq!(error.code(), Some(50001), "{error}");
    assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
    denied(client.execute("SELECT * FROM secret", &[]).await.unwrap_err());
    denied(
        client
            .execute("SELECT * FROM secret WHERE id = @P1", &[&1i32])
            .await
            .unwrap_err(),
    );

    // Prepared: the denied text never gets a handle; the allowed one runs twice (prepexec, then execute).
    let blocked = client.prepare("SELECT secret FROM t WHERE id = @P1");
    denied(client.execute_prepared(&blocked, &[&1i32]).await.unwrap_err());
    let allowed = client.prepare("SELECT name FROM t WHERE id = @P1");
    for id in [1i32, 2] {
        client.execute_prepared(&allowed, &[&id]).await.unwrap();
    }

    // sp_executesql called by its qualified name, and an extended procedure.
    let mut call = RpcCall::new(RpcProc::Name("[master].[sys].[SP_EXECUTESQL]".into()));
    call.params
        .push(ironsql_proxy::pdu::rpc::RpcParam::new("", "SELECT secret"));
    denied(client.rpc(call).await.unwrap().into_row().await.unwrap_err());
    denied(
        client
            .rpc(RpcCall::new(RpcProc::Name("master..xp_cmdshell".into())))
            .await
            .unwrap()
            .into_row()
            .await
            .unwrap_err(),
    );
    // The connection goes on.
    assert_eq!(scalar(&mut client, "SELECT 2").await, "SELECT 2");
    client.close().await.unwrap();

    let seen = seen.lock().unwrap().clone();
    let kinds: Vec<&str> = seen.iter().map(|s| s.split([' ', '(']).next().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "Sql",
            "Sql",
            "Sql",
            "Sql",
            "Sql",
            "ExecutePrepared",
            "Sql",
            "Procedure",
            "Sql"
        ],
        "{seen:?}"
    );
}

/// The gateway's case: the proxy checks the client's own login (SQL Server authentication, NTLM raw or inside
/// SPNEGO) like SQL Server would, then logs in to the server with the credentials it maps that identity to, over
/// TDS 7.x and TDS 8.0. An identity without credentials, a wrong password and an unknown user are turned away.
#[tokio::test]
async fn terminate_maps_verified_clients_to_server_credentials() {
    use ironsql_proxy::{AuthMethod, ClientIdentity, LoginAuthenticator};
    use ironsql_tokio::{SspiBackend, SspiCredentials, SspiPackage};

    let echo = Echo::default();
    let server = server(echo.clone());
    let seen: Arc<Mutex<Vec<ClientIdentity>>> = Arc::default();
    let mapped = Arc::clone(&seen);
    let upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let config = TerminateConfig::new(upstream_config)
        .with_tls(tls())
        .with_credentials_for(move |identity, _request| {
            mapped.lock().unwrap().push(identity.clone());
            // bob is a known Windows user with no server credentials.
            (identity.name != "bob").then(|| Credentials::SqlServer {
                username: SERVER_USER.to_owned(),
                password: SERVER_PASSWORD.to_owned(),
            })
        });
    let authenticator = LoginAuthenticator::new("PROXY")
        .with_sql_login("carol", "Carol-Passw0rd")
        .with_windows_user("EXAMPLE", "alice", "Alice-Passw0rd")
        .with_windows_user("EXAMPLE", "bob", "Bob-Passw0rd");

    let mut listener = MemoryListener::bind();
    let proxy = format!("127.0.0.1,{}", listener.address().port());
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (config, authenticator) = (config.clone(), authenticator.clone());
            tokio::spawn(async move {
                let _ = terminate(client, &config, authenticator, ForwardAll).await;
            });
        }
    });
    let windows = |package, username: &str, password: &str, mode| {
        let mut config = client_config(&proxy, mode, "", "");
        config.credentials = Credentials::Sspi(SspiCredentials {
            package,
            backend: SspiBackend::Portable,
            username: username.to_owned(),
            password: password.to_owned(),
            ..SspiCredentials::default()
        });
        config
    };

    for mode in [EncryptionMode::Strict, EncryptionMode::On] {
        let mut cases = vec![(
            client_config(&proxy, mode, "carol", "Carol-Passw0rd"),
            AuthMethod::SqlServer,
            "carol",
        )];
        // However the client writes its name, the identity is the account.
        cases.push((
            client_config(&proxy, mode, "CAROL", "Carol-Passw0rd"),
            AuthMethod::SqlServer,
            "carol",
        ));
        for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
            for name in ["EXAMPLE\\alice", "example\\ALICE", "Alice"] {
                cases.push((
                    windows(package, name, "Alice-Passw0rd", mode),
                    AuthMethod::Ntlm,
                    "alice",
                ));
            }
        }
        for (config, method, name) in cases {
            seen.lock().unwrap().clear();
            *echo.login.lock().unwrap() = None;
            let mut client = connect(config)
                .await
                .unwrap_or_else(|e| panic!("{method:?} {name} {mode:?}: {e}"));
            assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
            client.close().await.unwrap();
            let identity = seen.lock().unwrap().pop().unwrap();
            assert_eq!((identity.method, identity.name.as_str()), (method, name), "{mode:?}");
            if method == AuthMethod::Ntlm {
                assert_eq!(identity.domain.as_deref(), Some("EXAMPLE"));
            }
            assert_eq!(echo.login.lock().unwrap().clone().unwrap().username, SERVER_USER);
        }

        let refused = [
            (windows(SspiPackage::Ntlm, "EXAMPLE\\bob", "Bob-Passw0rd", mode), 18456),
            (windows(SspiPackage::Ntlm, "BOB", "Bob-Passw0rd", mode), 18456),
            (windows(SspiPackage::Negotiate, "BOB", "Bob-Passw0rd", mode), 18456),
            (windows(SspiPackage::Ntlm, "EXAMPLE\\alice", "wrong", mode), 18452),
            (windows(SspiPackage::Negotiate, "EXAMPLE\\mallory", "x", mode), 18452),
            (client_config(&proxy, mode, "carol", "wrong"), 18456),
        ];
        for (config, code) in refused {
            *echo.login.lock().unwrap() = None;
            let error = connect(config).await.unwrap_err();
            assert_eq!(error.code(), Some(code), "{mode:?}: {error}");
            assert!(echo.login.lock().unwrap().is_none(), "no login reached the server");
        }
    }
}

/// NTLM, raw or inside SPNEGO: a client may leave its domain out, but not give another one, and two users of the same name
/// are not taken for each other. Without a domain, the name is that of the first one, or of the one without a domain.
#[tokio::test]
async fn terminate_tells_windows_users_by_their_domain() {
    use ironsql_proxy::LoginAuthenticator;
    use ironsql_tokio::{SspiBackend, SspiCredentials, SspiPackage};

    let server = server(Echo::default());
    let seen: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let mapped = Arc::clone(&seen);
    let upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let config = TerminateConfig::new(upstream_config)
        .with_tls(tls())
        .with_credentials_for(move |identity, _request| {
            mapped.lock().unwrap().push(identity.domain.clone());
            Some(Credentials::SqlServer {
                username: SERVER_USER.to_owned(),
                password: SERVER_PASSWORD.to_owned(),
            })
        });
    let authenticator = LoginAuthenticator::new("PROXY")
        .with_windows_user("ONE", "alice", "Passw0rd-1")
        .with_windows_user("TWO", "alice", "Passw0rd-2")
        .with_windows_user("TWO", "bob", "Passw0rd-3")
        .with_windows_user("ONE", "carol", "Passw0rd-4")
        .with_windows_user("", "carol", "Passw0rd-5");

    let mut listener = MemoryListener::bind();
    let proxy = format!("127.0.0.1,{}", listener.address().port());
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (config, authenticator) = (config.clone(), authenticator.clone());
            tokio::spawn(async move {
                let _ = terminate(client, &config, authenticator, ForwardAll).await;
            });
        }
    });

    let mut wrong = Vec::new();
    for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
        for (username, password, domain) in [
            ("ONE\\alice", "Passw0rd-1", Some(Some("ONE"))),
            ("TWO\\alice", "Passw0rd-2", Some(Some("TWO"))),
            ("TWO\\bob", "Passw0rd-3", Some(Some("TWO"))),
            ("bob", "Passw0rd-3", Some(Some("TWO"))),
            ("alice", "Passw0rd-1", Some(Some("ONE"))),
            ("ONE\\carol", "Passw0rd-4", Some(Some("ONE"))),
            ("carol", "Passw0rd-5", Some(None)),
            ("alice", "Passw0rd-2", None),
            ("carol", "Passw0rd-4", None),
            ("ONE\\alice", "Passw0rd-2", None),
            ("TWO\\alice", "Passw0rd-1", None),
            ("ONE\\bob", "Passw0rd-3", None),
            ("OTHER\\alice", "Passw0rd-1", None),
            ("OTHER\\bob", "Passw0rd-3", None),
            ("bob", "Passw0rd-1", None),
            ("nobody", "Passw0rd-1", None),
            ("ONE\\nobody", "Passw0rd-1", None),
        ] {
            let mut config = client_config(&proxy, EncryptionMode::On, "", "");
            config.credentials = Credentials::Sspi(SspiCredentials {
                package,
                backend: SspiBackend::Portable,
                username: username.to_owned(),
                password: password.to_owned(),
                ..SspiCredentials::default()
            });
            let connected = connect(config).await.is_ok();
            let client = seen.lock().unwrap().pop();
            if connected != domain.is_some() || client.as_ref().map(Option::as_deref) != domain {
                wrong.push((package, username, password, connected, client));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Kerberos into the proxy, against the lab's KDC: skipped unless `IRONSQL_PROXY_TEST_SPN` (a test SPN such as
/// `MSSQLSvc/proxy.example.com:1433`, registered on the account of `RDP_USERNAME`, which allows AES tickets),
/// `RDP_USERNAME` (`DOMAIN\user`), `RDP_PASSWORD` and `IRONSQL_PROXY_TEST_REALM` are set. The client asks for a
/// ticket for the SPN, the proxy decrypts it with the key derived from the account's password, and names the
/// client `user` in the realm; raw Kerberos and Negotiate (SPNEGO), over TDS 7.x and 8.0.
#[tokio::test]
async fn terminate_accepts_kerberos_clients() {
    use ironsql_proxy::{AuthMethod, ClientIdentity, KerberosService, LoginAuthenticator};
    use ironsql_tokio::{SspiBackend, SspiCredentials, SspiPackage};

    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(spn), Some(user), Some(password), Some(realm)) = (
        env("IRONSQL_PROXY_TEST_SPN"),
        env("RDP_USERNAME"),
        env("RDP_PASSWORD"),
        env("IRONSQL_PROXY_TEST_REALM"),
    ) else {
        return;
    };
    let account = user.rsplit('\\').next().unwrap().to_owned();
    // `IRONSQL_PROXY_TEST_SALT`: the account's AES salt when it is not the usual realm and account name.
    let service = match env("IRONSQL_PROXY_TEST_SALT") {
        Some(salt) => KerberosService::with_salt(&spn, &salt, &password),
        None => KerberosService::with_password(&spn, &realm, &account, &password),
    }
    .unwrap()
    .with_realm(&realm);

    let echo = Echo::default();
    let server = server(echo.clone());
    let seen: Arc<Mutex<Vec<ClientIdentity>>> = Arc::default();
    let mapped = Arc::clone(&seen);
    let upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let config = TerminateConfig::new(upstream_config)
        .with_tls(tls())
        .with_credentials_for(move |identity, _request| {
            mapped.lock().unwrap().push(identity.clone());
            Some(Credentials::SqlServer {
                username: SERVER_USER.to_owned(),
                password: SERVER_PASSWORD.to_owned(),
            })
        });
    let authenticator = LoginAuthenticator::new("PROXY")
        .with_windows_user("", &account, "not used")
        .with_kerberos(service.clone());
    let mut listener = MemoryListener::bind();
    let proxy = format!("127.0.0.1,{}", listener.address().port());
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (config, authenticator) = (config.clone(), authenticator.clone());
            tokio::spawn(async move {
                let _ = terminate(client, &config, authenticator, ForwardAll).await;
            });
        }
    });

    for mode in [EncryptionMode::Strict, EncryptionMode::On] {
        for package in [SspiPackage::Kerberos, SspiPackage::Negotiate] {
            let mut config = client_config(&proxy, mode, "", "");
            config.credentials = Credentials::Sspi(SspiCredentials {
                package,
                backend: SspiBackend::Portable,
                username: format!("{account}@{realm}"),
                password: password.clone(),
                spn: Some(spn.clone()),
                ..SspiCredentials::default()
            });
            let mut client = connect(config)
                .await
                .unwrap_or_else(|e| panic!("{package:?} {mode:?}: {e}"));
            assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
            client.close().await.unwrap();
            let identity = seen.lock().unwrap().pop().unwrap();
            assert_eq!(identity.method, AuthMethod::Kerberos, "{package:?} {mode:?}");
            assert!(identity.name.eq_ignore_ascii_case(&account), "{identity:?}");
            assert!(
                identity
                    .domain
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(&realm)),
                "{identity:?}"
            );
        }
    }

    // Extended Protection for Kerberos (sspi checks the authenticator's channel binding): a client that binds to
    // the proxy's certificate is accepted, one whose login is bound to another TLS channel is refused.
    let (tls, certificate) = tls_and_certificate();
    let (_, other_certificate) = other_tls_and_certificate();
    for (bound_to, accepted) in [(&certificate, true), (&other_certificate, false)] {
        let mut upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
        upstream_config.connect_retry_count = 0;
        let config = TerminateConfig::new(upstream_config).with_tls(tls.clone());
        let authenticator = LoginAuthenticator::new("PROXY")
            .with_windows_user("", &account, "not used")
            .with_kerberos(service.clone())
            .with_channel_binding(bound_to, false);
        let mut listener = MemoryListener::bind();
        let proxy = format!("127.0.0.1,{}", listener.address().port());
        let task = tokio::spawn(async move {
            loop {
                let client = listener.accept().await;
                let (config, authenticator) = (config.clone(), authenticator.clone());
                tokio::spawn(async move {
                    let _ = terminate(client, &config, authenticator, ForwardAll).await;
                });
            }
        });
        for mode in [EncryptionMode::Strict, EncryptionMode::On] {
            let mut config = client_config(&proxy, mode, "", "");
            config.credentials = Credentials::Sspi(SspiCredentials {
                package: SspiPackage::Kerberos,
                backend: SspiBackend::Portable,
                username: format!("{account}@{realm}"),
                password: password.clone(),
                spn: Some(spn.clone()),
                channel_binding: true,
                ..SspiCredentials::default()
            });
            let case = format!("{mode:?} bound to own certificate={accepted}");
            match connect(config).await {
                Ok(client) => {
                    assert!(accepted, "{case}: accepted");
                    client.close().await.unwrap();
                }
                Err(error) => {
                    assert!(!accepted, "{case}: {error}");
                    assert!(error.to_string().contains("18452"), "{case}: {error}");
                }
            }
        }
        task.abort();
    }
}

/// A client whose transport already is TLS (TDS 8.0 over the gateway's `/jet/fwd/tls` WebSocket: `ironsql-async`
/// with `transport_is_tls`) sends a plaintext PRELOGIN; with `client_transport_is_tls` the proxy takes it as strict,
/// without a TLS handshake of its own, and injects the server's credentials.
#[tokio::test]
async fn terminate_serves_a_client_whose_transport_is_tls() {
    use ironsql_proxy::LoginAuthenticator;
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let echo = Echo::default();
    let server = server(echo.clone());
    let upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let mut config = TerminateConfig::new(upstream_config);
    config.client_transport_is_tls = true;
    let authenticator = LoginAuthenticator::new("PROXY").with_sql_login("carol", "Carol-Passw0rd");

    let (client_side, proxy_side) = tokio::io::duplex(64 * 1024);
    let upstream = net::connect(server.address().port()).unwrap();
    let proxy = tokio::spawn(async move {
        ironsql_proxy::terminate_streams(proxy_side, upstream, &config, authenticator, ForwardAll).await
    });

    let mut client_config = Config::new();
    client_config.set_server("sql.example.com").unwrap();
    client_config.credentials = Credentials::SqlServer {
        username: String::from("carol"),
        password: String::from("Carol-Passw0rd"),
    };
    client_config.encryption = EncryptionMode::Strict;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        ..ironsql_async::ConnectOptions::default()
    };
    let mut client = ironsql_async::Client::connect(client_side.compat(), client_config, options)
        .await
        .unwrap();
    assert_eq!(client.connection_info().encryption, NegotiatedEncryption::Strict);
    let row = client.simple_query("SELECT 1").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "SELECT 1");
    assert_eq!(echo.login.lock().unwrap().clone().unwrap().username, SERVER_USER);
    client.close().await.unwrap();
    proxy.await.unwrap().unwrap();
}

/// Pins the certificate that a first connection sees: strict encryption ignores `TrustServerCertificate`, and SQL Server
/// makes its own certificate unless it was given one.
async fn pin_certificate(config: &mut Config) {
    let mut first = config.clone();
    first.encryption = EncryptionMode::On;
    let client = Client::connect(first).await.unwrap();
    let certificate = client.connection_info().server_certificate.clone().unwrap();
    config.server_certificate_sha256 = Some(ironsql_tokio::connector::certificate::sha256(&certificate));
}

/// Terminate and re-originate against a real SQL Server: skipped unless `IRONSQL_LAB_SERVER` (host name),
/// `RDP_USERNAME` (`DOMAIN\user`) and `RDP_PASSWORD` are set. Clients log in to the proxy with proxy credentials
/// (a SQL Server login, NTLM); the proxy logs in to SQL Server as the lab account with NTLM or Kerberos. Every mix
/// of TDS 7.x and TDS 8.0 on the two sides works: SQL Server sees the lab account with the upstream method, and the
/// client gets its own encryption.
#[tokio::test]
async fn terminate_reoriginates_to_a_real_server() {
    use ironsql_proxy::LoginAuthenticator;
    use ironsql_tokio::{SspiBackend, SspiCredentials, SspiPackage};

    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(host), Some(user), Some(password)) =
        (env("IRONSQL_LAB_SERVER"), env("RDP_USERNAME"), env("RDP_PASSWORD"))
    else {
        return;
    };
    let account = user.rsplit('\\').next().unwrap().to_owned();
    let realm = host
        .split_once('.')
        .map(|(_, domain)| domain.to_ascii_uppercase())
        .unwrap();

    for (upstream_package, upstream_mode) in [
        (SspiPackage::Ntlm, EncryptionMode::On),
        (SspiPackage::Kerberos, EncryptionMode::On),
        (SspiPackage::Ntlm, EncryptionMode::Strict),
        (SspiPackage::Kerberos, EncryptionMode::Strict),
    ] {
        let mut upstream =
            Config::from_connection_string(&format!("Server={host};TrustServerCertificate=true;Connect Timeout=30"))
                .unwrap();
        upstream.encryption = upstream_mode;
        upstream.credentials = Credentials::Sspi(SspiCredentials {
            package: upstream_package,
            backend: SspiBackend::Portable,
            username: if upstream_package == SspiPackage::Kerberos {
                format!("{account}@{realm}")
            } else {
                user.clone()
            },
            password: password.clone(),
            // Without one, the KDC is found from the realm.
            kdc_url: env("IRONSQL_LAB_KDC_PROXY"),
            ..SspiCredentials::default()
        });
        if upstream_mode == EncryptionMode::Strict {
            pin_certificate(&mut upstream).await;
        }
        let config = TerminateConfig::new(upstream).with_tls(tls());
        let authenticator = LoginAuthenticator::new("PROXY")
            .with_sql_login("carol", "Carol-Passw0rd")
            .with_windows_user("PROXY", "alice", "Alice-Passw0rd");
        let mut listener = MemoryListener::bind();
        let proxy = format!("127.0.0.1,{}", listener.address().port());
        let server = tokio::spawn(async move {
            loop {
                let client = listener.accept().await;
                let (config, authenticator) = (config.clone(), authenticator.clone());
                tokio::spawn(async move {
                    if let Err(error) = ironsql_proxy::terminate(client, &config, authenticator, ForwardAll).await {
                        tracing::debug!(%error, "proxy ended");
                    }
                });
            }
        });

        for client_mode in [EncryptionMode::On, EncryptionMode::Strict, EncryptionMode::NotSupported] {
            for windows in [false, true] {
                let mut config = client_config(&proxy, client_mode, "carol", "Carol-Passw0rd");
                if windows {
                    config.credentials = Credentials::Sspi(SspiCredentials {
                        package: SspiPackage::Negotiate,
                        backend: SspiBackend::Portable,
                        username: String::from("PROXY\\alice"),
                        password: String::from("Alice-Passw0rd"),
                        ..SspiCredentials::default()
                    });
                }
                let case =
                    format!("{upstream_package:?} {upstream_mode:?} <- client {client_mode:?} windows={windows}");
                let mut client = connect(config).await.unwrap_or_else(|e| panic!("{case}: {e}"));
                let expected = match client_mode {
                    EncryptionMode::Strict => NegotiatedEncryption::Strict,
                    EncryptionMode::NotSupported => NegotiatedEncryption::None,
                    _ => NegotiatedEncryption::Full,
                };
                assert_eq!(client.connection_info().encryption, expected, "{case}");
                let row = client
                    .simple_query(
                        "SELECT auth_scheme, SUSER_SNAME(), encrypt_option FROM sys.dm_exec_connections \
                         WHERE session_id = @@SPID",
                    )
                    .await
                    .unwrap()
                    .into_row()
                    .await
                    .unwrap()
                    .unwrap();
                let scheme = row.get::<String>(0).unwrap();
                let login = row.get::<String>(1).unwrap();
                assert!(
                    scheme.eq_ignore_ascii_case(&format!("{upstream_package:?}")),
                    "{case}: {scheme}"
                );
                assert!(
                    login
                        .to_ascii_lowercase()
                        .ends_with(&format!("\\{}", account.to_ascii_lowercase())),
                    "{case}"
                );
                assert_eq!(
                    row.get::<String>(2).unwrap(),
                    "TRUE",
                    "{case}: the proxy's side is encrypted"
                );
                client.close().await.unwrap();
            }
        }
        server.abort();
    }
}

/// Extended Protection on the proxy: a Windows client that binds its NTLM login to the TLS channel is accepted only
/// when it bound it to the proxy's certificate (a login relayed from another TLS channel is refused), and with
/// `require` a login without a binding is refused too. Over TDS 8.0 strict and TDS 7.x.
#[tokio::test]
async fn terminate_checks_channel_binding() {
    use ironsql_proxy::LoginAuthenticator;
    use ironsql_tokio::{SspiBackend, SspiCredentials, SspiPackage};

    let upstream_config = client_config("127.0.0.1", EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let (tls, certificate) = tls_and_certificate();
    let (_, other_certificate) = other_tls_and_certificate();
    let config = TerminateConfig::new(upstream_config).with_tls(tls);
    let users = LoginAuthenticator::new("PROXY").with_windows_user("EXAMPLE", "alice", "Alice-Passw0rd");

    // (proxy certificate given to the authenticator, require, client binds) -> accepted
    let cases = [
        (&certificate, true, true, true),
        (&certificate, true, false, false),
        (&certificate, false, false, true),
        (&other_certificate, false, true, false),
        (&other_certificate, false, false, true),
    ];
    for (bound_to, require, client_binds, accepted) in cases {
        let authenticator = users.clone().with_channel_binding(bound_to, require);
        for mode in [EncryptionMode::Strict, EncryptionMode::On] {
            for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
                let mut client = client_config("127.0.0.1", mode, "", "");
                client.credentials = Credentials::Sspi(SspiCredentials {
                    package,
                    backend: SspiBackend::Portable,
                    username: String::from("EXAMPLE\\alice"),
                    password: String::from("Alice-Passw0rd"),
                    channel_binding: client_binds,
                    ..SspiCredentials::default()
                });
                let case = format!(
                    "{mode:?} {package:?} own certificate={} require={require} client binds={client_binds}",
                    std::ptr::eq(bound_to, &certificate)
                );
                // In memory: only the proxy decides.
                let (stream, end) = tokio::io::duplex(64 * 1024);
                let (upstream, server) = tokio::io::duplex(64 * 1024);
                let server_config = ServerConfig {
                    tls: Some(self::tls()),
                    ..ServerConfig::default()
                };
                tokio::spawn(async move {
                    ironsql_server::serve_stream(server, &server_config, Arc::new(Echo::default())).await
                });
                let (config, authenticator) = (config.clone(), authenticator.clone());
                tokio::spawn(async move {
                    ironsql_proxy::terminate_streams(end, upstream, &config, authenticator, ForwardAll).await
                });
                match Client::connect_over(stream, client).await {
                    Ok(client) => {
                        assert!(accepted, "{case}: accepted");
                        client.close().await.unwrap();
                    }
                    Err(error) => {
                        assert!(!accepted, "{case}: {error}");
                        assert!(error.to_string().contains("18452"), "{case}: {error}");
                    }
                }
            }
        }
    }
}

/// Session recovery through the terminating proxy: the server drops its connections (a failover), the client's
/// next request opens a new connection to the proxy and recovers; the proxy passes the client's recovery data on
/// to the server with the injected credentials, and the server restores the session.
#[tokio::test]
async fn terminate_passes_session_recovery_through() {
    use ironsql_async::{BoxStream, LocalBoxFuture, Reconnector};
    use ironsql_proxy::LoginAuthenticator;
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    struct Opener(std::net::SocketAddr);
    impl Reconnector for Opener {
        fn open(&self) -> LocalBoxFuture<'_, std::io::Result<BoxStream>> {
            Box::pin(async move {
                let stream: BoxStream = Box::new(net::connect(self.0.port())?.compat());
                Ok(stream)
            })
        }
        fn options(&self) -> ironsql_async::ConnectOptions<'_> {
            ironsql_async::ConnectOptions::default()
        }
    }

    let echo = Echo::default();
    let server = server(echo.clone());
    let upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let databases: Arc<Mutex<Vec<String>>> = Arc::default();
    let asked = Arc::clone(&databases);
    let config = TerminateConfig::new(upstream_config)
        .with_tls(tls())
        .with_credentials_for(move |_identity, request| {
            asked.lock().unwrap().push(request.login.database.clone());
            Some(Credentials::SqlServer {
                username: SERVER_USER.to_owned(),
                password: SERVER_PASSWORD.to_owned(),
            })
        });
    let authenticator = LoginAuthenticator::new("PROXY").with_sql_login("carol", "Carol-Passw0rd");
    let mut listener = MemoryListener::bind();
    let proxy = listener.address();
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (config, authenticator) = (config.clone(), authenticator.clone());
            tokio::spawn(async move {
                let _ = terminate(client, &config, authenticator, ForwardAll).await;
            });
        }
    });

    let mut client_config = Config::new();
    client_config
        .set_server(&format!("127.0.0.1,{}", proxy.port()))
        .unwrap();
    client_config.credentials = Credentials::SqlServer {
        username: String::from("carol"),
        password: String::from("Carol-Passw0rd"),
    };
    client_config.encryption = EncryptionMode::NotSupported;
    let stream = net::connect(proxy.port()).unwrap().compat();
    let mut client = ironsql_async::Client::connect(stream, client_config, ironsql_async::ConnectOptions::default())
        .await
        .unwrap();
    client.set_reconnector(Opener(proxy));
    let recovered = |results: ironsql_async::Results| results.into_row().unwrap().get::<bool>(0).unwrap();
    assert!(!recovered(client.simple_query("RECOVERED").await.unwrap()));
    assert!(client.is_recoverable(), "the proxy offers session recovery");

    server.drop_connections();
    while client.check_alive() {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(recovered(client.simple_query("RECOVERED").await.unwrap()));
    assert_eq!(client.reconnections(), 1);
    // What chooses the credentials knows which database the recovered session is in.
    assert_eq!(*databases.lock().unwrap(), ["", "master"]);
    assert_eq!(echo.login.lock().unwrap().clone().unwrap().username, SERVER_USER);
}

/// The proxy logs in to the server with a Microsoft Entra ID token of the injected identity
/// (`Credentials::Entra` and `TerminateConfig::with_entra`); the token is cached across clients.
#[tokio::test]
async fn terminate_logs_in_upstream_with_entra() {
    use std::time::{Duration, SystemTime};

    use ironsql_tokio::{
        AccessToken, AuthenticationParameters, EntraAuthenticator, EntraCredentials, EntraMethod, EntraTokenProvider,
    };

    struct Provider(Arc<Mutex<Vec<AuthenticationParameters>>>);
    impl EntraTokenProvider for Provider {
        fn acquire<'a>(
            &'a self,
            parameters: &'a AuthenticationParameters,
        ) -> core::pin::Pin<Box<dyn Future<Output = ironsql_tokio::Result<AccessToken>> + Send + 'a>> {
            self.0.lock().unwrap().push(parameters.clone());
            Box::pin(async {
                Ok(AccessToken {
                    token: String::from("eyJ.injected"),
                    expires_on: SystemTime::now() + Duration::from_secs(3600),
                })
            })
        }
    }

    let echo = Echo::default();
    let server = server(echo.clone());
    let mut upstream_config = client_config(&address(&server), EncryptionMode::On, "", "");
    upstream_config.credentials = Credentials::Entra(EntraCredentials {
        method: EntraMethod::ServicePrincipal,
        user_id: Some(String::from("injected-app")),
        password: Some(String::from("injected-secret")),
    });
    let requests = Arc::new(Mutex::new(Vec::new()));
    let config = TerminateConfig::new(upstream_config)
        .with_tls(tls())
        .with_entra(EntraAuthenticator::new(Provider(Arc::clone(&requests))));
    let mut listener = MemoryListener::bind();
    let proxy = format!("127.0.0.1,{}", listener.address().port());
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let config = config.clone();
            tokio::spawn(async move {
                let _ = terminate(client, &config, proxy_authenticator, ForwardAll).await;
            });
        }
    });

    for _ in 0..2 {
        let client = connect(client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD))
            .await
            .unwrap();
        assert_eq!(
            echo.login.lock().unwrap().clone().unwrap().username,
            "token:eyJ.injected"
        );
        client.close().await.unwrap();
    }
    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "the token is cached");
    assert_eq!(requests[0].user_id.as_deref(), Some("injected-app"));
    assert_eq!(requests[0].scope(), "https://database.example.com/.default");
}

/// Extended Protection with ironsql-async running TLS itself: the client binds its NTLM login to the proxy's
/// certificate (`tls-server-end-point`), which a proxy that requires channel binding accepts, in TDS 8.0 and 7.x.
#[tokio::test]
async fn async_client_binds_to_the_tls_certificate() {
    use ironsql_proxy::LoginAuthenticator;
    use ironsql_tokio::{SspiBackend, SspiCredentials, SspiPackage};
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let echo = Echo::default();
    let server = server(echo.clone());
    let upstream_config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let (tls, certificate) = tls_and_certificate();
    let config = TerminateConfig::new(upstream_config).with_tls(tls);
    let authenticator = LoginAuthenticator::new("PROXY")
        .with_windows_user("EXAMPLE", "alice", "Alice-Passw0rd")
        .with_channel_binding(&certificate, true);
    let mut listener = MemoryListener::bind();
    let address = listener.address();
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (config, authenticator) = (config.clone(), authenticator.clone());
            tokio::spawn(async move {
                let _ = terminate(client, &config, authenticator, ForwardAll).await;
            });
        }
    });

    let tls = ironsql_async::RustlsConnector::new(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    for mode in [EncryptionMode::Strict, EncryptionMode::On] {
        for binds in [true, false] {
            let mut client = client_config(&format!("127.0.0.1,{}", address.port()), mode, "", "");
            client.credentials = Credentials::Sspi(SspiCredentials {
                package: SspiPackage::Ntlm,
                backend: SspiBackend::Portable,
                username: String::from("EXAMPLE\\alice"),
                password: String::from("Alice-Passw0rd"),
                channel_binding: binds,
                ..SspiCredentials::default()
            });
            let options = ironsql_async::ConnectOptions {
                tls: Some(&tls),
                ..ironsql_async::ConnectOptions::default()
            };
            let stream = net::connect(address.port()).unwrap().compat();
            let result = ironsql_async::Client::connect(stream, client, options).await;
            match (binds, result) {
                (true, Ok(client)) => client.close().await.unwrap(),
                (false, Err(error)) => assert!(error.to_string().contains("18452"), "{mode:?}: {error}"),
                (binds, Err(error)) => panic!("{mode:?} binds={binds}: {error}"),
                (binds, Ok(_)) => panic!("{mode:?} binds={binds}: accepted without a binding"),
            }
        }
    }
}

/// Each side has the packet size its own encryption allows, and messages of any size cross both ways: a side in clear
/// text keeps large packets while the other one's fit in TLS records.
#[tokio::test]
async fn terminate_sizes_packets_for_each_side() {
    use EncryptionMode::{NotSupported, On, Strict};

    let echo = Echo::default();
    let server = server(echo.clone());
    for (client_side, server_side, client_size, server_size) in [
        (NotSupported, NotSupported, 32_767, 32_767),
        (NotSupported, On, 32_767, 16_383),
        (NotSupported, Strict, 32_767, 16_383),
        (On, NotSupported, 16_383, 16_383),
        (Strict, On, 16_383, 16_383),
    ] {
        for filter_responses in [false, true] {
            let case = format!("{client_side:?} to {server_side:?}, filter_responses={filter_responses}");
            let upstream = client_config(&address(&server), server_side, SERVER_USER, SERVER_PASSWORD);
            let mut config = TerminateConfig::new(upstream).with_tls(tls());
            config.filter_responses = filter_responses;
            let mut listener = MemoryListener::bind();
            let proxy = format!("127.0.0.1,{}", listener.address().port());
            tokio::spawn(async move {
                let client = listener.accept().await;
                let _ = terminate(client, &config, proxy_authenticator, ForwardAll).await;
            });

            let mut config = client_config(&proxy, client_side, PROXY_USER, PROXY_PASSWORD);
            config.packet_size = 32_767;
            let mut client = connect(config).await.unwrap();
            assert_eq!(client.connection_info().packet_size, client_size, "{case}");
            let seen = echo.login.lock().unwrap().clone().unwrap();
            assert_eq!(seen.packet_size, server_size, "{case}");
            for length in [2_048, 8_180, 16_384, 50_000] {
                let sql = "x".repeat(length);
                assert_eq!(scalar(&mut client, &sql).await, sql, "{case}");
            }
        }
    }
}

/// Forwards connections to `target`, and keeps what the clients send.
fn tap(target: std::net::SocketAddr) -> (String, Arc<Mutex<Vec<u8>>>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut listener = MemoryListener::bind();
    let address = format!("127.0.0.1,{}", listener.address().port());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&sent);
    tokio::spawn(async move {
        loop {
            let client = listener.accept().await;
            let (mut client_read, mut client_write) = tokio::io::split(client);
            let (mut server_read, mut server_write) = tokio::io::split(net::connect(target.port()).unwrap());
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                while let Ok(n @ 1..) = client_read.read(&mut buffer).await {
                    seen.lock().unwrap().extend_from_slice(&buffer[..n]);
                    if server_write.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = server_write.shutdown().await;
            });
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                let _ = client_write.shutdown().await;
            });
        }
    });
    (address, sent)
}

/// `true` when `sent` holds `text` in UTF-16, as TDS sends it.
fn in_clear_text(sent: &Mutex<Vec<u8>>, text: &str) -> bool {
    let text: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    sent.lock().unwrap().windows(text.len()).any(|window| window == text)
}

/// `Encrypt=Optional` encrypts the login packet only: a Microsoft Entra ID token, which follows it, would go in clear
/// text. The whole connection is encrypted instead, and without encryption the token is not sent.
#[tokio::test]
async fn entra_tokens_are_not_sent_in_clear_text() {
    use ironsql_tokio::{EntraCredentials, EntraMethod};
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    const MARKER: &str = "secret-token-";
    fn token() -> String {
        format!("eyJ.{}", MARKER.repeat(400))
    }
    struct Page;
    impl ironsql_async::TokenSource for Page {
        fn token(
            &self,
            _: ironsql_async::AuthenticationParameters,
        ) -> ironsql_async::LocalBoxFuture<'_, ironsql_async::Result<String>> {
            Box::pin(async { Ok(token()) })
        }
    }

    let echo = Echo::default();
    let server = server(echo.clone());
    let (address, sent) = tap(server.address());
    let tls = ironsql_async::RustlsConnector::new(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    for mode in [EncryptionMode::Off, EncryptionMode::NotSupported] {
        for later in [false, true] {
            let mut config = client_config(&address, mode, "", "");
            config.credentials = if later {
                Credentials::Entra(EntraCredentials {
                    method: EntraMethod::Interactive,
                    user_id: None,
                    password: None,
                })
            } else {
                Credentials::AccessToken(token())
            };
            let case = format!("{mode:?} later={later}");

            // ironsql-tokio.
            let result = Client::connect_over_with_token_provider(
                net::connect(config.port.unwrap()).unwrap(),
                config.clone(),
                |_| async { Ok(token()) },
            )
            .await;
            assert!(!in_clear_text(&sent, MARKER), "{case}, tokio");
            let encryption = result.map(|client| client.connection_info().encryption);
            if mode == EncryptionMode::Off {
                assert_eq!(encryption.unwrap(), NegotiatedEncryption::Full, "{case}, tokio");
            } else {
                assert!(
                    encryption.unwrap_err().to_string().contains("without encryption"),
                    "{case}"
                );
            }

            // ironsql-async.
            let port = address.rsplit(',').next().unwrap();
            let stream = net::connect(port.parse().unwrap()).unwrap().compat();
            let options = ironsql_async::ConnectOptions {
                tls: Some(&tls),
                token_source: Some(&Page),
                ..ironsql_async::ConnectOptions::default()
            };
            let result = ironsql_async::Client::connect(stream, config.clone(), options).await;
            assert!(!in_clear_text(&sent, MARKER), "{case}, async");
            assert_eq!(result.is_ok(), mode == EncryptionMode::Off, "{case}, async");

            // The proxy's side to the server.
            if later {
                continue;
            }
            let upstream = TerminateConfig::new(config).with_tls(tls_and_certificate().0);
            let mut listener = MemoryListener::bind();
            let proxy = format!("127.0.0.1,{}", listener.address().port());
            tokio::spawn(async move {
                let client = listener.accept().await;
                let _ = terminate(client, &upstream, proxy_authenticator, ForwardAll).await;
            });
            let client = client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD);
            assert_eq!(
                connect(client).await.is_ok(),
                mode == EncryptionMode::Off,
                "{case}, proxy"
            );
            assert!(!in_clear_text(&sent, MARKER), "{case}, proxy");
        }
    }
}

/// With login-only encryption, only the first packet of LOGIN7 is encrypted, and the others follow in clear text
/// ([MS-TDS] 3.2.5.3): SQL Server resets a connection that encrypts them too. To the server directly, through the
/// relay and through the terminating proxy.
#[tokio::test]
async fn long_login_with_login_only_encryption() {
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let echo = Echo::default();
    let server = server(echo.clone());
    let (relay, _) = relay_proxy(server.address(), RelayOptions::default());
    let (terminate, _) = terminating_proxy(&server, false);
    let tls = ironsql_async::RustlsConnector::new(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    for (target, user, password) in [
        (address(&server), SERVER_USER, SERVER_PASSWORD),
        (relay, SERVER_USER, SERVER_PASSWORD),
        (terminate, PROXY_USER, PROXY_PASSWORD),
    ] {
        let port = target.rsplit(',').next().unwrap();
        let (address, sent) = tap(format!("127.0.0.1:{port}").parse().unwrap());
        let mut config = client_config(&address, EncryptionMode::Off, user, password);
        // Three packets.
        config.application_name = format!("{}the end", "a".repeat(5_000));

        let mut client = connect(config.clone())
            .await
            .unwrap_or_else(|e| panic!("{user} {target}: {e}"));
        assert_eq!(client.connection_info().encryption, NegotiatedEncryption::LoginOnly);
        assert_eq!(scalar(&mut client, "SELECT 1").await, "SELECT 1");
        assert_eq!(
            echo.login.lock().unwrap().take().unwrap().app_name,
            config.application_name
        );
        assert!(in_clear_text(&sent, "the end"));
        assert!(!in_clear_text(&sent, user));
        sent.lock().unwrap().clear();

        let port = address.rsplit(',').next().unwrap();
        let stream = net::connect(port.parse().unwrap()).unwrap().compat();
        let options = ironsql_async::ConnectOptions {
            tls: Some(&tls),
            ..ironsql_async::ConnectOptions::default()
        };
        let client = ironsql_async::Client::connect(stream, config.clone(), options)
            .await
            .unwrap();
        assert_eq!(
            echo.login.lock().unwrap().take().unwrap().app_name,
            config.application_name
        );
        assert!(in_clear_text(&sent, "the end"));
        assert!(!in_clear_text(&sent, user));
        client.close().await.unwrap();

        // The password stays in the encrypted packet, or is not sent.
        config.workstation_id = "w".repeat(2_000);
        let error = connect(config).await.unwrap_err();
        assert!(error.to_string().contains("too long"), "{error}");
    }
}

/// The client is told the language of the session the server opened: session recovery would otherwise restore another
/// one. Its read-only intent reaches the server.
#[tokio::test]
async fn terminate_reports_the_language_and_passes_the_intent() {
    let echo = Echo::default();
    let mut server_config = ServerConfig {
        tls: Some(tls()),
        ..ServerConfig::default()
    };
    server_config.acceptor.default_language = String::from("Français");
    let server = MemoryServer::start(server_config, echo.clone());
    let (proxy, _) = terminating_proxy(&server, false);

    let mut config = client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD);
    let client = connect(config.clone()).await.unwrap();
    assert_eq!(client.connection_info().language.as_deref(), Some("Français"));
    assert!(!echo.login.lock().unwrap().take().unwrap().read_only);

    config.language = Some(String::from("Deutsch"));
    config.application_intent = ironsql_tokio::ApplicationIntent::ReadOnly;
    let client = connect(config).await.unwrap();
    assert_eq!(client.connection_info().language.as_deref(), Some("Deutsch"));
    assert!(echo.login.lock().unwrap().take().unwrap().read_only);
}

/// A client that leaves while the proxy logs in to the server: the login is abandoned at once, even without a
/// connection timeout, and the connection to the server closed.
#[tokio::test]
async fn terminate_notices_a_client_that_leaves_during_the_upstream_login() {
    use std::time::Duration;

    use tokio::io::AsyncReadExt as _;

    for mode in [EncryptionMode::NotSupported, EncryptionMode::Off, EncryptionMode::On] {
        // A server that accepts connections and never answers.
        let mut mute = MemoryListener::bind();
        let address = format!("127.0.0.1,{}", mute.address().port());
        let mut upstream = client_config(&address, EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
        upstream.connect_timeout = Duration::ZERO;
        let config = TerminateConfig::new(upstream).with_tls(tls());
        let mut listener = MemoryListener::bind();
        let proxy = format!("127.0.0.1,{}", listener.address().port());
        let served = tokio::spawn(async move {
            let client = listener.accept().await;
            terminate(client, &config, proxy_authenticator, ForwardAll)
                .await
                .is_ok()
        });

        let login = client_config(&proxy, mode, PROXY_USER, PROXY_PASSWORD);
        let client = tokio::spawn(connect(login));
        let mut upstream = mute.accept().await;
        client.abort();
        // The end may be a reset, an error.
        let _ = tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .unwrap_or_else(|_| panic!("{mode:?}: the proxy waits for the server"));
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), upstream.read_to_end(&mut rest))
            .await
            .unwrap_or_else(|_| panic!("{mode:?}: the connection to the server is left open"));
    }
}

/// A server that accepts the connection and never answers: the client learns it once the connect timeout is over.
#[tokio::test]
async fn terminate_gives_up_on_a_server_that_does_not_answer() {
    use std::time::Duration;

    let mut mute = MemoryListener::bind();
    let address = format!("127.0.0.1,{}", mute.address().port());
    let mut upstream = client_config(&address, EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    upstream.connect_timeout = Duration::from_millis(300);
    let config = TerminateConfig::new(upstream).with_tls(tls());
    let mut listener = MemoryListener::bind();
    let proxy = format!("127.0.0.1,{}", listener.address().port());
    let served = tokio::spawn(async move {
        let client = listener.accept().await;
        terminate(client, &config, proxy_authenticator, ForwardAll)
            .await
            .is_ok()
    });

    let login = client_config(&proxy, EncryptionMode::On, PROXY_USER, PROXY_PASSWORD);
    let client = tokio::spawn(connect(login));
    let _silent = mute.accept().await;
    let ended = tokio::time::timeout(Duration::from_secs(10), async { (client.await, served.await) });
    let (client, served) = ended.await.expect("the proxy waits for the server");
    assert!(client.unwrap().is_err());
    assert!(served.unwrap());
}

/// A client that stops halfway through its login does not hold a connection forever; the time the server takes is not
/// held against it.
#[tokio::test]
async fn terminate_gives_up_on_a_client_that_does_not_log_in() {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let server = server(Echo::default());
    let config = client_config(&address(&server), EncryptionMode::On, SERVER_USER, SERVER_PASSWORD);
    let mut config = TerminateConfig::new(config).with_tls(tls());
    config.login_timeout = Duration::from_millis(300);
    let prelogin = Message::new(
        ironsql_proxy::pdu::packet::PacketType::PreLogin,
        ironsql_proxy::pdu::encode_vec(&ironsql_proxy::pdu::prelogin::PreLogin::default()).unwrap(),
    )
    .to_packets(4096);
    // Nothing, part of PRELOGIN, no TLS handshake after it, part of a ClientHello.
    for sent in [&[][..], &prelogin[..10], &prelogin, &[0x16, 3, 1]] {
        let mut listener = MemoryListener::bind();
        let mut client = net::connect(listener.address().port()).unwrap();
        let accepted = listener.accept().await;
        client.write_all(sent).await.unwrap();
        let served = terminate(accepted, &config, proxy_authenticator, ForwardAll);
        let error = tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .unwrap_or_else(|_| panic!("still waiting after {} bytes", sent.len()))
            .unwrap_err();
        assert!(error.to_string().contains("did not log in in time"), "{error}");
        let mut rest = Vec::new();
        let _ = client.read_to_end(&mut rest).await;
    }
}

/// Forwards between `client` and `server`, and cuts both once `limit` bytes went from the client to the server
/// (`requests`) or back. Counts what passed.
async fn cut_after(
    client: DuplexStream,
    server: DuplexStream,
    requests: bool,
    limit: usize,
    passed: Arc<Mutex<usize>>,
) {
    async fn forward(
        mut from: impl tokio::io::AsyncRead + Unpin,
        mut to: impl tokio::io::AsyncWrite + Unpin,
        limit: Option<(usize, Arc<Mutex<usize>>)>,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut buffer = vec![0u8; 16 * 1024];
        while let Ok(read @ 1..) = from.read(&mut buffer).await {
            let length = match &limit {
                Some((limit, passed)) => read.min(limit - *passed.lock().unwrap()),
                None => read,
            };
            if to.write_all(&buffer[..length]).await.is_err() {
                break;
            }
            if let Some((limit, passed)) = &limit {
                *passed.lock().unwrap() += length;
                if *passed.lock().unwrap() == *limit {
                    break;
                }
            }
        }
    }

    let (client_read, client_write) = tokio::io::split(client);
    let (server_read, server_write) = tokio::io::split(server);
    let limit = Some((limit, passed));
    let (up, down) = if requests { (limit, None) } else { (None, limit) };
    tokio::select! {
        () = forward(client_read, server_write, up) => {}
        () = forward(server_read, client_write, down) => {}
    }
}

/// The connection of either side cut anywhere, in the login, a request or a response: the proxy ends, and so does the
/// client, without any time limit to help. In memory, where nothing else can hold a connection up.
#[tokio::test]
async fn terminate_ends_when_either_side_is_cut() {
    use std::time::Duration;

    /// Where to cut, spread over each exchange.
    const CUTS: usize = 32;

    /// The whole exchange, with the bytes that passed the cut and whether the client got to its end.
    async fn exchange(mode: EncryptionMode, client_side: bool, requests: bool, limit: usize) -> (usize, bool) {
        // Smaller than a request: writes wait for the other side too.
        const PIPE: usize = 4096;

        let case = format!("{mode:?} client_side={client_side} requests={requests} limit={limit}");
        let passed = Arc::new(Mutex::new(0));
        let (client_stream, near_client) = tokio::io::duplex(PIPE);
        let (near_server, server_stream) = tokio::io::duplex(PIPE);
        // The cut is on one side of the proxy, and the other side connects to it directly.
        let (proxy_client, proxy_upstream) = if client_side {
            let (cut, proxy_client) = tokio::io::duplex(PIPE);
            tokio::spawn(cut_after(near_client, cut, requests, limit, Arc::clone(&passed)));
            (proxy_client, near_server)
        } else {
            let (proxy_upstream, cut) = tokio::io::duplex(PIPE);
            tokio::spawn(cut_after(cut, near_server, requests, limit, Arc::clone(&passed)));
            (near_client, proxy_upstream)
        };
        tokio::spawn(async move {
            let config = ServerConfig {
                tls: Some(tls()),
                ..ServerConfig::default()
            };
            let _ = ironsql_server::serve_stream(server_stream, &config, Arc::new(Echo::default())).await;
        });
        let mut upstream = client_config("127.0.0.1", mode, SERVER_USER, SERVER_PASSWORD);
        upstream.connect_timeout = Duration::ZERO;
        let mut config = TerminateConfig::new(upstream).with_tls(tls());
        config.login_timeout = Duration::ZERO;
        let served = tokio::spawn(async move {
            let _ = ironsql_proxy::terminate_streams(
                proxy_client,
                proxy_upstream,
                &config,
                proxy_authenticator,
                ForwardAll,
            )
            .await;
        });

        let mut config = client_config("127.0.0.1", mode, PROXY_USER, PROXY_PASSWORD);
        config.connect_timeout = Duration::ZERO;
        let step = std::cell::Cell::new("connect");
        let client = async {
            let mut client = Client::connect_over(client_stream, config).await?;
            step.set("requests");
            // Several packets each way.
            client.execute(&"x".repeat(9_000), &[]).await?;
            client
                .rpc(RpcCall::new(RpcProc::Name("dbo.p".into())))
                .await?
                .into_execute_result()
                .await?;
            client
                .begin_transaction(ironsql_tokio::IsolationLevel::ReadCommitted)
                .await?;
            client.commit().await?;
            client.close().await
        };
        let done = tokio::time::timeout(Duration::from_secs(60), client)
            .await
            .unwrap_or_else(|_| panic!("{case}: the client hangs in {}", step.get()));
        tokio::time::timeout(Duration::from_secs(60), served)
            .await
            .unwrap_or_else(|_| panic!("{case}: the proxy hangs"))
            .unwrap();
        let passed = *passed.lock().unwrap();
        (passed, done.is_ok())
    }

    for mode in [
        EncryptionMode::NotSupported,
        EncryptionMode::Off,
        EncryptionMode::On,
        EncryptionMode::Strict,
    ] {
        for client_side in [true, false] {
            for requests in [true, false] {
                let (total, complete) = exchange(mode, client_side, requests, usize::MAX).await;
                assert!(complete, "{mode:?}");
                for point in 0..CUTS {
                    let limit = 1 + (total - 2) * point / CUTS;
                    let (_, complete) = exchange(mode, client_side, requests, limit).await;
                    assert!(
                        !complete,
                        "{mode:?} client_side={client_side} requests={requests} limit={limit}"
                    );
                }
            }
        }
    }
}
