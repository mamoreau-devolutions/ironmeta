//! A client, the proxy and the test server, connected in memory.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "../../ironsmb-testsuite/tests/e2e/loopback.rs"]
mod loopback;
#[path = "../../ironsmb-testsuite/tests/e2e/raw.rs"]
mod raw;

#[path = "../../ironsmb-testsuite/tests/e2e/kdc.rs"]
mod kdc;

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use ironsmb_proxy::{
    AllowAll, ClientPipe, Filter, InboundConfig, PipeInterceptor, PipeOpen, PipeService, Policy, Relay, RequestInfo,
    Verdict, Visibility, kerberos_users, ntlm_users, relay_streams, reoriginate, reoriginate_with_pipes,
};
use ironsmb_server::{KerberosService, Server, ServerConfig, ServerHandle, Share, User};
use ironsmb_tokio::connector::SspiPackage;
use ironsmb_tokio::pdu::copychunk::{CopyChunk, CopyChunkRequest, decode_resume_key};
use ironsmb_tokio::pdu::fscc::{AccessMask, CreateDisposition, ShareAccess, fsctl};
use ironsmb_tokio::pdu::{
    ChangeNotifyFlags, ChangeNotifyRequest, CloseFlags, CloseRequest, CloseResponse, Command, CompletionFilter,
    CreateRequest, CreateResponse, Dialect, FileId, Header, HeaderFlags, IoctlFlags, IoctlRequest, Message, NtStatus,
    ReadRequest, RequestBody, ResponseBody, TreeConnectRequest, TreeConnectResponse, ValidateNegotiateInfoRequest,
    chain_compound,
};
use ironsmb_tokio::{Client, ClientConfig, Credentials, Error, File, OpenOptions, Session};
use loopback::{connect_tcp, connected, tcp_pair};
use raw::RawClient;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const SERVER_USER: &str = "alice";
const SERVER_PASSWORD: &str = "Wonderland-2026";
const PROXY_USER: &str = "bob";
const PROXY_PASSWORD: &str = "Builder-2026";

struct Backend {
    data: TempDir,
    _other: TempDir,
    handle: ServerHandle,
}

impl Backend {
    /// A connection to the server in memory: that of a network has hiccups which look like failures of the proxy.
    fn connect(&self) -> DuplexStream {
        let (client, server) = tokio::io::duplex(1 << 20);
        self.handle.serve_stream(server, None);
        client
    }
}

async fn backend(customize: impl FnOnce(ServerConfig) -> ServerConfig) -> Backend {
    let data = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    std::fs::create_dir(data.path().join("docs")).unwrap();
    std::fs::write(data.path().join("docs").join("real.txt"), b"the real file").unwrap();
    std::fs::write(data.path().join("secret.txt"), b"secret").unwrap();
    let mut config = ServerConfig::default()
        .with_user(User::new(SERVER_USER, SERVER_PASSWORD))
        .with_share(Share::new("data", data.path()))
        .with_share(Share::new("other", other.path()));
    config.login_timeout = TIME_TO_LOG_IN_AT_LEISURE;
    let server = Server::bind("127.0.0.1:0", customize(config)).await.unwrap();
    Backend {
        data,
        _other: other,
        handle: server.spawn(),
    }
}

/// The longest a test waits for something that must happen: generous, so that a loaded machine slows the tests
/// down without failing them; it only bounds a hang.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the server and the proxy give a login: longer than any test runs, however slow the machine. The tests of
/// that limit set their own.
const TIME_TO_LOG_IN_AT_LEISURE: std::time::Duration = std::time::Duration::from_secs(3600);

/// `config` with a request timeout, kept by the proxy's own connections made from it: a request never answered
/// fails the test instead of hanging it.
fn patient(mut config: ClientConfig) -> ClientConfig {
    config.request_timeout.get_or_insert(PATIENCE);
    config
}

/// Waits for a proxy task to end, within [`PATIENCE`].
async fn finish<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(PATIENCE, task)
        .await
        .expect("the proxy ends with its client")
        .unwrap()
}

fn credentials(user: &str, password: &str) -> Credentials {
    Credentials::new(user, password).with_package(SspiPackage::Ntlm)
}

async fn open_session(
    stream: impl AsyncRead + AsyncWrite + Send + 'static,
    config: ClientConfig,
    user: &str,
    password: &str,
) -> ironsmb_tokio::Result<Session> {
    let client = Client::connect_stream(stream, "127.0.0.1", config).await?;
    client.authenticate(&credentials(user, password)).await
}

/// A relay proxy for one connection, and the client's end of it; the filter comes back through the join handle.
fn relay_proxy<F: Filter + 'static>(
    server: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    filter: F,
) -> (DuplexStream, tokio::task::JoinHandle<Option<F>>) {
    let (end, client) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        relay_streams(client, server, Relay::new(filter))
            .await
            .ok()
            .map(Relay::into_filter)
    });
    (end, task)
}

/// No request on a share is signed: SMB 3.1.1 signs TREE_CONNECT, which the relay then cannot answer.
fn unsigned() -> ClientConfig {
    ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_3_0_2))
    }
}

fn status(error: &Error) -> Option<NtStatus> {
    match error {
        Error::Status { status, .. } => Some(*status),
        _ => None,
    }
}

#[tokio::test]
async fn relay_enforces_a_policy_on_unsigned_sessions() {
    let backend = backend(|c| ServerConfig {
        require_signing: false,
        ..c
    })
    .await;
    let policy = Policy::new().allow_share("data").read_only();
    let (proxy, task) = relay_proxy(backend.connect(), policy);

    let session = open_session(proxy, unsigned(), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    let error = session.tree_connect("other").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");

    let tree = session.tree_connect("data").await.unwrap();
    assert_eq!(tree.read_file(r"docs\real.txt").await.unwrap(), b"the real file");
    // Many denials: each one goes to the server as an ECHO, so the credits stay in step.
    for i in 0..300 {
        let error = tree.write_file(&format!("new-{i}.txt"), b"x").await.unwrap_err();
        assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    }
    let error = tree.remove_file("secret.txt").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert_eq!(tree.read_file("secret.txt").await.unwrap(), b"secret");
    assert!(!backend.data.path().join("new-0.txt").exists());
    let names: Vec<String> = tree
        .list_directory("docs")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert!(names.contains(&"real.txt".to_owned()), "{names:?}");
    session.logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Opens `docs\alias.txt` as `docs\real.txt`, and counts what it saw.
#[derive(Default)]
struct Alias {
    seen: Arc<AtomicUsize>,
}

impl Filter for Alias {
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        self.seen.fetch_add(1, Ordering::Relaxed);
        match &request.body {
            Some(RequestBody::Create(create)) if create.name.eq_ignore_ascii_case(r"docs\alias.txt") => {
                assert_ne!(request.visibility, Visibility::Signed);
                let mut create = create.clone();
                create.name = r"docs\real.txt".to_owned();
                Verdict::Rewrite(RequestBody::Create(create))
            }
            _ => Verdict::Allow,
        }
    }
}

#[tokio::test]
async fn relay_rewrites_unsigned_requests() {
    let backend = backend(|c| ServerConfig {
        require_signing: false,
        ..c
    })
    .await;
    let seen = Arc::new(AtomicUsize::new(0));
    let (proxy, task) = relay_proxy(
        backend.connect(),
        Alias {
            seen: Arc::clone(&seen),
        },
    );
    let session = open_session(proxy, unsigned(), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    let tree = session.tree_connect("data").await.unwrap();
    assert_eq!(tree.read_file(r"docs\alias.txt").await.unwrap(), b"the real file");
    session.logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    assert!(seen.load(Ordering::Relaxed) > 4);
    backend.handle.shutdown().await;
}

#[tokio::test]
async fn relay_closes_on_a_denied_signed_request() {
    let backend = backend(|c| c).await;
    let (proxy, task) = relay_proxy(backend.connect(), Policy::new().allow_share("data").read_only());
    let session = open_session(proxy, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    let tree = session.tree_connect("data").await.unwrap();
    // Signed requests are read and allowed as they are.
    assert_eq!(tree.read_file(r"docs\real.txt").await.unwrap(), b"the real file");
    // Denying one cannot be answered with a signed error: the connection ends.
    let error = tree.write_file("new.txt", b"x").await.unwrap_err();
    assert_ne!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert!(tree.read_file(r"docs\real.txt").await.is_err());
    assert!(finish(task).await.is_some());
    assert!(!backend.data.path().join("new.txt").exists());
    backend.handle.shutdown().await;
}

#[tokio::test]
async fn relay_refuses_encrypted_sessions_unless_allowed() {
    let backend = backend(|c| ServerConfig {
        encrypt_sessions: true,
        ..c
    })
    .await;

    let (proxy, task) = relay_proxy(backend.connect(), Policy::new().allow_share("data"));
    let session = open_session(proxy, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    assert!(session.tree_connect("data").await.is_err());
    finish(task).await;

    let (proxy, task) = relay_proxy(backend.connect(), Policy::new().allow_share("data").allow_opaque(true));
    let session = open_session(proxy, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    let tree = session.tree_connect("data").await.unwrap();
    assert_eq!(tree.read_file(r"docs\real.txt").await.unwrap(), b"the real file");
    session.logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Counts the WRITE requests and READ responses it sees, and refuses frames it cannot read.
#[derive(Default)]
struct CountIo {
    writes: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
}

impl Filter for CountIo {
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        if let Some(RequestBody::Write(write)) = &request.body {
            assert!(!write.data.is_empty());
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        Verdict::Allow
    }

    fn on_opaque(&mut self, _frame: &ironsmb_proxy::OpaqueFrame) -> bool {
        false
    }

    fn on_response(&mut self, request: &RequestInfo, status: NtStatus) {
        if matches!(request.body, Some(RequestBody::Read(_))) && status == NtStatus::SUCCESS {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[tokio::test]
async fn relay_reads_compressed_frames() {
    let backend = backend(|mut c| {
        for share in &mut c.shares {
            share.compress_data = true;
        }
        c
    })
    .await;
    let writes = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let filter = CountIo {
        writes: Arc::clone(&writes),
        reads: Arc::clone(&reads),
    };
    let (proxy, task) = relay_proxy(backend.connect(), filter);
    let session = open_session(proxy, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    assert!(session.client().connection_info().compression.is_some());
    let tree = session.tree_connect("data").await.unwrap();
    assert!(tree.compresses_data());
    let data: Vec<u8> = b"relayed and compressed "
        .iter()
        .copied()
        .cycle()
        .take(1 << 20)
        .collect();
    tree.write_file("compressed.txt", &data).await.unwrap();
    assert_eq!(tree.read_file("compressed.txt").await.unwrap(), data);
    assert_eq!(std::fs::read(backend.data.path().join("compressed.txt")).unwrap(), data);
    session.logoff().await.unwrap();
    drop(tree);
    assert!(finish(task).await.is_some());
    assert!(writes.load(Ordering::Relaxed) >= 1);
    assert!(reads.load(Ordering::Relaxed) >= 1);
    backend.handle.shutdown().await;
}

/// A terminating proxy for one connection: clients authenticate as the proxy's user, the proxy as the server's.
fn terminating_proxy<F: Filter + 'static>(
    server: DuplexStream,
    inbound: InboundConfig,
    filter: F,
) -> (DuplexStream, tokio::task::JoinHandle<F>) {
    let (end, client) = tokio::io::duplex(1 << 20);
    let inbound = Arc::new(inbound);
    let task = tokio::spawn(async move {
        // Credential injection: the proxy's own session to the server, encrypted.
        let config = ClientConfig {
            encryption: ironsmb_tokio::EncryptionMode::Required,
            ..patient(ClientConfig::default())
        };
        let outbound = open_session(server, config, SERVER_USER, SERVER_PASSWORD)
            .await
            .unwrap();
        reoriginate(client, outbound, inbound, filter).await.unwrap()
    });
    (end, task)
}

fn inbound() -> InboundConfig {
    let mut inbound = InboundConfig::new(ntlm_users(vec![User::new(PROXY_USER, PROXY_PASSWORD)], "PROXY"));
    inbound.login_timeout = TIME_TO_LOG_IN_AT_LEISURE;
    inbound
}

#[tokio::test]
async fn reoriginate_injects_credentials_and_filters_encrypted_sessions() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_share("data").allow_path_prefix("docs");
    let (proxy, task) = terminating_proxy(backend.connect(), inbound().with_encrypted_sessions(true), policy);

    // The client knows only the proxy's account.
    let session = open_session(proxy, patient(ClientConfig::default()), PROXY_USER, PROXY_PASSWORD)
        .await
        .unwrap();
    assert!(session.is_encrypted());
    let error = session.tree_connect("other").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    let tree = session.tree_connect("data").await.unwrap();
    assert_eq!(tree.read_file(r"docs\real.txt").await.unwrap(), b"the real file");

    // Denials leave the connection up: the proxy answers them itself.
    let error = tree.read_file("secret.txt").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i: u32| (i % 251) as u8).collect();
    tree.write_file(r"docs\big.bin", &big).await.unwrap();
    assert_eq!(tree.read_file(r"docs\big.bin").await.unwrap(), big);
    assert_eq!(
        std::fs::read(backend.data.path().join("docs").join("big.bin")).unwrap(),
        big
    );
    let names: Vec<String> = tree
        .list_directory("docs")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.file_name)
        .collect();
    assert!(names.contains(&"big.bin".to_owned()), "{names:?}");
    tree.remove_file(r"docs\big.bin").await.unwrap();
    session.logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A ticket gets the proxy's session, and so the target's credentials, only for a user of the proxy in the same realm.
#[tokio::test(flavor = "multi_thread")]
async fn reoriginate_checks_the_realm_of_kerberos_clients() {
    for (realm, domain, accepted) in [
        ("EXAMPLE.COM", None, true),
        ("OTHER.COM", Some("example.com"), true),
        ("OTHER.COM", None, false),
        ("EXAMPLE.COM", Some("OTHER.COM"), false),
    ] {
        let backend = backend(|c| c).await;
        let kdc = kdc::TestKdc::new("EXAMPLE.COM");
        let spn = format!("cifs/{}", kdc::SERVICE_HOST);
        let service = KerberosService::with_key(&spn, realm, kdc.service_key());
        let user = User {
            domain: domain.map(str::to_owned),
            ..User::new(kdc::USER, "unrelated")
        };
        let inbound = InboundConfig::new(kerberos_users(vec![user], service, "PROXY"));
        let policy = Policy::new().allow_any_share();
        let (proxy, task) = terminating_proxy(backend.connect(), inbound, policy);
        let credentials = Credentials {
            domain: Some("EXAMPLE.COM".to_owned()),
            kdc_url: Some(kdc::URL.to_owned()),
            spn: Some(spn),
            ..Credentials::new(kdc::USER, kdc::PASSWORD).with_package(SspiPackage::Kerberos)
        };
        let client = Client::connect_stream(proxy, "127.0.0.1", patient(ClientConfig::default()))
            .await
            .unwrap()
            .with_network_client(Arc::new(kdc));
        let session = client.authenticate(&credentials).await;
        if accepted {
            let tree = session.unwrap().tree_connect("data").await.unwrap();
            assert_eq!(tree.read_file(r"docs\real.txt").await.unwrap(), b"the real file");
        } else {
            let error = session.unwrap_err();
            assert!(error.to_string().contains("LOGON_FAILURE"), "{error}");
        }
        task.abort();
        backend.handle.shutdown().await;
    }
}

#[tokio::test]
async fn reoriginate_rejects_unknown_users() {
    let backend = backend(|c| c).await;
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), Policy::new().allow_any_share());
    // The server's own account is not one of the proxy's.
    let error = open_session(proxy, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("LOGON_FAILURE"), "{error}");
    task.abort();
    backend.handle.shutdown().await;
}

#[tokio::test]
async fn reoriginate_serves_every_dialect() {
    let backend = backend(|c| c).await;
    for dialect in Dialect::ALL {
        let (proxy, task) = terminating_proxy(backend.connect(), inbound(), Policy::new().allow_any_share());
        let config = patient(ClientConfig::default()).with_dialect_range(dialect, dialect);
        let session = open_session(proxy, config, PROXY_USER, PROXY_PASSWORD).await.unwrap();
        assert_eq!(session.client().dialect(), dialect);
        let tree = session.tree_connect("data").await.unwrap();
        assert_eq!(
            tree.read_file(r"docs\real.txt").await.unwrap(),
            b"the real file",
            "{dialect:?}"
        );
        session.logoff().await.unwrap();
        drop(tree);
        finish(task).await;
    }
    backend.handle.shutdown().await;
}

#[tokio::test]
async fn reoriginate_goes_async_and_cancels() {
    use ironsmb_tokio::pdu::CompletionFilter;

    let backend = backend(|c| c).await;
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), Policy::new().allow_any_share());
    let session = open_session(proxy, patient(ClientConfig::default()), PROXY_USER, PROXY_PASSWORD)
        .await
        .unwrap();
    let tree = session.tree_connect("data").await.unwrap();

    // A change notification outlasts the interim delay: the client gets STATUS_PENDING, then the changes.
    let watcher = tree.watch("docs", CompletionFilter::FILE_NAME, false).await.unwrap();
    let writer = tree.clone();
    let changes = tokio::join!(watcher.next(), async move {
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        writer.write_file(r"docs\new.txt", b"new").await.unwrap();
    })
    .0
    .unwrap();
    assert!(
        changes.changes.iter().any(|c| c.file_name == "new.txt"),
        "{:?}",
        changes.changes
    );

    // Dropping a pending notification cancels it, through the proxy to the server; the session goes on.
    let pending = tokio::time::timeout(std::time::Duration::from_millis(800), watcher.next()).await;
    assert!(pending.is_err());
    watcher.close().await.unwrap();
    assert_eq!(tree.read_file(r"docs\new.txt").await.unwrap(), b"new");
    session.logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.3: Windows clients begin in SMB1.
#[tokio::test]
async fn smb1_negotiates_smb2() {
    let backend = backend(|c| c).await;
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), Policy::new().allow_share("data"));
    let mut client = RawClient::connect_from_smb1(proxy, patient(ClientConfig::default())).await;
    client.authenticate(&credentials(PROXY_USER, PROXY_PASSWORD)).await;
    let header = client.header(Command::Echo);
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_some());
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// The refusal of a reauthentication is protected like any other response of the session: the client learns why.
#[tokio::test]
async fn refused_reauthentications_say_why() {
    let backend = backend(|c| c).await;
    for encrypted in [false, true] {
        let policy = Policy::new().allow_share("data");
        let inbound = inbound().with_encrypted_sessions(encrypted);
        let (proxy, task) = terminating_proxy(backend.connect(), inbound, policy);
        let session = open_session(proxy, patient(ClientConfig::default()), PROXY_USER, PROXY_PASSWORD)
            .await
            .unwrap();
        let error = session.reauthenticate().await.unwrap_err();
        assert_eq!(error.status(), Some(NtStatus::REQUEST_NOT_ACCEPTED), "{error}");
        drop(session);
        finish(task).await;
    }
    backend.handle.shutdown().await;
}

/// The lab server of the live tests (`IRONSMB_TEST_SERVER`, `IRONSMB_TEST_SHARE`, `IRONSMB_TEST_USER`,
/// `IRONSMB_TEST_PASSWORD`, as in ironsmb-testsuite), if set.
fn live_target() -> Option<(String, String, String, Credentials)> {
    let server = std::env::var("IRONSMB_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    let share = std::env::var("IRONSMB_TEST_SHARE").expect("IRONSMB_TEST_SHARE");
    let user = std::env::var("IRONSMB_TEST_USER").expect("IRONSMB_TEST_USER");
    let password = std::env::var("IRONSMB_TEST_PASSWORD").expect("IRONSMB_TEST_PASSWORD");
    let mut credentials = Credentials::new(&user, &password).with_package(SspiPackage::Ntlm);
    credentials.backend = ironsmb_tokio::connector::SspiBackend::Portable;
    let address = if server.contains(':') {
        server.clone()
    } else {
        format!("{server}:445")
    };
    Some((address, server, share, credentials))
}

/// The most a proxy takes to end after a client that has all its answers: it waits longer for those that have not.
const LEAVING: std::time::Duration = std::time::Duration::from_secs(3);

/// Through the proxy to a real server: relayed as is (signed sessions pass, the policy allows the share), then
/// terminated, the client authenticating as the proxy's user and the proxy as the lab user over encryption, with a
/// read-only policy.
#[tokio::test]
async fn live_relay_and_termination() {
    let Some((address, host, share, credentials)) = live_target() else {
        return;
    };
    let resolved = tokio::net::lookup_host(address.as_str()).await.unwrap().next().unwrap();
    let marker = format!("ironsmb-proxy-{}.txt", std::process::id());

    // Relay: byte for byte, the client's own signed session.
    let (proxy, task) = relay_proxy(
        TcpStream::connect(resolved).await.unwrap(),
        Policy::new().allow_share(&share),
    );
    let client = Client::connect_stream(proxy, &host, patient(ClientConfig::default()))
        .await
        .unwrap();
    let session = client.authenticate(&credentials).await.unwrap();
    let tree = session.tree_connect(&share).await.unwrap();
    tree.write_file(&marker, b"through the relay").await.unwrap();
    assert_eq!(tree.read_file(&marker).await.unwrap(), b"through the relay");
    let large: Vec<u8> = (0..32_000_017_u32)
        .map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()[3])
        .collect();
    let large_file = format!("large-{marker}");
    tree.write_file(&large_file, &large).await.unwrap();
    assert!(tree.read_file(&large_file).await.unwrap() == large);
    assert!(
        tree.list_directory("")
            .await
            .unwrap()
            .iter()
            .any(|e| e.file_name == marker)
    );
    session.logoff().await.unwrap();
    drop((tree, client));
    let left = std::time::Instant::now();
    assert!(finish(task).await.is_some());
    assert!(left.elapsed() < LEAVING, "the relay took {:?} to end", left.elapsed());

    // Termination: the proxy's own encrypted session to the server; this one may only read.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let inbound = Arc::new(inbound());
    let upstream_credentials = credentials.clone();
    let upstream_host = host.clone();
    let upstream_share = share.clone();
    let task = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let config = ClientConfig {
            encryption: ironsmb_tokio::EncryptionMode::Required,
            ..patient(ClientConfig::default())
        };
        let outbound = Client::connect(resolved, &upstream_host, config)
            .await
            .unwrap()
            .authenticate(&upstream_credentials)
            .await
            .unwrap();
        reoriginate(
            client,
            outbound,
            inbound,
            Policy::new().allow_share(&upstream_share).read_only(),
        )
        .await
        .unwrap()
    });
    let session = open_session(
        TcpStream::connect(proxy).await.unwrap(),
        patient(ClientConfig::default()),
        PROXY_USER,
        PROXY_PASSWORD,
    )
    .await
    .unwrap();
    let tree = session.tree_connect(&share).await.unwrap();
    assert_eq!(tree.read_file(&marker).await.unwrap(), b"through the relay");
    let error = tree.write_file(&marker, b"denied").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert!(tree.read_file(&large_file).await.unwrap() == large);
    session.logoff().await.unwrap();
    drop(tree);
    let left = std::time::Instant::now();
    finish(task).await;
    assert!(left.elapsed() < LEAVING, "the proxy took {:?} to end", left.elapsed());

    // Clean up directly.
    let session = Client::connect(resolved, &host, patient(ClientConfig::default()))
        .await
        .unwrap()
        .authenticate(&credentials)
        .await
        .unwrap();
    let tree = session.tree_connect(&share).await.unwrap();
    tree.remove_file(&marker).await.unwrap();
    tree.remove_file(&large_file).await.unwrap();
}

/// Under path prefixes, a rename or a hard link may not name a path outside them, and no path may climb with
/// `..` (servers like Samba resolve it): the proxy refuses both itself.
#[tokio::test]
async fn path_prefixes_hold_for_renames_and_dot_dot() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_share("data").allow_path_prefix("docs");
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let session = open_session(proxy, patient(ClientConfig::default()), PROXY_USER, PROXY_PASSWORD)
        .await
        .unwrap();
    let tree = session.tree_connect("data").await.unwrap();

    let error = tree.rename(r"docs\real.txt", "secret.txt", true).await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert_eq!(
        std::fs::read(backend.data.path().join("secret.txt")).unwrap(),
        b"secret"
    );
    tree.rename(r"docs\real.txt", r"docs\renamed.txt", false).await.unwrap();

    // Our client refuses `..` itself; another client's CREATE reaches the policy.
    let mut policy = Policy::new().allow_share("data").allow_path_prefix("docs");
    for (name, allowed) in [
        (r"docs\..\secret.txt", false),
        (r"docs\...\secret.txt", false),
        (r"docs\.. \secret.txt", false),
        (r"docs\..a\b.txt", true),
    ] {
        let request = RequestInfo {
            command: Command::Create,
            message_id: 1,
            session_id: 1,
            tree_id: 1,
            share: Some(r"\\server\data".to_owned()),
            path: Some(name.to_owned()),
            dfs: false,
            dfs_share: false,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(RequestBody::Create(CreateRequest {
                name: name.to_owned(),
                ..Default::default()
            })),
        };
        assert_eq!(policy.on_request(&request) == Verdict::Allow, allowed, "{name}");
    }
    session.logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// `deny_command` never applies to CANCEL: a CANCEL carries the MessageId of the request it cancels, so an error
/// answered in its place would be taken for that request's response.
#[test]
fn cancel_is_never_denied() {
    let mut policy = Policy::new().allow_any_share().deny_command(Command::Cancel);
    let request = RequestInfo {
        command: Command::Cancel,
        message_id: 7,
        session_id: 1,
        tree_id: 1,
        share: None,
        path: None,
        dfs: false,
        dfs_share: false,
        file_id: None,
        visibility: Visibility::Clear,
        body: Some(RequestBody::Cancel),
    };
    assert_eq!(policy.on_request(&request), Verdict::Allow);
}

/// [MS-SMB2] 3.3.5.3 lets an SMB1 NEGOTIATE open an SMB2 connection. Any other SMB1 message is something the filter
/// cannot read: a policy that refuses opaque frames must not let it through.
#[test]
fn relay_does_not_forward_smb1_past_the_filter() {
    let mut smb1 = b"\xFFSMB".to_vec();
    smb1.push(0x72);
    smb1.resize(64, 0);
    let mut relay = Relay::new(Policy::new());
    let output = relay.from_client(&smb1).unwrap();
    assert!(!output.close);
    assert_eq!(output.to_server, [smb1.clone()]);
    // SMB_COM_TREE_CONNECT_ANDX.
    smb1[4] = 0x75;
    let output = relay.from_client(&smb1).unwrap();
    assert!(output.close);
    assert!(output.to_server.is_empty());
}

/// A hand-made client of the terminating proxy, connected to the `data` share.
async fn raw_client(proxy: DuplexStream) -> (RawClient, u32) {
    raw_client_of(proxy, PROXY_USER, PROXY_PASSWORD).await
}

async fn raw_client_of(stream: impl raw::Stream + 'static, user: &str, password: &str) -> (RawClient, u32) {
    let mut client = RawClient::connect(stream, patient(ClientConfig::default())).await;
    client.authenticate(&credentials(user, password)).await;
    let header = client.header(Command::TreeConnect);
    let body = RequestBody::TreeConnect(TreeConnectRequest {
        flags: 0,
        path: r"\\localhost\data".to_owned(),
    });
    client.send_encrypted(vec![(header, body)]).await;
    let response = finals(&mut client, 1).await.remove(0);
    assert_eq!(response.header.status, NtStatus::SUCCESS);
    (client, response.header.tree_id)
}

/// The next `count` final responses, by message id.
async fn finals(client: &mut RawClient, count: usize) -> Vec<Message<ResponseBody>> {
    let mut responses = Vec::new();
    while responses.len() < count {
        let messages = client.receive().await.expect("the connection goes on");
        responses.extend(messages.into_iter().filter(|m| m.header.status != NtStatus::PENDING));
    }
    responses.sort_by_key(|m| m.header.message_id);
    responses
}

fn on_tree(client: &mut RawClient, tree_id: u32, command: Command, related: bool) -> Header {
    let mut header = client.header(command);
    header.tree_id = tree_id;
    if related {
        header.flags |= HeaderFlags::RELATED_OPERATIONS;
    }
    header
}

fn create(name: &str) -> RequestBody {
    RequestBody::Create(CreateRequest {
        desired_access: AccessMask::GENERIC_READ,
        share_access: ShareAccess::READ | ShareAccess::WRITE | ShareAccess::DELETE,
        create_disposition: CreateDisposition::OPEN,
        name: name.to_owned(),
        ..CreateRequest::default()
    })
}

fn close(file_id: FileId) -> RequestBody {
    RequestBody::Close(CloseRequest {
        flags: CloseFlags::empty(),
        file_id,
    })
}

fn read(file_id: FileId, offset: u64) -> RequestBody {
    RequestBody::Read(ReadRequest {
        file_id,
        offset,
        length: 100,
        ..ReadRequest::default()
    })
}

fn statuses(responses: &[Message<ResponseBody>]) -> Vec<NtStatus> {
    responses.iter().map(|m| m.header.status).collect()
}

/// A related call after one that failed goes on, unless that was the CREATE: the CLOSE of a CREATE, READ, CLOSE
/// chain is made even when the READ is past the end, or the handle would stay open on the server.
#[tokio::test]
async fn a_failed_read_does_not_fail_the_close_after_it() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let chain = vec![
        (
            on_tree(&mut client, tree, Command::Create, false),
            create(r"docs\real.txt"),
        ),
        (
            on_tree(&mut client, tree, Command::Read, true),
            read(FileId::RELATED, 1 << 20),
        ),
        (on_tree(&mut client, tree, Command::Close, true), close(FileId::RELATED)),
    ];
    client.send_encrypted(chain).await;
    let responses = finals(&mut client, 3).await;
    assert_eq!(
        statuses(&responses),
        [NtStatus::SUCCESS, NtStatus::END_OF_FILE, NtStatus::SUCCESS]
    );
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A chain that starts with a request naming a handle: the related requests after it mean that handle.
#[tokio::test]
async fn related_calls_use_the_handle_the_first_one_names() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let header = on_tree(&mut client, tree, Command::Create, false);
    client.send_encrypted(vec![(header, create(r"docs\real.txt"))]).await;
    let ResponseBody::Create(opened) = finals(&mut client, 1).await.remove(0).body else {
        panic!("CREATE response expected");
    };
    let chain = vec![
        (
            on_tree(&mut client, tree, Command::Read, false),
            read(opened.file_id, 0),
        ),
        (on_tree(&mut client, tree, Command::Close, true), close(FileId::RELATED)),
    ];
    client.send_encrypted(chain).await;
    let responses = finals(&mut client, 2).await;
    assert_eq!(statuses(&responses), [NtStatus::SUCCESS, NtStatus::SUCCESS]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Watches `docs` in a compound that closes it afterwards; returns the `AsyncId` of the pending CHANGE_NOTIFY.
async fn pending_watch(client: &mut RawClient, tree: u32) -> u64 {
    let notify = RequestBody::ChangeNotify(ChangeNotifyRequest {
        flags: ChangeNotifyFlags::empty(),
        output_buffer_length: 4096,
        file_id: FileId::RELATED,
        completion_filter: CompletionFilter::FILE_NAME,
    });
    let chain = vec![
        (on_tree(client, tree, Command::Create, false), create("docs")),
        (on_tree(client, tree, Command::ChangeNotify, true), notify),
        (on_tree(client, tree, Command::Close, true), close(FileId::RELATED)),
    ];
    client.send_encrypted(chain).await;
    loop {
        for message in client.receive().await.expect("the connection goes on") {
            if message.header.status == NtStatus::PENDING {
                return message.header.async_id;
            }
            assert_eq!(message.header.status, NtStatus::SUCCESS);
        }
    }
}

/// CANCEL ends one call of a compound; the ones after it are still made and answered.
#[tokio::test]
async fn cancelling_one_call_of_a_compound_leaves_the_others() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let async_id = pending_watch(&mut client, tree).await;
    let mut cancel = Header::new(Command::Cancel);
    cancel.session_id = client.session_id;
    cancel.flags |= HeaderFlags::ASYNC_COMMAND;
    cancel.async_id = async_id;
    client.send_encrypted(vec![(cancel, RequestBody::Cancel)]).await;
    let responses = finals(&mut client, 2).await;
    assert_eq!(statuses(&responses), [NtStatus::CANCELLED, NtStatus::SUCCESS]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A CANCEL that catches a CLOSE before its turn does not leave the handle open on the server: the client, which has
/// given it up, will not close it again.
#[tokio::test]
async fn a_close_is_not_cancelled() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let async_id = pending_watch(&mut client, tree).await;
    let mut cancel_close = Header::new(Command::Cancel);
    cancel_close.session_id = client.session_id;
    cancel_close.message_id = client.header(Command::Echo).message_id - 1;
    let mut cancel_watch = Header::new(Command::Cancel);
    cancel_watch.session_id = client.session_id;
    cancel_watch.flags |= HeaderFlags::ASYNC_COMMAND;
    cancel_watch.async_id = async_id;
    client.send_encrypted(vec![(cancel_close, RequestBody::Cancel)]).await;
    client.send_encrypted(vec![(cancel_watch, RequestBody::Cancel)]).await;
    let responses = finals(&mut client, 2).await;
    assert_eq!(statuses(&responses), [NtStatus::CANCELLED, NtStatus::SUCCESS]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// The proxy gives its filter back when the client leaves with a call still pending.
#[tokio::test]
async fn reoriginate_ends_cleanly_with_a_call_pending() {
    let backend = backend(|c| c).await;
    for _ in 0..20 {
        let policy = Policy::new().allow_any_share();
        let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
        let (mut client, tree) = raw_client(proxy).await;
        pending_watch(&mut client, tree).await;
        drop(client);
        // Panics when `reoriginate` returns an error.
        finish(task).await;
    }
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.2.3: a client that spends credits it was not granted is ended.
#[tokio::test]
async fn reoriginate_ends_clients_that_overspend_credits() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, _) = raw_client(proxy).await;
    let mut header = client.header(Command::Echo);
    header.credit_charge = u16::MAX;
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_none(), "credits it was not granted");
    finish(task).await;
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.2.1.1: an encrypted request names the session whose key decrypted it.
#[tokio::test]
async fn reoriginate_ends_clients_that_mix_sessions() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, _) = raw_client(proxy).await;
    let mut header = client.header(Command::Echo);
    header.session_id += 1;
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(
        client.receive().await.is_none(),
        "another session than the one that encrypts"
    );
    finish(task).await;
    backend.handle.shutdown().await;
}

/// In a DFS operation, a DFS share takes `server\share` off the name: the path prefixes apply to what is left.
#[test]
fn path_prefixes_hold_for_dfs_names() {
    let mut policy = Policy::new().allow_share("data").allow_path_prefix("docs");
    let mut decide = |name: &str, dfs: bool| {
        let request = RequestInfo {
            command: Command::Create,
            message_id: 1,
            session_id: 1,
            tree_id: 1,
            share: Some(r"\\files\data".to_owned()),
            path: Some(name.to_owned()),
            dfs,
            dfs_share: dfs,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(create(name)),
        };
        policy.on_request(&request) == Verdict::Allow
    };
    assert!(decide(r"docs\real.txt", false));
    assert!(decide(r"files\data\docs\real.txt", true));
    assert!(!decide(r"docs\data\secret.txt", true), "secret.txt for a DFS share");
    assert!(!decide(r"files\data\secret.txt", true));
    assert!(
        !decide(r"elsewhere\folder\docs\real.txt", true),
        "as it is for another share"
    );
}

/// A DFS name on a share that the server did not call a DFS one: the server may open the name as it is.
#[test]
fn path_prefixes_hold_for_dfs_names_on_other_shares() {
    let mut policy = Policy::new().allow_share("data").allow_path_prefix("docs");
    let mut decide = |dfs_share: bool| {
        let name = r"archive\data\docs\real.txt";
        let request = RequestInfo {
            command: Command::Create,
            message_id: 1,
            session_id: 1,
            tree_id: 1,
            share: Some(r"\\files\data".to_owned()),
            path: Some(name.to_owned()),
            dfs: true,
            dfs_share,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(create(name)),
        };
        policy.on_request(&request) == Verdict::Allow
    };
    assert!(decide(true));
    assert!(!decide(false));
}

/// Servers may not agree on the share of a path with more than two parts: some take the second one, others the last.
#[test]
fn policy_refuses_odd_share_paths() {
    let connect = |policy: Policy, path: &str| {
        let mut policy = policy;
        let request = RequestInfo {
            command: Command::TreeConnect,
            message_id: 1,
            session_id: 1,
            tree_id: 0,
            share: Some(path.to_owned()),
            path: None,
            dfs: false,
            dfs_share: false,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(RequestBody::TreeConnect(TreeConnectRequest {
                flags: 0,
                path: path.to_owned(),
            })),
        };
        policy.on_request(&request) == Verdict::Allow
    };
    for policy in [Policy::new().allow_share("data"), Policy::new().allow_any_share()] {
        assert!(connect(policy.clone(), r"\\files\data"));
        for path in [
            r"\\files\data\secret",
            r"\\files\data\",
            r"\\files",
            r"\\files\data/secret",
            "data",
        ] {
            assert!(!connect(policy.clone(), path), "{path}");
        }
    }
}

/// [MS-SMB2] 3.3.6.3: a connection on which nobody logs in ends at the limit; one with a session stays, however quiet.
/// The limit is far longer than any login takes, and its time passes only once these are done.
#[tokio::test]
async fn reoriginate_ends_connections_without_a_login() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(3600);
    let backend = backend(|c| c).await;
    let inbound = || {
        let mut inbound = inbound();
        inbound.login_timeout = LIMIT;
        inbound
    };
    let policy = Policy::new().allow_any_share();
    let (proxy, serving) = terminating_proxy(backend.connect(), inbound(), policy.clone());
    let (mut logged_in, _) = raw_client(proxy).await;

    let (_silent, silent) = terminating_proxy(backend.connect(), inbound(), policy.clone());
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let mut half_way = RawClient::connect(proxy, patient(ClientConfig::default())).await;
    let started = half_way
        .start_sessions(&credentials(PROXY_USER, PROXY_PASSWORD), 1)
        .await;
    assert_eq!(started, 1);

    // The clock jumps to the next timer whenever there is nothing else to do.
    tokio::time::pause();
    tokio::time::sleep(LIMIT / 2).await;
    assert!(!silent.is_finished() && !task.is_finished(), "ended before the limit");
    tokio::time::sleep(LIMIT / 2).await;
    finish(silent).await;
    finish(task).await;
    tokio::time::resume();

    let header = logged_in.header(Command::Echo);
    logged_in.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert_eq!(statuses(&finals(&mut logged_in, 1).await), [NtStatus::SUCCESS]);
    drop(logged_in);
    finish(serving).await;
    backend.handle.shutdown().await;
}

/// Clients that never log in, and do not close, end with the time to log in: the proxy does not wait for them any
/// longer, as it does for others. Until then their futures run, for the limit that a caller sets on connections.
#[tokio::test]
async fn reoriginate_does_not_wait_for_clients_without_a_login() {
    const TIME_TO_LOG_IN: std::time::Duration = std::time::Duration::from_millis(500);
    let backend = backend(|c| c).await;
    let outbound = open_session(
        backend.connect(),
        patient(ClientConfig::default()),
        SERVER_USER,
        SERVER_PASSWORD,
    )
    .await
    .unwrap();
    let mut inbound = inbound();
    inbound.login_timeout = TIME_TO_LOG_IN;
    let inbound = Arc::new(inbound);
    let started = std::time::Instant::now();
    let mut clients = Vec::new();
    let mut tasks = Vec::new();
    for _ in 0..40 {
        let (client, end) = tokio::io::duplex(1 << 16);
        clients.push(client);
        let (outbound, inbound) = (outbound.clone(), Arc::clone(&inbound));
        tasks.push(tokio::spawn(async move {
            reoriginate(end, outbound, inbound, Policy::new()).await.is_ok()
        }));
    }
    for task in tasks {
        assert!(finish(task).await);
    }
    let took = started.elapsed();
    assert!(
        took >= TIME_TO_LOG_IN && took < std::time::Duration::from_secs(4),
        "{took:?}"
    );
    for mut client in clients {
        assert_eq!(client.read(&mut [0; 16]).await.unwrap(), 0, "closed");
    }
    backend.handle.shutdown().await;
}

/// The CLOSE requests that were answered.
#[derive(Default)]
struct CountCloses(usize);

impl Filter for CountCloses {
    fn on_response(&mut self, request: &RequestInfo, status: NtStatus) {
        if request.command == Command::Close && status == NtStatus::SUCCESS {
            self.0 += 1;
        }
    }
}

/// A dropped file is closed in the background, which keeps the connection until the server answered, even when
/// everything else of the client is dropped with it.
#[tokio::test]
async fn dropped_files_are_closed_before_their_connection() {
    const FILES: usize = 20;
    let backend = backend(|c| ServerConfig {
        require_signing: false,
        ..c
    })
    .await;
    let (proxy, task) = relay_proxy(backend.connect(), CountCloses::default());
    let session = open_session(proxy, unsigned(), SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    let tree = session.tree_connect("data").await.unwrap();
    let mut files = Vec::new();
    for index in 0..FILES {
        let options = OpenOptions::new().write(true).create(true);
        files.push(tree.open(&format!("{index}.txt"), &options).await.unwrap());
    }
    drop((files, tree, session));
    assert_eq!(finish(task).await.unwrap().0, FILES);
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.2.3: a message id is good for one request.
#[tokio::test]
async fn reoriginate_ends_clients_that_replay_a_message() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, _) = raw_client(proxy).await;
    let header = client.header(Command::Echo);
    client.send_encrypted(vec![(header.clone(), RequestBody::Echo)]).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::SUCCESS]);
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_none(), "the same message again");
    finish(task).await;
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.2.5: a request pays for the payload it moves.
#[tokio::test]
async fn reoriginate_refuses_undercharged_requests() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let header = on_tree(&mut client, tree, Command::Read, false);
    let body = RequestBody::Read(ReadRequest {
        length: 65537,
        ..ReadRequest::default()
    });
    client.send_encrypted(vec![(header, body)]).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::INVALID_PARAMETER]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Sessions nobody authenticated do not pile up in the proxy.
#[tokio::test]
async fn reoriginate_limits_sessions_being_set_up() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let mut client = RawClient::connect(proxy, patient(ClientConfig::default())).await;
    let started = client
        .start_sessions(&credentials(PROXY_USER, PROXY_PASSWORD), 200)
        .await;
    assert!((1..200).contains(&started), "{started}");
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A junction made under a path prefix would lead out of it.
#[test]
fn path_prefixes_refuse_reparse_points() {
    let decide = |mut policy: Policy| {
        let request = RequestInfo {
            command: Command::Ioctl,
            message_id: 1,
            session_id: 1,
            tree_id: 1,
            share: Some(r"\\files\data".to_owned()),
            path: None,
            dfs: false,
            dfs_share: false,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(RequestBody::Ioctl(IoctlRequest {
                ctl_code: 0x0009_00A4,
                ..IoctlRequest::default()
            })),
        };
        policy.on_request(&request) == Verdict::Allow
    };
    let policy = Policy::new().allow_share("data");
    assert!(decide(policy.clone()));
    assert!(!decide(policy.clone().allow_path_prefix("docs")));
    assert!(
        decide(policy.allow_path_prefix("docs").allow_fsctl(0x0009_00A4)),
        "asked for"
    );
}

/// The root of the share stays reachable under path prefixes, but a recursive watch on it tells of every path.
#[test]
fn path_prefixes_refuse_recursive_watches_of_the_root() {
    let mut policy = Policy::new().allow_share("data").allow_path_prefix("docs");
    let mut allowed = |path: Option<&str>, flags: ChangeNotifyFlags| {
        let request = RequestInfo {
            command: Command::ChangeNotify,
            message_id: 1,
            session_id: 1,
            tree_id: 1,
            share: Some(r"\\files\data".to_owned()),
            path: path.map(str::to_owned),
            dfs: false,
            dfs_share: false,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(RequestBody::ChangeNotify(ChangeNotifyRequest {
                flags,
                output_buffer_length: 4096,
                file_id: FileId::RELATED,
                completion_filter: CompletionFilter::FILE_NAME,
            })),
        };
        policy.on_request(&request) == Verdict::Allow
    };
    assert!(!allowed(Some(""), ChangeNotifyFlags::WATCH_TREE));
    assert!(
        !allowed(Some(r"files\data"), ChangeNotifyFlags::WATCH_TREE),
        "a DFS name"
    );
    assert!(!allowed(None, ChangeNotifyFlags::WATCH_TREE), "a handle nobody knows");
    assert!(allowed(Some("docs"), ChangeNotifyFlags::WATCH_TREE));
    assert!(allowed(Some(""), ChangeNotifyFlags::empty()));
}

/// Remembers what the relay said of each request.
#[derive(Default)]
struct Paths(Vec<Option<String>>);

impl Filter for Paths {
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        self.0.push(request.path.clone());
        Verdict::Allow
    }
}

/// The relay forgets a handle opened and closed in one compound (where the CLOSE does not name it), and those of a
/// tree the client disconnects.
#[test]
fn relay_forgets_closed_handles() {
    let request = |command: Command, message_id: u64, related: bool| {
        let mut header = Header::new(command);
        header.message_id = message_id;
        header.session_id = 1;
        header.tree_id = 5;
        if related {
            header.flags |= HeaderFlags::RELATED_OPERATIONS;
        }
        header
    };
    let encode = |header: Header, body: RequestBody| Message::request(header, body).encode().unwrap();
    let answer = |mut header: Header, body: ResponseBody| {
        header.flags = HeaderFlags::SERVER_TO_REDIR;
        Message::response(header, body).encode().unwrap()
    };
    let opened = |file_id: FileId| {
        ResponseBody::Create(CreateResponse {
            file_id,
            ..CreateResponse::default()
        })
    };
    let (first, second) = (
        FileId {
            persistent: 1,
            volatile: 1,
        },
        FileId {
            persistent: 2,
            volatile: 2,
        },
    );
    let mut relay = Relay::new(Paths::default());

    let mut chain = vec![
        encode(request(Command::Create, 1, false), create("a.txt")),
        encode(request(Command::Close, 2, true), close(FileId::RELATED)),
    ];
    chain_compound(&mut chain);
    relay.from_client(&chain.concat()).unwrap();
    let mut chain = vec![
        answer(request(Command::Create, 1, false), opened(first)),
        answer(
            request(Command::Close, 2, false),
            ResponseBody::Close(CloseResponse::default()),
        ),
    ];
    chain_compound(&mut chain);
    relay.from_server(&chain.concat()).unwrap();
    relay
        .from_client(&encode(request(Command::Read, 3, false), read(first, 0)))
        .unwrap();
    assert_eq!(relay.filter().0.last(), Some(&None), "closed in its compound");

    relay
        .from_client(&encode(request(Command::Create, 4, false), create("b.txt")))
        .unwrap();
    relay
        .from_server(&answer(request(Command::Create, 4, false), opened(second)))
        .unwrap();
    relay
        .from_client(&encode(request(Command::Read, 5, false), read(second, 0)))
        .unwrap();
    assert_eq!(relay.filter().0.last(), Some(&Some("b.txt".to_owned())));
    relay
        .from_client(&encode(
            request(Command::TreeDisconnect, 6, false),
            RequestBody::TreeDisconnect,
        ))
        .unwrap();
    relay
        .from_server(&answer(
            request(Command::TreeDisconnect, 6, false),
            ResponseBody::TreeDisconnect,
        ))
        .unwrap();
    relay
        .from_client(&encode(request(Command::Read, 7, false), read(second, 0)))
        .unwrap();
    assert_eq!(relay.filter().0.last(), Some(&None), "closed with its tree");
}

/// Remembers the share of each request.
#[derive(Default)]
struct Shares(Vec<Option<String>>);

impl Filter for Shares {
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        self.0.push(request.share.clone());
        Verdict::Allow
    }
}

/// A server makes a request related to a TREE_CONNECT on the tree it connects, whatever tree the header names: the
/// filter must hear of that one.
#[test]
fn relay_follows_the_tree_a_compound_connects() {
    let header = |command: Command, message_id: u64, related: bool| {
        let mut header = Header::new(command);
        header.message_id = message_id;
        header.session_id = 1;
        header.tree_id = 5;
        if related {
            header.flags |= HeaderFlags::RELATED_OPERATIONS;
        }
        header
    };
    let encode = |header: Header, body: RequestBody| Message::request(header, body).encode().unwrap();
    let connect = |share: &str| {
        RequestBody::TreeConnect(TreeConnectRequest {
            flags: 0,
            path: format!(r"\\files\{share}"),
        })
    };
    let mut relay = Relay::new(Shares::default());
    relay
        .from_client(&encode(header(Command::TreeConnect, 1, false), connect("public")))
        .unwrap();
    let mut answered = header(Command::TreeConnect, 1, false);
    answered.flags = HeaderFlags::SERVER_TO_REDIR;
    let answer = ResponseBody::TreeConnect(TreeConnectResponse::default());
    relay
        .from_server(&Message::response(answered, answer).encode().unwrap())
        .unwrap();

    let mut chain = vec![
        encode(header(Command::TreeConnect, 2, false), connect("private")),
        encode(header(Command::Create, 3, true), create("a.txt")),
        encode(header(Command::Close, 4, true), close(FileId::RELATED)),
        encode(header(Command::Create, 5, false), create("b.txt")),
    ];
    chain_compound(&mut chain);
    relay.from_client(&chain.concat()).unwrap();
    let seen: Vec<_> = relay.filter().0.iter().map(|share| share.as_deref()).collect();
    let (public, private) = (Some(r"\\files\public"), Some(r"\\files\private"));
    assert_eq!(seen, [public, private, private, private, public]);

    // What a request related to a CANCEL is about depends on the server.
    let mut chain = vec![
        encode(header(Command::Cancel, 5, false), RequestBody::Cancel),
        encode(header(Command::Create, 6, true), create("a.txt")),
    ];
    chain_compound(&mut chain);
    relay.from_client(&chain.concat()).unwrap_err();
}

/// What the proxy first sees of a peer that leaves.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Departure {
    /// A read ends.
    End,
    /// A read ends in the middle of a frame.
    Middle,
    /// A read fails: the connection was reset.
    Reset,
    /// A write fails, and reads see nothing.
    Write,
}

const DEPARTURES: [Departure; 4] = [Departure::End, Departure::Middle, Departure::Reset, Departure::Write];

/// The proxy's end of a connection whose peer leaves when the test says, and how; a read that waits then needs data to
/// find out.
struct Leaving {
    inner: DuplexStream,
    departure: Arc<OnceLock<Departure>>,
    header_read: bool,
}

impl Leaving {
    fn new(inner: DuplexStream) -> (Self, Arc<OnceLock<Departure>>) {
        let departure = Arc::default();
        let stream = Self {
            inner,
            departure: Arc::clone(&departure),
            header_read: false,
        };
        (stream, departure)
    }

    fn refuses_writes(&self) -> bool {
        self.departure.get() == Some(&Departure::Write)
    }
}

impl AsyncRead for Leaving {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.departure.get() {
            None | Some(Departure::Write) => Pin::new(&mut self.inner).poll_read(cx, buf),
            Some(Departure::Reset) => Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into())),
            Some(Departure::Middle) if !self.header_read => {
                // Of a frame of 100 bytes, which do not come.
                self.header_read = true;
                buf.put_slice(&[0, 0, 0, 100]);
                Poll::Ready(Ok(()))
            }
            Some(Departure::End | Departure::Middle) => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Leaving {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.refuses_writes() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// However a side leaves, and whether the proxy finds out by reading from it or by writing to it, the relay ends
/// without an error and closes the other side.
#[tokio::test]
async fn relay_ends_when_a_side_leaves() {
    for is_client in [true, false] {
        for departure in DEPARTURES {
            let (leaves, side) = tokio::io::duplex(1024);
            let (mut stays, other_side) = tokio::io::duplex(1024);
            let (side, leave) = Leaving::new(side);
            leave.set(departure).unwrap();
            let relay = Relay::new(Policy::new());
            let task = tokio::spawn(async move {
                if is_client {
                    relay_streams(side, other_side, relay).await
                } else {
                    relay_streams(other_side, side, relay).await
                }
            });
            if departure == Departure::Write {
                // An SMB1 NEGOTIATE, which goes through as it is.
                stays.write_all(b"\0\0\0\x05\xffSMB\x72").await.unwrap();
            }
            assert_eq!(stays.read(&mut [0; 16]).await.unwrap(), 0, "{departure:?}");
            drop((stays, leaves));
            let ended = finish(task).await;
            assert!(ended.is_ok(), "{departure:?}: {:?}", ended.err());
        }
    }
}

/// The same of the client of a terminated session, with a call that waits.
#[tokio::test]
async fn reoriginate_ends_when_the_client_leaves() {
    let backend = backend(|c| c).await;
    for departure in DEPARTURES {
        let (end, side) = tokio::io::duplex(1 << 20);
        let (side, leave) = Leaving::new(side);
        let server = backend.connect();
        let task = tokio::spawn(async move {
            let outbound = open_session(server, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
                .await
                .unwrap();
            let filter = Policy::new().allow_any_share();
            reoriginate(side, outbound, Arc::new(inbound()), filter).await
        });
        let (mut client, tree) = raw_client(end).await;
        pending_watch(&mut client, tree).await;
        leave.set(departure).unwrap();
        // It wakes the read; its answer is what the proxy cannot write.
        let header = on_tree(&mut client, tree, Command::Echo, false);
        client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
        let ended = finish(task).await;
        assert!(ended.is_ok(), "{departure:?}: {:?}", ended.err());
        drop(client);
    }
    backend.handle.shutdown().await;
}

/// A client that does not read its answers still gets its requests to the server.
#[tokio::test]
async fn relay_keeps_the_directions_apart() {
    let (mut client, client_side) = tokio::io::duplex(1024);
    let (mut server, server_side) = tokio::io::duplex(1024);
    let task = tokio::spawn(relay_streams(client_side, server_side, Relay::new(Shares::default())));
    let frame = |size: usize| {
        let mut header = Header::new(Command::Echo);
        header.message_id = u64::MAX;
        let mut message = Message::request(header, RequestBody::Echo).encode().unwrap();
        message.resize(size, 0);
        ironsmb_tokio::pdu::transport_frame(&message).unwrap()
    };
    // The server fills the streams, as the client reads nothing.
    let blocked = async {
        let (mut server_read, mut server_write) = tokio::io::split(&mut server);
        let (sent, asked) = (frame(1024), frame(8 * 1024));
        let answers = async {
            loop {
                server_write.write_all(&sent).await.unwrap();
            }
        };
        let requests = async {
            client.write_all(&asked).await.unwrap();
            let mut received = vec![0; asked.len()];
            server_read.read_exact(&mut received).await.unwrap();
        };
        tokio::select! {
            () = answers => {}
            () = requests => {}
        }
    };
    tokio::time::timeout(PATIENCE, blocked).await.expect("no deadlock");
    drop((client, server));
    let _ = finish(task).await;
}

/// The final response to a slow TREE_CONNECT must carry the id of the tree, which one that went async cannot.
#[tokio::test]
async fn reoriginate_does_not_answer_tree_connects_async() {
    let backend = backend(|c| c).await;
    let far = backend.connect();
    let (link, near) = tokio::io::duplex(1 << 20);
    // A link that delivers what the server answers late.
    tokio::spawn(async move {
        let (mut near_read, mut near_write) = tokio::io::split(near);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let late = async {
            let mut buf = vec![0; 64 * 1024];
            while let Ok(n @ 1..) = far_read.read(&mut buf).await {
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                if near_write.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::join!(late, tokio::io::copy(&mut near_read, &mut far_write));
    });
    let (proxy, task) = terminating_proxy(link, inbound(), Policy::new().allow_any_share());
    let (mut client, tree) = raw_client(proxy).await;
    assert_ne!(tree, 0);
    let header = on_tree(&mut client, tree, Command::Create, false);
    client.send_encrypted(vec![(header, create(r"docs\real.txt"))]).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::SUCCESS]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// No request is larger than what the proxy offered, whatever it pays.
#[tokio::test]
async fn reoriginate_refuses_oversized_requests() {
    let backend = backend(|c| c).await;
    let mut inbound = inbound();
    inbound.max_io_size = 65536;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound, policy);
    let (mut client, tree) = raw_client(proxy).await;
    let mut header = on_tree(&mut client, tree, Command::Read, false);
    header.credit_charge = 2;
    let body = RequestBody::Read(ReadRequest {
        length: 65537,
        ..ReadRequest::default()
    });
    client.send_encrypted(vec![(header, body)]).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::INVALID_PARAMETER]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// The calls of a frame that logs their session off end unanswered: there are no keys left for their answers.
#[tokio::test]
async fn reoriginate_drops_the_calls_of_a_frame_that_logs_off() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let open = on_tree(&mut client, tree, Command::Create, false);
    let logoff = client.header(Command::Logoff);
    client
        .send_encrypted(vec![(open, create(r"docs\real.txt")), (logoff, RequestBody::Logoff)])
        .await;
    let answers = finals(&mut client, 1).await;
    assert_eq!(answers[0].header.command, Command::Logoff as u16);
    let more = tokio::time::timeout(std::time::Duration::from_millis(700), client.receive()).await;
    assert!(more.is_err(), "nothing more");
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// LOGOFF closes what the session had open on the server, though the proxy's own session goes on.
#[tokio::test]
async fn reoriginate_closes_the_files_of_a_logged_off_session() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, tree) = raw_client(proxy).await;
    let RequestBody::Create(mut exclusive) = create(r"docs\real.txt") else {
        unreachable!()
    };
    exclusive.share_access = ShareAccess::empty();
    let header = on_tree(&mut client, tree, Command::Create, false);
    client
        .send_encrypted(vec![(header, RequestBody::Create(exclusive))])
        .await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::SUCCESS]);

    let config = patient(ClientConfig::default());
    let direct = open_session(backend.connect(), config, SERVER_USER, SERVER_PASSWORD)
        .await
        .unwrap();
    let share = direct.tree_connect("data").await.unwrap();
    let error = share.read_file(r"docs\real.txt").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::SHARING_VIOLATION));

    let header = client.header(Command::Logoff);
    client.send_encrypted(vec![(header, RequestBody::Logoff)]).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::SUCCESS]);
    assert_eq!(share.read_file(r"docs\real.txt").await.unwrap(), b"the real file");
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// The sessions of a client share the proxy's session, not their trees and handles.
#[tokio::test]
async fn reoriginate_keeps_the_sessions_of_a_client_apart() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, first_tree) = raw_client(proxy).await;
    let header = on_tree(&mut client, first_tree, Command::Create, false);
    client.send_encrypted(vec![(header, create(r"docs\real.txt"))]).await;
    let ResponseBody::Create(opened) = finals(&mut client, 1).await.remove(0).body else {
        panic!("CREATE response expected");
    };

    client.authenticate(&credentials(PROXY_USER, PROXY_PASSWORD)).await;
    let header = on_tree(&mut client, first_tree, Command::Create, false);
    client.send_encrypted(vec![(header, create(r"docs\real.txt"))]).await;
    assert_eq!(
        statuses(&finals(&mut client, 1).await),
        [NtStatus::NETWORK_NAME_DELETED]
    );
    // The second session's own tree, connected in the compound that uses it.
    let connect = RequestBody::TreeConnect(TreeConnectRequest {
        flags: 0,
        path: r"\\localhost\data".to_owned(),
    });
    let chain = vec![
        (client.header(Command::TreeConnect), connect),
        (
            on_tree(&mut client, u32::MAX, Command::Create, true),
            create(r"docs\real.txt"),
        ),
    ];
    client.send_encrypted(chain).await;
    let responses = finals(&mut client, 2).await;
    assert_eq!(statuses(&responses), [NtStatus::SUCCESS, NtStatus::SUCCESS]);
    let header = on_tree(&mut client, responses[0].header.tree_id, Command::Read, false);
    client.send_encrypted(vec![(header, read(opened.file_id, 0))]).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::FILE_CLOSED]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// The source of a copy by the server is a file of the session that asks: the server has them all in one.
#[tokio::test]
async fn reoriginate_keeps_the_copies_of_a_session_apart() {
    let ioctl = |file_id: FileId, ctl_code: u32, input: Vec<u8>| {
        RequestBody::Ioctl(IoctlRequest {
            ctl_code,
            file_id,
            input,
            max_output_response: 32,
            flags: IoctlFlags::IS_FSCTL,
            ..IoctlRequest::default()
        })
    };
    let backend = backend(|mut c| {
        c.copy_limits.as_mut().unwrap().total = 3;
        c
    })
    .await;
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let (mut client, mut tree) = raw_client(proxy).await;
    let mut keys = Vec::new();
    for second in [false, true] {
        if second {
            client.authenticate(&credentials(PROXY_USER, PROXY_PASSWORD)).await;
            let connect = RequestBody::TreeConnect(TreeConnectRequest {
                flags: 0,
                path: r"\\localhost\data".to_owned(),
            });
            let header = client.header(Command::TreeConnect);
            client.send_encrypted(vec![(header, connect)]).await;
            tree = finals(&mut client, 1).await[0].header.tree_id;
        }
        let header = on_tree(&mut client, tree, Command::Create, false);
        client.send_encrypted(vec![(header, create(r"docs\real.txt"))]).await;
        let ResponseBody::Create(source) = finals(&mut client, 1).await.remove(0).body else {
            panic!("CREATE response expected");
        };
        let header = on_tree(&mut client, tree, Command::Ioctl, false);
        let request = ioctl(source.file_id, fsctl::SRV_REQUEST_RESUME_KEY, Vec::new());
        client.send_encrypted(vec![(header, request)]).await;
        let ResponseBody::Ioctl(answer) = finals(&mut client, 1).await.remove(0).body else {
            panic!("IOCTL response expected");
        };
        keys.push(decode_resume_key(&answer.output).unwrap());
    }

    let mut new = create("copy.txt");
    if let RequestBody::Create(request) = &mut new {
        request.desired_access = AccessMask::GENERIC_ALL;
        request.create_disposition = CreateDisposition::CREATE;
    }
    let header = on_tree(&mut client, tree, Command::Create, false);
    client.send_encrypted(vec![(header, new)]).await;
    let ResponseBody::Create(target) = finals(&mut client, 1).await.remove(0).body else {
        panic!("CREATE response expected");
    };
    let mut answers = Vec::new();
    for (key, length) in [(keys[0], 2), (keys[1], 2), (keys[1], 4), ([0; 24], 2)] {
        let copy = CopyChunkRequest {
            source_key: key,
            chunks: vec![CopyChunk {
                length,
                ..CopyChunk::default()
            }],
        };
        let header = on_tree(&mut client, tree, Command::Ioctl, false);
        let request = ioctl(target.file_id, fsctl::SRV_COPYCHUNK, copy.encode());
        client.send_encrypted(vec![(header, request)]).await;
        answers.push(finals(&mut client, 1).await.remove(0));
    }
    assert_eq!(
        statuses(&answers),
        [
            NtStatus::OBJECT_NAME_NOT_FOUND,
            NtStatus::SUCCESS,
            NtStatus::INVALID_PARAMETER,
            NtStatus::OBJECT_NAME_NOT_FOUND
        ]
    );
    // The limits get through.
    let ResponseBody::Ioctl(limits) = &answers[2].body else {
        panic!("the limits expected");
    };
    assert_eq!(limits.output[8..], [3, 0, 0, 0]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A copy by the server is a write.
#[test]
fn policies_see_copies_by_the_server_as_writes() {
    let allowed = |mut policy: Policy, ctl_code| {
        let request = RequestInfo {
            command: Command::Ioctl,
            message_id: 1,
            session_id: 1,
            tree_id: 1,
            share: Some(r"\\files\data".to_owned()),
            path: None,
            dfs: false,
            dfs_share: false,
            file_id: None,
            visibility: Visibility::Clear,
            body: Some(RequestBody::Ioctl(IoctlRequest {
                ctl_code,
                ..IoctlRequest::default()
            })),
        };
        policy.on_request(&request) == Verdict::Allow
    };
    let policy = Policy::new().allow_share("data");
    for code in [fsctl::SRV_COPYCHUNK, fsctl::SRV_COPYCHUNK_WRITE] {
        assert!(allowed(policy.clone(), code));
        assert!(!allowed(policy.clone().read_only(), code));
        assert!(!allowed(policy.clone().read_only().allow_fsctl(code), code));
        assert!(!allowed(policy.clone().deny_command(Command::Write), code));
        assert!(!allowed(policy.clone().allow_fsctl(1), code));
        assert!(allowed(policy.clone().allow_fsctl(code), code));
    }
}

/// The client is offered no larger reads and writes than the server takes.
#[tokio::test]
async fn reoriginate_offers_what_the_server_takes() {
    let backend = backend(|mut config| {
        config.max_io_size = 128 * 1024;
        config
    })
    .await;
    let data = vec![7u8; 700_000];
    std::fs::write(backend.data.path().join("large.bin"), &data).unwrap();
    let policy = Policy::new().allow_any_share();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
    let config = patient(ClientConfig::default());
    let session = open_session(proxy, config, PROXY_USER, PROXY_PASSWORD).await.unwrap();
    assert_eq!(session.client().max_io_size(), 128 * 1024);
    let tree = session.tree_connect("data").await.unwrap();
    assert!(tree.read_file("large.bin").await.unwrap() == data);
    tree.write_file("copy.bin", &data).await.unwrap();
    assert!(std::fs::read(backend.data.path().join("copy.bin")).unwrap() == data);
    drop((tree, session));
    finish(task).await;
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.7: an SMB 3.1.1 client signs its TREE_CONNECT even when the proxy requires no signing.
#[tokio::test]
async fn reoriginate_refuses_unsigned_tree_connects() {
    let backend = backend(|c| c).await;
    let policy = Policy::new().allow_any_share();
    let inbound = inbound().with_signing_required(false);
    let (proxy, task) = terminating_proxy(backend.connect(), inbound, policy);
    let (mut client, _) = raw_client(proxy).await;
    let header = client.header(Command::TreeConnect);
    let body = RequestBody::TreeConnect(TreeConnectRequest {
        flags: 0,
        path: r"\\localhost\data".to_owned(),
    });
    client.send_clear(header, body).await;
    assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::ACCESS_DENIED]);
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// [MS-SMB2] 3.3.5.15.12: a client whose NEGOTIATE was changed on its way, to make it settle for less, is ended.
#[tokio::test]
async fn reoriginate_ends_clients_whose_negotiation_was_changed() {
    let backend = backend(|c| c).await;
    for changed in [false, true] {
        let policy = Policy::new().allow_any_share();
        let (proxy, task) = terminating_proxy(backend.connect(), inbound(), policy);
        let config = patient(ClientConfig::default()).with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_3_0_2);
        let mut client = RawClient::connect(proxy, config).await;
        client.authenticate(&credentials(PROXY_USER, PROXY_PASSWORD)).await;
        let mut offer = ValidateNegotiateInfoRequest {
            capabilities: client.info.client_capabilities,
            guid: client.info.client_guid,
            security_mode: client.info.client_security_mode,
            dialects: client.info.offered_dialects.clone(),
        };
        if changed {
            offer.dialects.push(Dialect::SMB_3_1_1);
        }
        let header = client.header(Command::Ioctl);
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::RELATED,
            input: offer.encode().unwrap(),
            max_output_response: 24,
            max_input_response: 0,
            flags: IoctlFlags::IS_FSCTL,
        });
        client.send_encrypted(vec![(header, body)]).await;
        if changed {
            assert!(client.receive().await.is_none(), "the connection ends");
        } else {
            assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::SUCCESS]);
        }
        drop(client);
        finish(task).await;
    }
    backend.handle.shutdown().await;
}

/// What the pipe of the server got, and how many of its opens go on.
#[derive(Clone, Default)]
struct ServerPipe {
    written: Arc<Mutex<Vec<Vec<u8>>>>,
    open: Arc<AtomicUsize>,
}

/// Counts what goes on.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Waits until `done`.
async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(PATIENCE, async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// A server whose pipe `rpc` answers each write that has data with `re:` and the data.
async fn pipe_backend() -> (Backend, ServerPipe) {
    let pipe = ServerPipe::default();
    let seen = pipe.clone();
    let factory = ironsmb_server::async_pipe(move |mut end| {
        let seen = seen.clone();
        async move {
            let _open = Counted::new(&seen.open);
            while let Some(data) = end.incoming.recv().await {
                if data.is_empty() {
                    continue;
                }
                seen.written.lock().unwrap().push(data.clone());
                end.outgoing.send([b"re:", data.as_slice()].concat());
            }
        }
    });
    (backend(|c| c.with_pipe("rpc", factory)).await, pipe)
}

type Serve = Arc<dyn Fn(ClientPipe, File) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Takes the pipes whose first write starts with `auth`.
struct TakeAuth {
    asked: Mutex<Vec<(PipeOpen, Vec<u8>)>>,
    /// The services that go on.
    running: Arc<AtomicUsize>,
    serve: Serve,
}

impl TakeAuth {
    fn new<Fut: Future<Output = ()> + Send + 'static>(
        serve: impl Fn(ClientPipe, File) -> Fut + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            asked: Mutex::default(),
            running: Arc::default(),
            serve: Arc::new(move |client, server| Box::pin(serve(client, server))),
        })
    }

    fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }
}

impl PipeInterceptor for TakeAuth {
    fn intercept(&self, open: &PipeOpen, first: &[u8]) -> Option<PipeService> {
        self.asked.lock().unwrap().push((open.clone(), first.to_vec()));
        assert_ne!(first, b"bad", "the interceptor fails, as the test wants");
        if !first.starts_with(b"auth") {
            return None;
        }
        let (serve, running) = (Arc::clone(&self.serve), Counted::new(&self.running));
        Some(Box::new(move |client, server| {
            Box::pin(async move {
                let _running = running;
                serve(client, server).await;
            })
        }))
    }
}

/// Relays between both ends, with `<` before what goes to the server and `>` before what comes back.
async fn mark(mut client: ClientPipe, server: File) {
    let to_server = async {
        while let Some(data) = client.reader.receive().await {
            server.write_all_at(0, &[b"<", data.as_slice()].concat()).await.unwrap();
        }
    };
    let to_client = async {
        while let Ok(data) = server.read_at(0, 65536).await {
            if !client.writer.send([b">", data.as_slice()].concat()).await {
                break;
            }
        }
    };
    tokio::select! {
        () = to_server => {}
        () = to_client => {}
    }
}

/// A service that does nothing, for ever.
async fn stuck(client: ClientPipe, server: File) {
    std::future::pending::<()>().await;
    drop((client, server));
}

fn pipe_proxy<F: Filter + 'static>(
    server: DuplexStream,
    filter: F,
    pipes: Arc<TakeAuth>,
) -> (DuplexStream, tokio::task::JoinHandle<F>) {
    let (end, client) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        let config = patient(ClientConfig::default());
        let outbound = open_session(server, config, SERVER_USER, SERVER_PASSWORD)
            .await
            .unwrap();
        reoriginate_with_pipes(client, outbound, Arc::new(inbound()), filter, pipes)
            .await
            .unwrap()
    });
    (end, task)
}

async fn pipe_client(proxy: DuplexStream) -> ironsmb_tokio::Tree {
    let session = open_session(proxy, patient(ClientConfig::default()), PROXY_USER, PROXY_PASSWORD)
        .await
        .unwrap();
    session.tree_connect("IPC$").await.unwrap()
}

async fn open_pipe(tree: &ironsmb_tokio::Tree) -> File {
    tree.open("rpc", &OpenOptions::new().read(true).write(true))
        .await
        .unwrap()
}

/// Longer than an interim response takes.
const A_WHILE: std::time::Duration = std::time::Duration::from_millis(700);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipes_are_taken_at_their_first_write() {
    let (backend, server) = pipe_backend().await;
    let pipes = TakeAuth::new(mark);
    let (proxy, task) = pipe_proxy(
        backend.connect(),
        Policy::new().allow_share("IPC$").allow_pipe("rpc"),
        Arc::clone(&pipes),
    );
    let tree = pipe_client(proxy).await;

    let (taken, relayed) = (open_pipe(&tree).await, open_pipe(&tree).await);
    assert!(pipes.asked.lock().unwrap().is_empty());
    taken.write_all_at(0, b"auth").await.unwrap();
    relayed.write_all_at(0, b"plain").await.unwrap();
    assert_eq!(taken.read_at(0, 100).await.unwrap(), b">re:<auth");
    assert_eq!(relayed.read_at(0, 100).await.unwrap(), b"re:plain");
    // What was decided stays.
    relayed.write_all_at(0, b"auth").await.unwrap();
    assert_eq!(relayed.read_at(0, 100).await.unwrap(), b"re:auth");
    // READs and WRITEs at the same time.
    for _ in 0..20 {
        let (read, write) = tokio::join!(taken.read_at(0, 100), taken.write_all_at(0, b"x"));
        write.unwrap();
        assert_eq!(read.unwrap(), b">re:<x");
    }
    let open = |first: &[u8]| {
        let (name, user) = ("rpc".to_owned(), PROXY_USER.to_owned());
        (PipeOpen { name, user }, first.to_vec())
    };
    assert_eq!(*pipes.asked.lock().unwrap(), [open(b"auth"), open(b"plain")]);

    // The CLOSE of the client ends the service and closes the pipe of the server, once.
    assert_eq!((pipes.running(), server.open.load(Ordering::SeqCst)), (1, 2));
    taken.close().await.unwrap();
    assert_eq!(pipes.running(), 0);
    until("the pipe is closed", || server.open.load(Ordering::SeqCst) == 1).await;
    relayed.close().await.unwrap();
    tree.session().clone().logoff().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A READ that waits at the server when the pipe is taken gets its message from the service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_that_waits_moves_to_the_service() {
    let (backend, _) = pipe_backend().await;
    let pipes = TakeAuth::new(mark);
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, pipes);
    let tree = pipe_client(proxy).await;
    for wait in [0, 0, 0, 0, 20, 700] {
        let pipe = open_pipe(&tree).await;
        let (read, ()) = tokio::join!(pipe.read_at(0, 100), async {
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            pipe.write_all_at(0, b"auth").await.unwrap();
        });
        assert_eq!(read.unwrap(), b">re:<auth");
        // Nothing of the server got lost in the READ it no longer waits for.
        pipe.write_all_at(0, b"more").await.unwrap();
        assert_eq!(pipe.read_at(0, 100).await.unwrap(), b">re:<more");
        pipe.close().await.unwrap();
        // The other way: the pipe is not taken, and the READ goes on.
        let pipe = open_pipe(&tree).await;
        let (read, ()) = tokio::join!(pipe.read_at(0, 100), async {
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            pipe.write_all_at(0, b"plain").await.unwrap();
        });
        assert_eq!(read.unwrap(), b"re:plain");
        pipe.close().await.unwrap();
    }
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A transceive without input only reads: it moves too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_transceive_moves_to_the_service() {
    let (backend, _) = pipe_backend().await;
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, TakeAuth::new(mark));
    let tree = pipe_client(proxy).await;
    let pipe = open_pipe(&tree).await;
    let (read, ()) = tokio::join!(pipe.transceive(Vec::new(), 100), async {
        tokio::time::sleep(A_WHILE).await;
        pipe.write_all_at(0, b"auth").await.unwrap();
    });
    assert_eq!(read.unwrap(), b">re:<auth");
    drop((pipe, tree));
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Messages come in parts to small reads and transceives; a peek leaves them; a cancelled read loses none.
#[tokio::test]
async fn messages_of_a_taken_pipe() {
    let (backend, server) = pipe_backend().await;
    let pipes = TakeAuth::new(async |mut client: ClientPipe, _server: File| {
        while let Some(data) = client.reader.receive().await {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            client.writer.send(data).await;
        }
    });
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, pipes);
    let mut client = RawClient::connect(proxy, patient(ClientConfig::default())).await;
    client.authenticate(&credentials(PROXY_USER, PROXY_PASSWORD)).await;
    let header = client.header(Command::TreeConnect);
    let path = r"\\localhost\IPC$".to_owned();
    let body = RequestBody::TreeConnect(TreeConnectRequest { flags: 0, path });
    client.send_encrypted(vec![(header, body)]).await;
    let tree = finals(&mut client, 1).await[0].header.tree_id;
    let ioctl = |ctl_code, file_id, input: &[u8], size| {
        RequestBody::Ioctl(IoctlRequest {
            ctl_code,
            file_id,
            input: input.to_vec(),
            max_input_response: 0,
            max_output_response: size,
            flags: IoctlFlags::IS_FSCTL,
        })
    };
    let output = |message: &Message<ResponseBody>| match &message.body {
        ResponseBody::Ioctl(body) => (message.header.status, body.output.clone()),
        ResponseBody::Read(body) => (message.header.status, body.data.clone()),
        _ => (message.header.status, Vec::new()),
    };

    let header = on_tree(&mut client, tree, Command::Create, false);
    client.send_encrypted(vec![(header, create("rpc"))]).await;
    let ResponseBody::Create(opened) = &finals(&mut client, 1).await[0].body else {
        panic!("the pipe opens");
    };
    let pipe = opened.file_id;

    // The first write is a transceive.
    let header = on_tree(&mut client, tree, Command::Ioctl, false);
    let body = ioctl(fsctl::PIPE_TRANSCEIVE, pipe, b"auth, in parts", 4);
    client.send_encrypted(vec![(header, body)]).await;
    assert_eq!(
        output(&finals(&mut client, 1).await[0]),
        (NtStatus::BUFFER_OVERFLOW, b"auth".to_vec())
    );
    let header = on_tree(&mut client, tree, Command::Ioctl, false);
    client
        .send_encrypted(vec![(header, ioctl(fsctl::PIPE_PEEK, pipe, b"", 20))])
        .await;
    let (status, peeked) = output(&finals(&mut client, 1).await[0]);
    assert_eq!(status, NtStatus::BUFFER_OVERFLOW);
    // Connected, 10 bytes to read, 1 message of 10 bytes.
    assert_eq!(
        peeked,
        [&[3, 0, 0, 0, 10, 0, 0, 0, 1, 0, 0, 0, 10, 0, 0, 0], &b", in"[..]].concat()
    );
    let header = on_tree(&mut client, tree, Command::Read, false);
    client.send_encrypted(vec![(header, read(pipe, 0))]).await;
    assert_eq!(
        output(&finals(&mut client, 1).await[0]),
        (NtStatus::SUCCESS, b", in parts".to_vec())
    );

    // A read that waits is answered with an interim response, then cancelled.
    let header = on_tree(&mut client, tree, Command::Read, false);
    client.send_encrypted(vec![(header, read(pipe, 0))]).await;
    let pending = client.receive().await.unwrap().remove(0).header;
    assert_eq!(pending.status, NtStatus::PENDING);
    let mut cancel = client.header(Command::Cancel);
    cancel.flags |= HeaderFlags::ASYNC_COMMAND;
    cancel.async_id = pending.async_id;
    cancel.message_id = 0;
    client.send_encrypted(vec![(cancel, RequestBody::Cancel)]).await;
    assert_eq!(finals(&mut client, 1).await[0].header.status, NtStatus::CANCELLED);
    let header = on_tree(&mut client, tree, Command::Ioctl, false);
    let body = ioctl(fsctl::PIPE_TRANSCEIVE, pipe, b"next", 100);
    client.send_encrypted(vec![(header, body)]).await;
    assert_eq!(
        output(&finals(&mut client, 1).await[0]),
        (NtStatus::SUCCESS, b"next".to_vec())
    );
    assert!(server.written.lock().unwrap().is_empty());
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Each side waits while the other does not read.
#[tokio::test]
async fn taken_pipes_have_backpressure() {
    let (backend, _) = pipe_backend().await;
    let (sent, go) = (Arc::new(AtomicUsize::new(0)), Arc::new(tokio::sync::Notify::new()));
    let (counter, wait) = (Arc::clone(&sent), Arc::clone(&go));
    let pipes = TakeAuth::new(move |mut client: ClientPipe, _server: File| {
        let (sent, go) = (Arc::clone(&counter), Arc::clone(&wait));
        async move {
            for i in 0..10u8 {
                assert!(client.writer.send(vec![i; 1000]).await);
                sent.fetch_add(1, Ordering::SeqCst);
            }
            go.notified().await;
            while client.reader.receive().await.is_some() {}
        }
    });
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, pipes);
    let tree = pipe_client(proxy).await;
    let pipe = open_pipe(&tree).await;
    pipe.write_all_at(0, b"auth").await.unwrap();
    tokio::time::sleep(A_WHILE).await;
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    for i in 0..10 {
        assert_eq!(pipe.read_at(0, 2000).await.unwrap(), [i; 1000]);
    }
    // The first write still waits for the service: the next one does too.
    {
        let mut write = std::pin::pin!(pipe.write_all_at(0, b"second"));
        assert!(tokio::time::timeout(A_WHILE, &mut write).await.is_err());
        go.notify_one();
        write.await.unwrap();
    }
    pipe.close().await.unwrap();
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// The messages of a service that ended are still there, then the pipe is broken.
#[tokio::test]
async fn a_service_that_ends_breaks_the_pipe() {
    let (backend, server) = pipe_backend().await;
    let pipes = TakeAuth::new(async |client: ClientPipe, server: File| {
        client.writer.send(b"the last".to_vec()).await;
        // Lent: the handle is the client's to close.
        server.close().await.unwrap();
    });
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, Arc::clone(&pipes));
    let tree = pipe_client(proxy).await;
    let pipe = open_pipe(&tree).await;
    pipe.write_all_at(0, b"auth").await.unwrap();
    until("the service ends", || pipes.running() == 0).await;
    assert_eq!(pipe.read_at(0, 100).await.unwrap(), b"the last");
    let error = pipe.read_at(0, 100).await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::PIPE_BROKEN), "{error}");
    let error = pipe.write_all_at(0, b"more").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::PIPE_BROKEN), "{error}");
    assert_eq!(server.open.load(Ordering::SeqCst), 1);
    pipe.close().await.unwrap();
    until("the pipe is closed", || server.open.load(Ordering::SeqCst) == 0).await;
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// However the client leaves, a service that is stuck ends, and the server's pipe is closed.
#[tokio::test]
async fn services_do_not_outlive_their_client() {
    let (backend, server) = pipe_backend().await;
    for way in ["close", "disconnect", "logoff", "cut", "abort"] {
        let pipes = TakeAuth::new(stuck);
        let (mut proxy, task) = pipe_proxy(backend.connect(), AllowAll, Arc::clone(&pipes));
        let (client, mut cable) = tokio::io::duplex(1 << 20);
        let cable = tokio::spawn(async move { tokio::io::copy_bidirectional(&mut cable, &mut proxy).await });
        let tree = pipe_client(client).await;
        let pipe = open_pipe(&tree).await;
        pipe.write_all_at(0, b"auth").await.unwrap();
        assert_eq!(pipes.running(), 1);
        // A read waits.
        assert!(tokio::time::timeout(A_WHILE, pipe.read_at(0, 100)).await.is_err());
        let session = tree.session().clone();
        match way {
            "close" => pipe.close().await.unwrap(),
            "disconnect" => tree.clone().disconnect().await.unwrap(),
            "logoff" => session.logoff().await.unwrap(),
            "cut" => cable.abort(),
            _ => task.abort(),
        }
        if way == "cut" {
            finish(task).await;
            // At once: nothing goes on after the proxy.
            assert_eq!(pipes.running(), 0);
        } else {
            until(way, || pipes.running() == 0).await;
        }
        until(way, || server.open.load(Ordering::SeqCst) == 0).await;
    }
    backend.handle.shutdown().await;
}

/// What the client wrote before it closed the pipe still gets through.
#[tokio::test]
async fn the_last_write_gets_through() {
    let (backend, server) = pipe_backend().await;
    let pipes = TakeAuth::new(async |mut client: ClientPipe, server: File| {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        while let Some(data) = client.reader.receive().await {
            server.write_all_at(0, &data).await.unwrap();
        }
    });
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, pipes);
    let tree = pipe_client(proxy).await;
    let pipe = open_pipe(&tree).await;
    pipe.write_all_at(0, b"auth").await.unwrap();
    pipe.write_all_at(0, b"last").await.unwrap();
    pipe.close().await.unwrap();
    assert_eq!(*server.written.lock().unwrap(), [b"auth", b"last"]);
    drop(tree);
    finish(task).await;
    backend.handle.shutdown().await;
}

/// Denies writes.
struct NoWrites;

impl Filter for NoWrites {
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        match request.command {
            Command::Write => Verdict::deny(),
            _ => Verdict::Allow,
        }
    }
}

#[tokio::test]
async fn the_filter_comes_before_the_interceptor() {
    let (backend, server) = pipe_backend().await;
    let pipes = TakeAuth::new(mark);
    let (proxy, task) = pipe_proxy(backend.connect(), NoWrites, Arc::clone(&pipes));
    let tree = pipe_client(proxy).await;
    let pipe = open_pipe(&tree).await;
    let error = pipe.write_all_at(0, b"auth").await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::ACCESS_DENIED), "{error}");
    assert!(pipes.asked.lock().unwrap().is_empty());
    assert!(server.written.lock().unwrap().is_empty());
    pipe.close().await.unwrap();
    // The files of a disk share are not pipes.
    let disk = tree.session().tree_connect("data").await.unwrap();
    assert!(disk.read_file("secret.txt").await.is_ok());
    drop((tree, disk));
    finish(task).await;
    backend.handle.shutdown().await;
}

/// A failing interceptor or service breaks its own pipe: nothing goes to the server, the other pipes go on.
#[tokio::test]
async fn a_hook_that_fails_breaks_only_its_pipe() {
    let (backend, server) = pipe_backend().await;
    let pipes = TakeAuth::new(async |mut client: ClientPipe, server: File| {
        let first = client.reader.receive().await.unwrap();
        assert_ne!(first, b"auth, bad", "the service fails, as the test wants");
        client.writer.send(first).await;
        mark(client, server).await;
    });
    let (proxy, task) = pipe_proxy(backend.connect(), AllowAll, Arc::clone(&pipes));
    let tree = pipe_client(proxy).await;
    let (good, relayed) = (open_pipe(&tree).await, open_pipe(&tree).await);
    good.write_all_at(0, b"auth").await.unwrap();
    assert_eq!(good.read_at(0, 100).await.unwrap(), b"auth");

    // The interceptor, while a READ waits.
    let failed = open_pipe(&tree).await;
    let (read, write) = tokio::join!(failed.read_at(0, 100), async {
        tokio::time::sleep(A_WHILE).await;
        failed.write_all_at(0, b"bad").await
    });
    assert_eq!(status(&write.unwrap_err()), Some(NtStatus::PIPE_BROKEN));
    assert_eq!(status(&read.unwrap_err()), Some(NtStatus::PIPE_BROKEN));
    for data in [&b"plain"[..], b"auth"] {
        let error = failed.write_all_at(0, data).await.unwrap_err();
        assert_eq!(status(&error), Some(NtStatus::PIPE_BROKEN), "{error}");
    }
    failed.close().await.unwrap();

    // The service.
    let failed = open_pipe(&tree).await;
    failed.write_all_at(0, b"auth, bad").await.unwrap();
    let error = failed.read_at(0, 100).await.unwrap_err();
    assert_eq!(status(&error), Some(NtStatus::PIPE_BROKEN), "{error}");
    failed.close().await.unwrap();
    assert!(server.written.lock().unwrap().is_empty());

    good.write_all_at(0, b"x").await.unwrap();
    assert_eq!(good.read_at(0, 100).await.unwrap(), b">re:<x");
    relayed.write_all_at(0, b"plain").await.unwrap();
    assert_eq!(relayed.read_at(0, 100).await.unwrap(), b"re:plain");
    drop((good, relayed, tree));
    finish(task).await;
    until("the pipes are closed", || server.open.load(Ordering::SeqCst) == 0).await;
    backend.handle.shutdown().await;
}

/// Two pipes at once, one taken and one relayed, whose bytes reach the server once and in order, for every dialect,
/// signed and encrypted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipes_of_signed_and_encrypted_sessions() {
    for (dialect, encrypt) in [
        (Dialect::SMB_2_0_2, false),
        (Dialect::SMB_2_1, false),
        (Dialect::SMB_3_0_2, false),
        (Dialect::SMB_3_0_2, true),
        (Dialect::SMB_3_1_1, false),
        (Dialect::SMB_3_1_1, true),
    ] {
        let (backend, server) = pipe_backend().await;
        let pipes: Arc<dyn PipeInterceptor> = TakeAuth::new(mark);
        let config = ClientConfig {
            require_signing: true,
            always_sign: true,
            encryption: if encrypt {
                ironsmb_tokio::EncryptionMode::Required
            } else {
                ironsmb_tokio::EncryptionMode::Disabled
            },
            ..patient(ClientConfig::default().with_dialect_range(dialect, dialect))
        };
        let (end, client) = tokio::io::duplex(1 << 20);
        let (stream, outbound) = (backend.connect(), config.clone());
        let task = tokio::spawn(async move {
            let outbound = open_session(stream, outbound, SERVER_USER, SERVER_PASSWORD)
                .await
                .unwrap();
            assert_eq!(outbound.is_encrypted(), encrypt);
            let inbound = inbound().with_signing_required(true).with_encrypted_sessions(encrypt);
            reoriginate_with_pipes(client, outbound, Arc::new(inbound), AllowAll, pipes)
                .await
                .unwrap()
        });
        let session = open_session(end, config, PROXY_USER, PROXY_PASSWORD).await.unwrap();
        assert_eq!(session.is_encrypted(), encrypt);
        let tree = session.tree_connect("IPC$").await.unwrap();
        let (taken, relayed) = (open_pipe(&tree).await, open_pipe(&tree).await);
        let exchange = async |pipe: &File, first: &str, marked: bool| {
            for i in 0..20 {
                let data = format!("{first} {i}");
                pipe.write_all_at(0, data.as_bytes()).await.unwrap();
                let answer = String::from_utf8(pipe.read_at(0, 100).await.unwrap()).unwrap();
                let expected = if marked {
                    format!(">re:<{data}")
                } else {
                    format!("re:{data}")
                };
                assert_eq!(answer, expected);
            }
        };
        tokio::join!(exchange(&taken, "auth", true), exchange(&relayed, "plain", false));
        let written = server.written.lock().unwrap().clone();
        for first in ["<auth", "plain"] {
            let of_pipe: Vec<&Vec<u8>> = written.iter().filter(|w| w.starts_with(first.as_bytes())).collect();
            let expected: Vec<Vec<u8>> = (0..20).map(|i| format!("{first} {i}").into_bytes()).collect();
            assert_eq!(of_pipe, expected.iter().collect::<Vec<_>>());
        }
        assert_eq!(written.len(), 40);
        drop((taken, relayed, tree, session));
        finish(task).await;
        backend.handle.shutdown().await;
    }
}

/// Who answers the client of [`last_answers`].
#[derive(Debug, Clone, Copy)]
enum Answering {
    Server,
    Relay,
    Termination,
}

const LAST_READS: usize = 14;
const LAST_READ_LEN: usize = 65536;

/// What the near end of a connection takes before it is read, to be slow: little.
const RECEIVE_BUFFER: Option<u32> = Some(8192);

/// TLS between the ends of a connection.
struct Tls {
    server: tokio_rustls::TlsAcceptor,
    client: tokio_rustls::TlsConnector,
}

impl Tls {
    fn new() -> Self {
        use picky::key::{EcCurve, PrivateKey};
        use picky::x509::date::UtcDate;
        use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
        let certificate = picky::x509::certificate::CertificateBuilder::new()
            .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2100, 1, 1).unwrap())
            .self_signed(DirectoryName::new_common_name("localhost"), &key)
            .signature_hash_type(picky::signature::SignatureAlgorithm::Ecdsa(
                picky::hash::HashAlgorithm::SHA2_256,
            ))
            .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
            .build()
            .unwrap();
        let certificate = CertificateDer::from(certificate.to_der().unwrap());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivatePkcs8KeyDer::from(key.to_pkcs8().unwrap()).into(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            server: Arc::new(server).into(),
            client: Arc::new(client).into(),
        }
    }
}

/// Two ends of a TCP connection, of which the near one takes little before it is read; over TLS when there is some.
async fn pair(tls: Option<&Tls>) -> (Box<dyn raw::Stream>, Box<dyn raw::Stream>) {
    let Some(tls) = tls else {
        let (near, far) = tcp_pair(RECEIVE_BUFFER).await;
        return (Box::new(near), Box::new(far));
    };
    let (near, far) = connected(async || {
        let (near, far) = connect_tcp(RECEIVE_BUFFER).await?;
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        tokio::try_join!(tls.client.connect(name, near), tls.server.accept(far))
    })
    .await;
    (Box::new(near), Box::new(far))
}

/// A client asks for much, and says at once that nothing more comes, or breaks the protocol and goes on sending; returns
/// how many answers it gets, reading slowly.
async fn last_answers(answering: Answering, violates: bool, tls: Option<&Tls>, pause: std::time::Duration) -> usize {
    let backend = backend(|c| c).await;
    std::fs::write(
        backend.data.path().join("large.bin"),
        vec![7u8; LAST_READS * LAST_READ_LEN],
    )
    .unwrap();
    let (near, far) = pair(tls).await;
    let (user, password) = match answering {
        Answering::Termination => (PROXY_USER, PROXY_PASSWORD),
        _ => (SERVER_USER, SERVER_PASSWORD),
    };
    let policy = Policy::new().allow_any_share().allow_opaque(true);
    match answering {
        Answering::Server => backend.handle.serve_stream(far, None),
        Answering::Relay => {
            let (server, served) = pair(tls).await;
            backend.handle.serve_stream(served, None);
            tokio::spawn(async move { relay_streams(far, server, Relay::new(policy)).await.is_ok() });
        }
        Answering::Termination => {
            let server = backend.connect();
            tokio::spawn(async move {
                let outbound = open_session(server, patient(ClientConfig::default()), SERVER_USER, SERVER_PASSWORD)
                    .await
                    .unwrap();
                reoriginate(far, outbound, Arc::new(inbound()), policy).await.is_ok()
            });
        }
    }
    let (mut client, tree) = raw_client_of(near, user, password).await;
    let header = on_tree(&mut client, tree, Command::Create, false);
    client.send_encrypted(vec![(header, create("large.bin"))]).await;
    let ResponseBody::Create(opened) = finals(&mut client, 1).await.remove(0).body else {
        panic!("CREATE response expected");
    };
    for index in 0..LAST_READS {
        let header = on_tree(&mut client, tree, Command::Read, false);
        let read = ReadRequest {
            file_id: opened.file_id,
            offset: (index * LAST_READ_LEN) as u64,
            length: LAST_READ_LEN as u32,
            ..ReadRequest::default()
        };
        client.send_encrypted(vec![(header, RequestBody::Read(read))]).await;
    }
    if violates {
        // Then something that nobody reads.
        client.stream.write_all(b"\0\0\0\x0fthis is not SMB").await.unwrap();
        let _ = client.stream.write_all(&[0; 20_000]).await;
    } else {
        client.stream.shutdown().await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut received = 0;
    while let Some(messages) = client.receive().await {
        received += messages
            .iter()
            .filter(|m| matches!(&m.body, ResponseBody::Read(read) if read.data.len() == LAST_READ_LEN))
            .count();
        tokio::time::sleep(pause).await;
    }
    drop(client);
    tokio::time::timeout(PATIENCE, backend.handle.shutdown())
        .await
        .expect("the server ends");
    received
}

/// A socket that is closed before everything was read, or that gets something afterwards, resets the connection, and drops
/// what is still on its way to the other side. So whoever ends a connection waits for the peer to close it too.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_answers_get_to_a_slow_client() {
    expect_the_last_answers(None).await;
}

/// A client that leaves gets its last answer, after which the relay does not wait for the server to close the connection.
#[tokio::test]
async fn the_relay_ends_with_the_last_answer() {
    let (mut client, client_side) = tokio::io::duplex(4096);
    let (server_side, mut server) = tokio::io::duplex(4096);
    let relaying = tokio::spawn(relay_streams(client_side, server_side, Relay::new(Policy::new())));
    let mut header = Header::new(Command::Echo);
    header.message_id = 1;
    let request = Message::request(header.clone(), RequestBody::Echo).encode().unwrap();
    let request = ironsmb_tokio::pdu::transport_frame(&request).unwrap();
    client.write_all(&request).await.unwrap();
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    server.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, request);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!relaying.is_finished(), "the server did not answer yet");

    let started = std::time::Instant::now();
    header.flags |= HeaderFlags::SERVER_TO_REDIR;
    let response = Message::response(header, ResponseBody::Echo).encode().unwrap();
    let response = ironsmb_tokio::pdu::transport_frame(&response).unwrap();
    server.write_all(&response).await.unwrap();
    received.clear();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, response);
    drop(client);
    assert!(finish(relaying).await.is_ok());
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_millis(4500), "{took:?}");
}

/// A client that takes longer for its answers than a peer may do nothing (five seconds), but goes on reading.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_answers_get_to_a_very_slow_client() {
    let pause = std::time::Duration::from_millis(500);
    let received = tokio::join!(
        last_answers(Answering::Server, false, None, pause),
        last_answers(Answering::Relay, false, None, pause),
        last_answers(Answering::Termination, false, None, pause),
    );
    assert_eq!(received, (LAST_READS, LAST_READS, LAST_READS));
}

/// What a client wrote gets through the relay to a server that takes longer than a peer may do nothing, though the client
/// said that nothing more comes.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_requests_get_to_a_very_slow_server() {
    const LEN: usize = 60_000;
    const FRAMES: usize = 14;
    let (mut client, near) = tcp_pair(RECEIVE_BUFFER).await;
    // The far end of this pair takes little before it is read.
    let (mut server, far) = tcp_pair(RECEIVE_BUFFER).await;
    let relaying = tokio::spawn(async move {
        relay_streams(near, far, Relay::new(Policy::new().allow_opaque(true)))
            .await
            .is_ok()
    });
    let mut frame = (LEN as u32).to_be_bytes().to_vec();
    frame.extend(b"\xFDSMB");
    frame.resize(4 + LEN, 1);
    let sending = tokio::spawn(async move {
        for _ in 0..FRAMES {
            client.write_all(&frame).await.unwrap();
        }
        client.shutdown().await.unwrap();
        client
    });
    let mut received = 0;
    let mut buf = vec![0; 4 + LEN];
    // It answers what it gets, as servers do, which would reset a connection that was closed.
    while let Ok(1..) = server.read_exact(&mut buf).await {
        received += 1;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if server.write_all(b"\0\0\0\x04\xFDSMB").await.is_err() {
            break;
        }
    }
    drop(server);
    assert_eq!(received, FRAMES);
    drop(sending.await.unwrap());
    relaying.await.unwrap();
}

/// The same over TLS, where the `close_notify` alert ends the sending half.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_answers_get_to_a_slow_client_over_tls() {
    expect_the_last_answers(Some(&Tls::new())).await;
}

async fn expect_the_last_answers(tls: Option<&Tls>) {
    let mut failed = Vec::new();
    for answering in [Answering::Server, Answering::Relay, Answering::Termination] {
        for violates in [false, true] {
            // Again when the machine itself drops a connection, which some do now and then.
            let mut received = Vec::new();
            while received.len() < 4 && received.last() != Some(&LAST_READS) {
                received.push(last_answers(answering, violates, tls, std::time::Duration::from_millis(10)).await);
            }
            if received.last() != Some(&LAST_READS) {
                failed.push((answering, violates, received));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?} instead of {LAST_READS}");
}

/// Holds the answer of a CREATE at the filter until it is told to go on.
struct HoldCreate {
    answered: std::sync::mpsc::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

impl Filter for HoldCreate {
    fn on_response(&mut self, request: &RequestInfo, _status: NtStatus) {
        if request.command == Command::Create {
            let _ = self.answered.send(());
            let _ = self.resume.recv_timeout(PATIENCE);
        }
    }
}

/// A CANCEL that comes when the server just opened the file: the client gets the handle, or the file is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_that_crosses_its_answer_leaves_nothing_open() {
    let backend = backend(|c| c).await;
    let (answered, created) = std::sync::mpsc::channel();
    let (go_on, resume) = std::sync::mpsc::channel();
    let (proxy, task) = terminating_proxy(backend.connect(), inbound(), HoldCreate { answered, resume });
    let (mut client, tree) = raw_client(proxy).await;
    let RequestBody::Create(mut exclusive) = create(r"docs\real.txt") else {
        unreachable!()
    };
    exclusive.share_access = ShareAccess::empty();
    let opening = on_tree(&mut client, tree, Command::Create, false);
    let mut cancel = Header::new(Command::Cancel);
    cancel.message_id = opening.message_id;
    cancel.session_id = opening.session_id;
    client
        .send_encrypted(vec![(opening, RequestBody::Create(exclusive))])
        .await;
    tokio::task::spawn_blocking(move || created.recv_timeout(PATIENCE).unwrap())
        .await
        .unwrap();
    client.send_encrypted(vec![(cancel, RequestBody::Cancel)]).await;
    // The proxy reads the frames in order: once this one is answered, it saw the CANCEL.
    let echo = client.header(Command::Echo);
    client.send_encrypted(vec![(echo, RequestBody::Echo)]).await;
    let mut answers = finals(&mut client, 1).await;
    if answers[0].header.command != Command::Echo as u16 {
        answers.extend(finals(&mut client, 1).await);
    }
    go_on.send(()).unwrap();
    if answers.len() == 1 {
        answers.extend(finals(&mut client, 1).await);
    }
    let opened = answers.iter().find_map(|answer| match &answer.body {
        ResponseBody::Create(created) => Some(created.file_id),
        _ => None,
    });
    if let Some(file_id) = opened {
        let header = on_tree(&mut client, tree, Command::Close, false);
        client.send_encrypted(vec![(header, close(file_id))]).await;
        assert_eq!(statuses(&finals(&mut client, 1).await), [NtStatus::SUCCESS]);
    }
    let direct = open_session(
        backend.connect(),
        patient(ClientConfig::default()),
        SERVER_USER,
        SERVER_PASSWORD,
    )
    .await
    .unwrap();
    let share = direct.tree_connect("data").await.unwrap();
    assert_eq!(share.read_file(r"docs\real.txt").await.unwrap(), b"the real file");
    drop(client);
    finish(task).await;
    backend.handle.shutdown().await;
}
