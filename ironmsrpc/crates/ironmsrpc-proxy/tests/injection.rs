//! Credential injection, as Devolutions Gateway does it for RDP: the client authenticates to the proxy with a
//! proxy credential (`EXAMPLE\alice`), the proxy terminates that authentication, tells who the client is, then
//! binds to the server with the target credential (`EXAMPLE\bob`) and makes each call again there. Each side has
//! its own security context: the proxy checks and removes the client's signature or sealing, then signs or seals
//! again for the server. With NTLM and SPNEGO at the connect, integrity and privacy levels, over TCP, RPC over
//! HTTP and SMB named pipes on both sides, against ironmsrpc-server. (Kerberos acceptance, which needs a KDC, is
//! in `proxy.rs`'s live tests.)

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, AuthType, MIN_MAX_FRAG, SyntaxId, status};
use ironmsrpc_proxy::{ClientIdentity, Filter, PduFramer, reoriginate_to};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, PipeEndpoint, PipeServer, Server, Service, Services, SspiAuthenticator, User,
};
use ironmsrpc_tokio::http::{HttpChannels, HttpTransport};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, smb, sspi_binder};
use ironsmb_server::{PipeFactory, PipeHandler};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OP_ECHO: u16 = 0;
const OP_WHOAMI: u16 = 1;
const PIPE: &str = "echorpc";

struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            OP_ECHO => Ok(stub.to_vec()),
            OP_WHOAMI => Ok(call.client.unwrap_or_default().as_bytes().to_vec()),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

/// The server knows the target account only.
fn target_users() -> Arc<SspiAuthenticator> {
    Arc::new(SspiAuthenticator::new(
        "TARGET",
        vec![User::new("bob", "EXAMPLE", "Target1!")],
    ))
}

/// The proxy knows the proxy account only.
fn proxy_config() -> ConnectionConfig {
    let users = SspiAuthenticator::new("GATEWAY", vec![User::new("alice", "EXAMPLE", "Proxy1!")]);
    ConnectionConfig::new(Vec::new())
        .with_authenticator(Arc::new(users))
        .with_min_auth_level(AuthLevel::CONNECT)
}

fn binder(user: &str, password: &str, package: AuthPackage, level: AuthLevel, interfaces: Vec<SyntaxId>) -> Binder {
    binder_for(user, password, package, level, interfaces, "host/testserver")
}

fn binder_for(
    user: &str,
    password: &str,
    package: AuthPackage,
    level: AuthLevel,
    interfaces: Vec<SyntaxId>,
    spn: &str,
) -> Binder {
    let mut config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
    // Small fragments: calls span several, each signed or sealed on its own.
    config.max_xmit_frag = MIN_MAX_FRAG;
    config.max_recv_frag = MIN_MAX_FRAG;
    let mut credentials = Credentials::new(user, password);
    credentials.package = package;
    sspi_binder(config, &credentials, spn).unwrap()
}

/// The account the proxy binds to the server with.
#[derive(Clone)]
struct Target {
    user: String,
    password: String,
    spn: String,
}

impl Default for Target {
    fn default() -> Self {
        Self {
            user: String::from("EXAMPLE\\bob"),
            password: String::from("Target1!"),
            spn: String::from("host/testserver"),
        }
    }
}

/// The client the proxy verified, and the level of the association it opened to the server for it.
type Connected = (Option<ClientIdentity>, AuthLevel);

/// What the proxy saw: the clients its filter was told about, the identities its connector got, and how many
/// times it connected to the server.
#[derive(Clone, Default)]
struct Seen {
    clients: Arc<Mutex<Vec<Option<ClientIdentity>>>>,
    connected: Arc<Mutex<Vec<Connected>>>,
    connections: Arc<AtomicUsize>,
}

/// Records the client, and refuses it when asked.
struct Clients {
    seen: Seen,
    refuse: bool,
}

impl Filter for Clients {
    fn on_client(&mut self, client: Option<&ClientIdentity>) -> bool {
        self.seen.clients.lock().unwrap().push(client.cloned());
        !self.refuse
    }
}

/// The server side of the proxy for one client connection: terminates it, then binds to the server as bob at
/// `level` with `connect_to`.
async fn proxy_one<C, S, Fut>(
    client: C,
    seen: Seen,
    refuse: bool,
    level: AuthLevel,
    connect_to: impl FnOnce(Binder) -> Fut,
) where
    C: Transport,
    S: Transport,
    Fut: Future<Output = ironmsrpc_tokio::Result<RpcClient<S>>>,
{
    inject(client, seen, refuse, level, Target::default(), connect_to).await;
}

/// [`proxy_one`] towards `target`.
async fn inject<C, S, Fut>(
    client: C,
    seen: Seen,
    refuse: bool,
    level: AuthLevel,
    target: Target,
    connect_to: impl FnOnce(Binder) -> Fut,
) where
    C: Transport,
    S: Transport,
    Fut: Future<Output = ironmsrpc_tokio::Result<RpcClient<S>>>,
{
    let mut filter = Clients {
        seen: seen.clone(),
        refuse,
    };
    let connect = move |identity: Option<ClientIdentity>, interfaces: Vec<SyntaxId>| async move {
        seen.connections.fetch_add(1, Ordering::SeqCst);
        // The target credential, chosen for the verified client.
        assert_eq!(
            identity.as_ref().map(|i| i.name.to_ascii_lowercase()).as_deref(),
            Some("example\\alice")
        );
        let binder = binder_for(
            &target.user,
            &target.password,
            AuthPackage::Ntlm,
            level,
            interfaces,
            &target.spn,
        );
        let association = connect_to(binder).await?;
        seen.connected
            .lock()
            .unwrap()
            .push((identity, association.association().auth_level()));
        Ok(association)
    };
    if let Err(error) = reoriginate_to(client, connect, proxy_config(), &mut filter).await {
        tracing::debug!(%error, "the injecting proxy ended");
    }
}

/// A proxy on TCP towards the server's TCP port.
async fn start_tcp_proxy(server: SocketAddr, seen: Seen, refuse: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            let level = *OUTBOUND.lock().unwrap();
            tokio::spawn(async move {
                proxy_one(StreamTransport::new(tcp), seen.clone(), refuse, level, |binder| {
                    RpcClient::connect_tcp("127.0.0.1", server.port(), binder)
                })
                .await;
            });
        }
    });
    address
}

/// The level the TCP proxy binds to the server with, set by each case of the matrix.
static OUTBOUND: Mutex<AuthLevel> = Mutex::new(AuthLevel::PKT_PRIVACY);

async fn start_server() -> SocketAddr {
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(target_users());
    let (address, _task) = Server::new(Services::new(vec![Arc::new(Echo)]), config)
        .spawn_local()
        .await
        .unwrap();
    address
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn is_denied<T: core::fmt::Debug>(result: &ironmsrpc_tokio::Result<T>) -> bool {
    matches!(result, Err(Error::Fault { status, .. }) if *status == status::ERROR_ACCESS_DENIED)
}

/// NTLM and SPNEGO into the proxy, at each level, the proxy binding to the server at the same level with its
/// own context: the server sees bob, the filter and the connector see alice, the stubs come back whole.
#[tokio::test(flavor = "multi_thread")]
async fn each_package_and_level() {
    let server = start_server().await;
    for package in [AuthPackage::Ntlm, AuthPackage::Negotiate] {
        for level in [AuthLevel::CONNECT, AuthLevel::PKT_INTEGRITY, AuthLevel::PKT_PRIVACY] {
            let what = format!("{package:?} at {level:?}");
            *OUTBOUND.lock().unwrap() = level;
            let seen = Seen::default();
            let proxy = start_tcp_proxy(server, seen.clone(), false).await;
            let rpc = RpcClient::connect_tcp(
                "127.0.0.1",
                proxy.port(),
                binder("EXAMPLE\\alice", "Proxy1!", package, level, vec![ECHO]),
            )
            .await
            .unwrap_or_else(|e| panic!("{what}: bind to the proxy: {e}"));
            assert_eq!(rpc.association().auth_level(), level, "{what}");
            let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
            assert_eq!(
                whoami.to_ascii_lowercase(),
                b"example\\bob",
                "{what}: the server sees the target account"
            );
            let big = pattern(70_000);
            assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big, "{what}");
            rpc.close().await.unwrap();

            let auth_type = if package == AuthPackage::Ntlm {
                AuthType::WINNT
            } else {
                AuthType::GSS_NEGOTIATE
            };
            let clients = seen.clients.lock().unwrap().clone();
            assert_eq!(clients.len(), 1, "{what}: on_client once");
            let client = clients[0].clone().expect("an authenticated client");
            assert_eq!(client.name.to_ascii_lowercase(), "example\\alice", "{what}");
            assert_eq!((client.auth_type, client.auth_level), (auth_type, level), "{what}");
            let connected = seen.connected.lock().unwrap().clone();
            assert_eq!(connected.len(), 1, "{what}: one outbound association");
            assert_eq!(connected[0].0.as_ref(), Some(&client), "{what}");
            assert_eq!(connected[0].1, level, "{what}: the outbound level");
        }
    }
}

/// A wrong proxy password fails the bind to the proxy, and a client the filter refuses gets every call denied:
/// in both cases the proxy never connects to the server.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_and_refused_client() {
    let server = start_server().await;
    let seen = Seen::default();
    let proxy = start_tcp_proxy(server, seen.clone(), false).await;
    let wrong = binder(
        "EXAMPLE\\alice",
        "wrong",
        AuthPackage::Ntlm,
        AuthLevel::PKT_PRIVACY,
        vec![ECHO],
    );
    if let Ok(rpc) = RpcClient::connect_tcp("127.0.0.1", proxy.port(), wrong).await {
        // NTLM's last leg is not answered: the first call shows the failure.
        assert!(rpc.call(&ECHO, OP_ECHO, None, b"x").await.is_err());
    }
    // The target account is no proxy account either.
    let target = binder(
        "EXAMPLE\\bob",
        "Target1!",
        AuthPackage::Ntlm,
        AuthLevel::PKT_PRIVACY,
        vec![ECHO],
    );
    if let Ok(rpc) = RpcClient::connect_tcp("127.0.0.1", proxy.port(), target).await {
        assert!(rpc.call(&ECHO, OP_ECHO, None, b"x").await.is_err());
    }
    assert_eq!(seen.connections.load(Ordering::SeqCst), 0);

    let refused = Seen::default();
    let proxy = start_tcp_proxy(server, refused.clone(), true).await;
    let rpc = RpcClient::connect_tcp(
        "127.0.0.1",
        proxy.port(),
        binder(
            "EXAMPLE\\alice",
            "Proxy1!",
            AuthPackage::Ntlm,
            AuthLevel::PKT_PRIVACY,
            vec![ECHO],
        ),
    )
    .await
    .unwrap();
    assert!(is_denied(&rpc.call(&ECHO, OP_ECHO, None, b"x").await));
    assert!(is_denied(&rpc.call(&ECHO, OP_WHOAMI, None, b"").await));
    assert_eq!(refused.clients.lock().unwrap().len(), 1);
    assert_eq!(refused.connections.load(Ordering::SeqCst), 0);
}

/// RPC over HTTP on both sides: the client's two connections paired by `HttpChannels` into the proxy's inbound
/// transport, and an RPC over HTTP association to the server's `ncacn_http` endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn over_rpc_over_http() {
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(target_users());
    let (server, _task) = Server::new(Services::new(vec![Arc::new(Echo)]), config)
        .spawn_local_http()
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let seen = Seen::default();
    let shared = seen.clone();
    tokio::spawn(async move {
        let channels = HttpChannels::new();
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (channels, seen) = (channels.clone(), shared.clone());
            tokio::spawn(async move {
                let Some(inbound) = channels.offer(tcp).await.unwrap() else {
                    return;
                };
                proxy_one(inbound, seen, false, AuthLevel::PKT_PRIVACY, |binder| async move {
                    RpcClient::bind(HttpTransport::direct("127.0.0.1", server.port()).await?, binder).await
                })
                .await;
            });
        }
    });

    let transport = HttpTransport::direct("127.0.0.1", proxy.port()).await.unwrap();
    let rpc = RpcClient::bind(
        transport,
        binder(
            "EXAMPLE\\alice",
            "Proxy1!",
            AuthPackage::Negotiate,
            AuthLevel::PKT_INTEGRITY,
            vec![ECHO],
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        rpc.call(&ECHO, OP_WHOAMI, None, b"")
            .await
            .unwrap()
            .to_ascii_lowercase(),
        b"example\\bob"
    );
    let big = pattern(100_000);
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    rpc.close().await.unwrap();
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

/// An ironmsrpc-server pipe endpoint as an SMB server's pipe.
struct RpcPipe(PipeServer);

impl PipeHandler for RpcPipe {
    fn write(&mut self, data: &[u8]) {
        self.0.write(data);
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.0.next_message()
    }
}

/// A pipe of the proxy's SMB server whose byte stream goes to an injecting proxy: what the client writes reaches
/// it, and each PDU it answers is one pipe message. ironsmb-server's pipes are synchronous: it reads the answer
/// of an `FSCTL_PIPE_TRANSCEIVE` right after the write, so the pipe waits for it when the PDU written expects one.
struct ProxyPipe {
    to_proxy: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    from_proxy: std::sync::mpsc::Receiver<Vec<u8>>,
    written: PduFramer,
    /// A bind, alter_context or last fragment of a request was written, not yet answered in full.
    expecting: bool,
}

impl PipeHandler for ProxyPipe {
    fn write(&mut self, data: &[u8]) {
        for pdu in self.written.push(data).unwrap_or_default() {
            let (kind, flags) = (pdu[2], pdu[3]);
            // request (0) with PFC_LAST_FRAG, bind (11), alter_context (14).
            if (kind == 0 && flags & 0x02 != 0) || kind == 11 || kind == 14 {
                self.expecting = true;
            }
        }
        let _ = self.to_proxy.send(data.to_vec());
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        let message = if self.expecting {
            tokio::task::block_in_place(|| self.from_proxy.recv_timeout(std::time::Duration::from_secs(10))).ok()
        } else {
            self.from_proxy.try_recv().ok()
        }?;
        // A response, until its last fragment; any other answer is whole.
        let (kind, flags) = (message[2], message[3]);
        if kind != 2 || flags & 0x02 != 0 {
            self.expecting = false;
        }
        Some(message)
    }
}

async fn smb_ipc(server: SocketAddr, user: &str, password: &str) -> smb::Tree {
    let client = smb::Client::connect(server, "localhost", smb::ClientConfig::default())
        .await
        .unwrap();
    let mut credentials = smb::Credentials::new(user, password).with_package(smb::connector::SspiPackage::Ntlm);
    credentials.backend = smb::connector::SspiBackend::Portable;
    let session = client.authenticate(&credentials).await.expect("SMB session");
    session.tree_connect("IPC$").await.expect("IPC$")
}

/// Named pipes on both sides: the client opens `\pipe\echorpc` on the proxy's SMB server, whose byte stream
/// the proxy terminates; the proxy opens `\pipe\echorpc` on the server's SMB server. (The SMB sessions have
/// their own accounts; RPC security runs inside the pipes.)
#[tokio::test(flavor = "multi_thread")]
async fn over_named_pipes() {
    let endpoint = PipeEndpoint::new(
        Services::new(vec![Arc::new(Echo)]),
        ConnectionConfig::new(Vec::new()).with_authenticator(target_users()),
    );
    let factory: PipeFactory = Arc::new(move || Box::new(RpcPipe(endpoint.open())));
    let target = ironsmb_server::Server::bind(
        "127.0.0.1:0",
        ironsmb_server::ServerConfig::default()
            .with_user(ironsmb_server::User::new("smbtarget", "Smb1!"))
            .with_pipe(PIPE, factory),
    )
    .await
    .unwrap()
    .spawn();
    let target_address = target.local_addr();

    let seen = Seen::default();
    let shared = seen.clone();
    let runtime = tokio::runtime::Handle::current();
    let factory: PipeFactory = Arc::new(move || {
        let (to_proxy, mut from_client) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (to_client, from_proxy) = std::sync::mpsc::channel();
        let seen = shared.clone();
        runtime.spawn(async move {
            let (mut pipe, proxy_side) = tokio::io::duplex(64 * 1024);
            tokio::spawn(proxy_one(
                StreamTransport::new(proxy_side),
                seen,
                false,
                AuthLevel::PKT_PRIVACY,
                move |binder| async move {
                    let ipc = smb_ipc(target_address, "smbtarget", "Smb1!").await;
                    RpcClient::connect_pipe(&ipc, PIPE, binder).await
                },
            ));
            let mut framer = PduFramer::new();
            let mut buffer = vec![0; 64 * 1024];
            loop {
                tokio::select! {
                    written = from_client.recv() => match written {
                        Some(bytes) => if pipe.write_all(&bytes).await.is_err() { break },
                        None => break,
                    },
                    read = pipe.read(&mut buffer) => match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => for pdu in framer.push(&buffer[..n]).unwrap() {
                            if to_client.send(pdu).is_err() { return }
                        },
                    },
                }
            }
        });
        Box::new(ProxyPipe {
            to_proxy,
            from_proxy,
            written: PduFramer::new(),
            expecting: false,
        })
    });
    let proxy = ironsmb_server::Server::bind(
        "127.0.0.1:0",
        ironsmb_server::ServerConfig::default()
            .with_user(ironsmb_server::User::new("smbclient", "Smb2!"))
            .with_pipe(PIPE, factory),
    )
    .await
    .unwrap()
    .spawn();

    let ipc = smb_ipc(proxy.local_addr(), "smbclient", "Smb2!").await;
    let rpc = RpcClient::connect_pipe(
        &ipc,
        PIPE,
        binder(
            "EXAMPLE\\alice",
            "Proxy1!",
            AuthPackage::Ntlm,
            AuthLevel::PKT_PRIVACY,
            vec![ECHO],
        ),
    )
    .await
    .expect("bind to the proxy over its pipe");
    assert_eq!(
        rpc.call(&ECHO, OP_WHOAMI, None, b"")
            .await
            .unwrap()
            .to_ascii_lowercase(),
        b"example\\bob"
    );
    let big = pattern(30_000);
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    rpc.close().await.unwrap();
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    target.shutdown().await;
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// Live: the client authenticates to the proxy as alice (one of the proxy's users), the proxy binds to a Windows
/// server with the account of `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD` over TCP, the `epmapper`
/// named pipe and, with `IRONMSRPC_TEST_RPC_PROXY`, RPC over HTTP through that RPC proxy (port 80, to the
/// server's port 593); each at the connect, integrity and privacy levels on the client's side, privacy on the
/// server's.
#[tokio::test(flavor = "multi_thread")]
async fn live_injection_to_windows() {
    use ironmsrpc_tokio::epm;
    use ironmsrpc_tokio::http::{ProxyAuth, ProxyOptions, TcpProxyConnector};

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let rpc_proxy = env("IRONMSRPC_TEST_RPC_PROXY");
    let target = Target {
        user: user.clone(),
        password: password.clone(),
        spn: format!("host/{server}"),
    };
    let mut ways = vec!["tcp", "pipe"];
    if rpc_proxy.is_some() {
        ways.push("http");
    }
    for way in ways {
        for (package, level) in [
            (AuthPackage::Ntlm, AuthLevel::CONNECT),
            (AuthPackage::Negotiate, AuthLevel::PKT_INTEGRITY),
            (AuthPackage::Ntlm, AuthLevel::PKT_PRIVACY),
        ] {
            let what = format!("{way}, {package:?} at {level:?}");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = listener.local_addr().unwrap();
            let seen = Seen::default();
            let (shared, target, server, rpc_proxy) = (seen.clone(), target.clone(), server.clone(), rpc_proxy.clone());
            let (user, password) = (user.clone(), password.clone());
            let task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let client = StreamTransport::new(tcp);
                let privacy = AuthLevel::PKT_PRIVACY;
                match way {
                    "tcp" => {
                        inject(client, shared, false, privacy, target, |binder| async move {
                            RpcClient::connect_tcp(&server, epm::EPM_PORT, binder).await
                        })
                        .await;
                    }
                    "pipe" => {
                        inject(client, shared, false, privacy, target, |binder| async move {
                            let smb =
                                smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
                                    .await
                                    .expect("SMB to the server");
                            let session = smb
                                .authenticate(&smb::Credentials::new(user, password))
                                .await
                                .expect("SMB to the server");
                            let ipc = session.tree_connect("IPC$").await.expect("SMB to the server");
                            RpcClient::connect_pipe(&ipc, "epmapper", binder).await
                        })
                        .await;
                    }
                    _ => {
                        let rpc_proxy = rpc_proxy.unwrap();
                        inject(client, shared, false, privacy, target, |binder| async move {
                            let mut options = ProxyOptions::new(rpc_proxy.clone(), server.clone(), 593);
                            options.auth = Some(ProxyAuth::with_credentials(
                                Credentials::new(user, password),
                                format!("HTTP/{rpc_proxy}"),
                                ironmsrpc_tokio::default_network_client(),
                            ));
                            let connector = Arc::new(TcpProxyConnector::new(rpc_proxy, 80));
                            RpcClient::bind(HttpTransport::connect_proxy(connector, &options).await?, binder).await
                        })
                        .await;
                    }
                }
            });
            let rpc = RpcClient::connect_tcp(
                "127.0.0.1",
                proxy.port(),
                binder("EXAMPLE\\alice", "Proxy1!", package, level, vec![epm::EPM]),
            )
            .await
            .unwrap_or_else(|e| panic!("{what}: bind to the proxy: {e}"));
            for _ in 0..3 {
                let mapped = epm::map_tcp_with(&rpc, epm::EPM).await;
                assert!(
                    matches!(mapped, Ok(_) | Err(Error::EndpointNotFound)),
                    "{what}: {mapped:?}"
                );
            }
            rpc.close().await.unwrap();
            task.await.unwrap();
            let connected = seen.connected.lock().unwrap().clone();
            assert_eq!(connected.len(), 1, "{what}: one association to the server");
            let client = connected[0].0.clone().expect("the client is known");
            assert_eq!(
                (client.auth_level, connected[0].1),
                (level, AuthLevel::PKT_PRIVACY),
                "{what}"
            );
        }
    }
}
