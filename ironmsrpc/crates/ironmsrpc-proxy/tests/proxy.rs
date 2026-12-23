//! Client -> proxy -> server: the relay (allow, deny, rewrite, held stubs, bind filtering) at each
//! authentication level, and terminate-and-reoriginate with injected credentials, against the test server of
//! ironmsrpc-server. The live tests run the same through the proxy to a Windows server: they need
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`, and for the proxy's Kerberos
//! through a KDC proxy `IRONMSRPC_TEST_KDC_PROXY` and `IRONMSRPC_TEST_KDC_PROXY_CA`. Kerberos acceptance needs a
//! service account too: `IRONMSRPC_TEST_SERVICE_SPN`, `IRONMSRPC_TEST_SERVICE_ACCOUNT` (`account@REALM`) and
//! `IRONMSRPC_TEST_SERVICE_PASSWORD`.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironmsrpc-tokio/tests/memory/mod.rs"]
mod memory;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::sspi::network_client::NetworkClient;
use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, MIN_MAX_FRAG, SyntaxId, status};
use ironmsrpc_proxy::{
    BindInfo, ClientIdentity, Filter, Relay, RequestInfo, StubVisibility, Verdict, relay, reoriginate,
    reoriginate_streams,
};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, KerberosService, Server, Service, Services, SspiAuthenticator, User,
};
use ironmsrpc_tokio::http::{HttpChannels, HttpTransport};
use ironmsrpc_tokio::kdc_proxy::{KdcNetworkClient, KdcProxyOptions};
use ironmsrpc_tokio::{
    Error, RpcClient, StreamTransport, Transport, default_network_client, epm, sspi_binder, sspi_binder_with,
};
use tokio::io::DuplexStream;
use tokio::net::TcpStream;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const FORBIDDEN: SyntaxId = SyntaxId::new(Uuid::new(0x8765_4321, 0x0FED, 0xCBA9, [8, 7, 6, 5, 4, 3, 2, 1]), 2, 0);
const OP_ECHO: u16 = 0;
const OP_WHOAMI: u16 = 1;
/// The filter denies it.
const OP_DENIED: u16 = 7;
/// The filter holds its stub and rewrites `secret` into `public`.
const OP_REWRITTEN: u16 = 8;
/// Streams on the server: the request is echoed part by part.
const OP_STREAM: u16 = 9;

/// The streaming echo got the first part of a request.
static STREAM_STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Echoes stubs and names the client; counts the calls it serves.
struct Echo {
    interface: SyntaxId,
    calls: Arc<AtomicUsize>,
}

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        self.interface
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match opnum {
            OP_ECHO | OP_DENIED | OP_REWRITTEN | OP_STREAM => Ok(stub.to_vec()),
            OP_WHOAMI => Ok(call.client.unwrap_or_default().as_bytes().to_vec()),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }

    fn streams(&self, opnum: u16) -> bool {
        opnum == OP_STREAM
    }

    fn call_streaming(
        &self,
        _call: &CallInfo<'_>,
        _opnum: u16,
        input: &mut ironmsrpc_server::StubInput,
        output: &mut ironmsrpc_server::StubOutput,
    ) -> Result<(), u32> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut parts = Vec::new();
        for part in input {
            STREAM_STARTED.store(true, Ordering::SeqCst);
            parts.push(part);
        }
        // [in] pipes are read before [out] pipes are written, as a DCE server does.
        for part in parts {
            if !output.send(part) {
                break;
            }
        }
        Ok(())
    }
}

/// What the filter saw.
#[derive(Debug, Default)]
struct Seen {
    binds: Vec<BindInfo>,
    requests: Vec<(RequestInfo, Option<Vec<u8>>)>,
    responses: usize,
    /// What a terminating proxy said of each client.
    clients: Vec<Option<ClientIdentity>>,
}

#[derive(Clone, Default)]
struct TestFilter(Arc<Mutex<Seen>>);

impl Filter for TestFilter {
    fn on_client(&mut self, client: Option<&ClientIdentity>) -> bool {
        self.0.lock().unwrap().clients.push(client.cloned());
        true
    }

    fn on_bind(&mut self, bind: &BindInfo) -> bool {
        self.0.lock().unwrap().binds.push(bind.clone());
        !bind.interfaces.contains(&FORBIDDEN)
    }

    fn wants_stub(&mut self, request: &RequestInfo) -> bool {
        request.opnum == OP_REWRITTEN || request.opnum == OP_ECHO || request.interface == Some(epm::EPM)
    }

    fn on_request(&mut self, request: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
        self.0
            .lock()
            .unwrap()
            .requests
            .push((request.clone(), stub.map(<[u8]>::to_vec)));
        match request.opnum {
            OP_DENIED => Verdict::deny(),
            OP_REWRITTEN => match stub {
                Some(stub) => Verdict::Rewrite(String::from_utf8_lossy(stub).replace("secret", "public").into_bytes()),
                None => Verdict::Rewrite(b"public".to_vec()),
            },
            _ => Verdict::Allow,
        }
    }

    fn on_response(&mut self, _request: &RequestInfo, _result: Result<Option<&[u8]>, u32>) {
        self.0.lock().unwrap().responses += 1;
    }
}

fn authenticator() -> Arc<SspiAuthenticator> {
    Arc::new(SspiAuthenticator::new(
        "TESTSERVER",
        vec![User::new("alice", "EXAMPLE", "Passw0rd!")],
    ))
}

/// The test server, and the number of calls it served.
fn start_server() -> (SocketAddr, Arc<AtomicUsize>) {
    start_server_with(authenticator())
}

fn start_server_with(authenticator: Arc<SspiAuthenticator>) -> (SocketAddr, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let services = Services::new(vec![
        Arc::new(Echo {
            interface: ECHO,
            calls: Arc::clone(&calls),
        }),
        Arc::new(Echo {
            interface: FORBIDDEN,
            calls: Arc::clone(&calls),
        }),
    ]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator);
    let address = memory::start(Server::new(services, config));
    (address, calls)
}

/// Connects to the test server, or to a live one.
async fn connect_to(server: &str) -> DuplexStream {
    if let Ok(address) = server.parse::<SocketAddr>()
        && address.ip() == memory::HOST
    {
        return memory::connect(address).unwrap();
    }
    let mut live = TcpStream::connect(server).await.unwrap();
    let (stream, mut copied) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { tokio::io::copy_bidirectional(&mut copied, &mut live).await });
    stream
}

/// A relaying proxy to `server` (`host:port`) with `filter`: one outbound connection per client connection.
fn start_relay<F: Filter + Clone + Send + 'static>(server: String, filter: F) -> SocketAddr {
    memory::serve(move |client| {
        let (server, filter) = (server.clone(), filter.clone());
        async move {
            let outbound = StreamTransport::new(connect_to(&server).await);
            let result = relay(
                StreamTransport::new(client),
                outbound,
                Relay::new(filter).with_response_stubs(),
            )
            .await;
            if let Err(error) = result {
                tracing::debug!(%error, "relay ended");
            }
        }
    })
}

fn ntlm(user: &str, password: &str) -> Credentials {
    let mut credentials = Credentials::new(user, password);
    credentials.package = AuthPackage::Ntlm;
    credentials
}

async fn client(
    proxy: SocketAddr,
    level: AuthLevel,
    interfaces: Vec<SyntaxId>,
) -> Result<RpcClient<StreamTransport<DuplexStream>>, Error> {
    let mut config = BindConfig::new(interfaces).with_auth_level(level);
    config.max_xmit_frag = MIN_MAX_FRAG;
    config.max_recv_frag = MIN_MAX_FRAG;
    let binder = if level == AuthLevel::NONE {
        Binder::new(config).unwrap()
    } else {
        sspi_binder(config, &ntlm("EXAMPLE\\alice", "Passw0rd!"), "host/testserver").unwrap()
    };
    connect(proxy, binder).await
}

async fn connect(address: SocketAddr, binder: Binder) -> Result<RpcClient<StreamTransport<DuplexStream>>, Error> {
    RpcClient::bind(StreamTransport::new(memory::connect(address)?), binder).await
}

fn is_denied<T: core::fmt::Debug>(result: &Result<T, Error>) -> bool {
    matches!(
        result,
        Err(Error::Fault {
            status: status::ERROR_ACCESS_DENIED,
            ..
        })
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_at_each_level() {
    let (server, served) = start_server();
    for level in [
        AuthLevel::NONE,
        AuthLevel::CONNECT,
        AuthLevel::PKT_INTEGRITY,
        AuthLevel::PKT_PRIVACY,
    ] {
        let filter = TestFilter::default();
        let proxy = start_relay(server.to_string(), filter.clone());
        let rpc = client(proxy, level, vec![ECHO]).await.unwrap();
        let visibility = StubVisibility::of(level);

        // Allowed, through the relay byte for byte; held for the filter unless sealed.
        let big: Vec<u8> = (0..20_000u32).map(|i| (i % 249) as u8).collect();
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big, "{level:?}");
        let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
        let expected: &[u8] = if level == AuthLevel::NONE {
            b""
        } else {
            b"EXAMPLE\\alice"
        };
        assert_eq!(whoami.to_ascii_lowercase(), expected.to_ascii_lowercase());

        // Denied: a fault from the proxy, nothing reaches the server. A protected association is then closed:
        // the server would reject the client's next PDU, its sequence number having skipped the denied ones.
        let before = served.load(Ordering::SeqCst);
        assert!(is_denied(&rpc.call(&ECHO, OP_DENIED, None, &big).await), "{level:?}");
        assert_eq!(served.load(Ordering::SeqCst), before);
        let rpc = if visibility == StubVisibility::Clear {
            rpc
        } else {
            assert!(
                rpc.call(&ECHO, OP_ECHO, None, b"x").await.is_err(),
                "{level:?}: still open"
            );
            client(proxy, level, vec![ECHO]).await.unwrap()
        };

        // Rewritten when the stub is in the clear (and cut into fragments again); denied otherwise.
        let mut secret = b"the secret word is secret".repeat(200);
        secret.extend_from_slice(b"!");
        let rewritten = rpc.call(&ECHO, OP_REWRITTEN, None, &secret).await;
        if visibility == StubVisibility::Clear {
            let expected = String::from_utf8_lossy(&secret)
                .replace("secret", "public")
                .into_bytes();
            assert_eq!(rewritten.unwrap(), expected);
        } else {
            assert!(is_denied(&rewritten), "{level:?}: {rewritten:?}");
        }
        let rpc = if visibility == StubVisibility::Clear {
            rpc
        } else {
            client(proxy, level, vec![ECHO]).await.unwrap()
        };
        // The association survives all of that.
        assert_eq!(
            echoed(rpc.call(&ECHO, OP_ECHO, None, b"still here").await.unwrap()),
            b"still here"
        );
        rpc.close().await.unwrap();

        let seen = filter.0.lock().unwrap();
        assert_eq!(seen.binds[0].interfaces, vec![ECHO]);
        let expected_auth = (level != AuthLevel::NONE).then_some(level);
        assert_eq!(seen.binds[0].auth.map(|(_, level)| level), expected_auth);
        for (request, _) in &seen.requests {
            assert_eq!(
                request.interface,
                Some(ECHO),
                "the opnum and interface are always visible"
            );
            assert_eq!(request.visibility, visibility);
        }
        // The first call: the filter saw its plaintext stub, unless it was sealed.
        let (first, stub) = &seen.requests[0];
        assert_eq!(first.opnum, OP_ECHO);
        assert_eq!(
            stub.as_deref(),
            (visibility != StubVisibility::Sealed).then_some(&big[..])
        );
        assert!(seen.responses >= 3, "{level:?}: {} responses", seen.responses);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bind_filtering() {
    let (server, _) = start_server();
    let proxy = start_relay(server.to_string(), TestFilter::default());
    // A bind with a forbidden interface gets a bind_nak.
    assert!(matches!(
        client(proxy, AuthLevel::NONE, vec![FORBIDDEN]).await,
        Err(Error::Connector(_))
    ));
    // An alter_context that adds it gets a fault; the association goes on (alter_context PDUs are not numbered).
    let rpc = client(proxy, AuthLevel::PKT_PRIVACY, vec![ECHO]).await.unwrap();
    assert!(rpc.alter_context(FORBIDDEN, false).await.is_err());
    assert_eq!(echoed(rpc.call(&ECHO, OP_ECHO, None, b"ok").await.unwrap()), b"ok");
}

/// A proxy that terminates clients (unauthenticated, or authenticated by `clients`) and calls `server` with
/// `credentials` at `PKT_PRIVACY`, reaching the KDC with `network`.
fn start_reoriginating(
    server: String,
    spn: String,
    credentials: Credentials,
    interfaces: Vec<SyntaxId>,
    network: Arc<dyn NetworkClient + Send + Sync>,
    clients: Option<Arc<SspiAuthenticator>>,
) -> (SocketAddr, TestFilter) {
    let filter = TestFilter::default();
    let shared = filter.clone();
    let address = memory::serve(move |client| {
        let (server, spn, credentials, interfaces, mut filter, network, clients) = (
            server.clone(),
            spn.clone(),
            credentials.clone(),
            interfaces.clone(),
            shared.clone(),
            Arc::clone(&network),
            clients.clone(),
        );

        async move {
            let config = BindConfig::new(interfaces.clone())
                .with_ndr64(false)
                .with_auth_level(AuthLevel::PKT_PRIVACY);
            let binder = sspi_binder_with(config, &credentials, &spn, network).unwrap();
            let outbound = StreamTransport::new(connect_to(&server).await);
            let outbound = RpcClient::bind(outbound, binder).await.unwrap();
            let mut inbound = ConnectionConfig::new(interfaces);
            if let Some(clients) = clients {
                inbound = inbound.with_authenticator(clients);
            }
            let result = reoriginate(StreamTransport::new(client), &outbound, inbound, &mut filter).await;
            if let Err(error) = result {
                tracing::debug!(%error, "reoriginating proxy ended");
            }
            let _ = outbound.close().await;
        }
    });
    (address, filter)
}

#[tokio::test(flavor = "multi_thread")]
async fn reoriginate_with_injected_credentials() {
    let (server, served) = start_server();
    let (proxy, filter) = start_reoriginating(
        server.to_string(),
        String::from("host/testserver"),
        ntlm("EXAMPLE\\alice", "Passw0rd!"),
        vec![ECHO],
        default_network_client(),
        None,
    );
    // The client does not authenticate; the server sees the proxy's identity.
    let rpc = client(proxy, AuthLevel::NONE, vec![ECHO]).await.unwrap();
    let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
    assert_eq!(whoami.to_ascii_lowercase(), b"example\\alice");
    let big = vec![0x5Au8; 50_000];
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    // The stub is in the clear for the filter, so it can be rewritten although the server side is sealed.
    assert_eq!(
        rpc.call(&ECHO, OP_REWRITTEN, None, b"a secret").await.unwrap(),
        b"a public"
    );
    let before = served.load(Ordering::SeqCst);
    assert!(is_denied(&rpc.call(&ECHO, OP_DENIED, None, b"x").await));
    assert_eq!(served.load(Ordering::SeqCst), before);

    // A request whose stub the filter does not want streams to the server: the server has its first part
    // before the client sends the rest. The response streams back.
    let big: Vec<u8> = (0..120_000u32).map(|i| (i % 251) as u8).collect();
    let mut call = rpc.start_call(&ECHO, OP_STREAM, None).await.unwrap();
    call.send(&big[..30_000]).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !STREAM_STARTED.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the proxy forwards a streamed request before its end");
    call.send(&big[30_000..]).await.unwrap();
    let mut response = call.finish(b"").unwrap();
    let mut echoed = Vec::new();
    let mut parts = 0;
    while let Some(part) = response.next().await.unwrap() {
        echoed.extend_from_slice(&part);
        parts += 1;
    }
    assert_eq!(echoed, big);
    assert!(parts > 1);
    drop(response);
    // Abandoned halfway, then a call on the same connection.
    {
        let mut call = rpc.start_call(&ECHO, OP_STREAM, None).await.unwrap();
        call.send(&big).await.unwrap();
    }
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"after").await.unwrap(), b"after");
    // A denied streamed call faults once the client has sent its request, which never reaches the server.
    let before = served.load(Ordering::SeqCst);
    let mut call = rpc.start_call(&ECHO, OP_DENIED, None).await.unwrap();
    call.send(&big).await.unwrap();
    assert!(is_denied(&call.finish(b"").unwrap().collect().await));
    assert_eq!(served.load(Ordering::SeqCst), before);
    rpc.close().await.unwrap();
    let seen = filter.0.lock().unwrap();
    // The filter gets the stubs it asks for, in the clear; the others stream past it.
    assert!(seen.requests.iter().all(|(r, stub)| {
        r.visibility == StubVisibility::Clear && stub.is_some() == matches!(r.opnum, OP_ECHO | OP_REWRITTEN)
    }));
    assert!(seen.requests.iter().any(|(r, _)| r.opnum == OP_STREAM));
    // An unauthenticated client, told to the filter once.
    assert_eq!(seen.clients, vec![None]);
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// The relays of a client that opens its connections with it, on sockets as those of a gateway. The server is reached on
/// the port that the client asks for.
#[derive(Default)]
struct Relays(Mutex<Vec<tokio::task::JoinHandle<()>>>);

impl Relays {
    /// A connection of a client to a relay in front of `server`.
    async fn start<T: Transport>(&self, server: T) -> TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connecting = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(connecting, listener.accept());
        let accepted = StreamTransport::new(accepted.unwrap().0);
        self.0.lock().unwrap().push(tokio::spawn(async move {
            relay(accepted, server, Relay::new(TestFilter::default()))
                .await
                .expect("a normal end");
        }));
        client.unwrap()
    }

    /// Less than what a relay gives a side that does nothing at the end of a connection.
    async fn end_at_once(&self, what: &str) -> usize {
        let relays = std::mem::take(&mut *self.0.lock().unwrap());
        let count = relays.len();
        for relay in relays {
            let ended = tokio::time::timeout(std::time::Duration::from_secs(3), relay).await;
            ended.unwrap_or_else(|_| panic!("{what}: the relay goes on")).unwrap();
        }
        count
    }
}

impl ironmsrpc_tokio::Connector for Relays {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> ironmsrpc_tokio::Connecting<'a> {
        Box::pin(async move {
            let server = StreamTransport::new(TcpStream::connect((host, port)).await?);
            Ok(Box::new(self.start(server).await) as Box<dyn ironmsrpc_tokio::ByteStream>)
        })
    }
}

/// A client that leaves ends its relay at once, and with it the connection to the server: over TCP, a named pipe and, with
/// `IRONMSRPC_TEST_RPC_PROXY`, RPC over HTTP through that RPC proxy; then DCOM, which has several connections.
#[tokio::test(flavor = "multi_thread")]
async fn live_relays_end_with_their_client() {
    use ironmsrpc_tokio::PipeTransport;
    use ironmsrpc_tokio::dcom::DcomClient;
    use ironmsrpc_tokio::http::{ProxyAuth, ProxyOptions, TcpProxyConnector};
    use ironmsrpc_tokio::smb;

    // WbemLevel1Login.
    const CLSID: Uuid = Uuid::new(
        0x8BC3_F05E,
        0xD86B,
        0x11D0,
        [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
    );
    const IID: Uuid = Uuid::new(
        0xF309_AD18,
        0xD86A,
        0x11D0,
        [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
    );

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let relays = Arc::new(Relays::default());
    let account = ntlm(&user, &password);
    let smb = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB to the server");
    let session = smb
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB to the server");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let rpc_proxy = env("IRONMSRPC_TEST_RPC_PROXY");
    for way in ["TCP", "a named pipe", "an RPC proxy"] {
        let client = match (way, &rpc_proxy) {
            ("TCP", _) => {
                let server = TcpStream::connect((server.as_str(), epm::EPM_PORT)).await.unwrap();
                relays.start(StreamTransport::new(server)).await
            }
            ("a named pipe", _) => relays.start(PipeTransport::open(&ipc, "epmapper").await.unwrap()).await,
            (_, Some(proxy)) => {
                let mut options = ProxyOptions::new(proxy.clone(), server.clone(), 593);
                options.auth = Some(ProxyAuth::with_credentials(
                    account.clone(),
                    format!("HTTP/{proxy}"),
                    default_network_client(),
                ));
                let connector = Arc::new(TcpProxyConnector::new(proxy.clone(), 80));
                relays
                    .start(HttpTransport::connect_proxy(connector, &options).await.unwrap())
                    .await
            }
            _ => continue,
        };
        let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &account, &format!("host/{server}")).unwrap();
        let rpc = RpcClient::bind(StreamTransport::new(client), binder).await.expect(way);
        for _ in 0..100 {
            let mapped = epm::map_tcp_with(&rpc, epm::EPM).await;
            assert!(matches!(mapped, Ok(_) | Err(Error::EndpointNotFound)), "{mapped:?}");
        }
        rpc.close().await.unwrap();
        assert_eq!(relays.end_at_once(way).await, 1);
    }

    let dcom = DcomClient::new(&server, account)
        .with_connector(Arc::clone(&relays) as Arc<dyn ironmsrpc_tokio::Connector>)
        .with_ping_period(std::time::Duration::from_millis(500));
    let login = dcom.activate(CLSID, IID).await.expect("activation");
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while dcom.pings() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("two pings");
    login.release().await.expect("release");
    drop(dcom);
    assert!(relays.end_at_once("DCOM").await >= 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn live_through_the_proxy() {
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let target = format!("{server}:{}", epm::EPM_PORT);

    // A transparent relay, the client authenticating end to end with packet privacy.
    let filter = TestFilter::default();
    let proxy = start_relay(target.clone(), filter.clone());
    let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder(config, &ntlm(&user, &password), &format!("host/{server}")).unwrap();
    let rpc = connect(proxy, binder).await.unwrap();
    let mapped = epm::map_tcp_with(&rpc, epm::EPM).await;
    assert!(matches!(mapped, Ok(_) | Err(Error::EndpointNotFound)), "{mapped:?}");
    rpc.close().await.unwrap();
    {
        let seen = filter.0.lock().unwrap();
        let (request, stub) = seen.requests.last().expect("the filter saw the call");
        assert_eq!((request.interface, request.opnum), (Some(epm::EPM), 3));
        assert_eq!(request.visibility, StubVisibility::Sealed);
        assert!(stub.is_none());
    }

    // Terminate and reoriginate: an unauthenticated client, the proxy's credentials towards the server.
    let (proxy, filter) = start_reoriginating(
        target.clone(),
        format!("host/{server}"),
        ntlm(&user, &password),
        vec![epm::EPM],
        default_network_client(),
        None,
    );
    let rpc = connect(
        proxy,
        Binder::new(BindConfig::new(vec![epm::EPM]).with_ndr64(false)).unwrap(),
    )
    .await
    .unwrap();
    let mapped = epm::map_tcp_with(&rpc, epm::EPM).await;
    assert!(matches!(mapped, Ok(_) | Err(Error::EndpointNotFound)), "{mapped:?}");
    rpc.close().await.unwrap();
    {
        let seen = filter.0.lock().unwrap();
        let (request, stub) = seen.requests.last().expect("the filter saw the call");
        assert_eq!(request.opnum, 3);
        assert!(stub.as_ref().is_some_and(|s| !s.is_empty()), "the stub is in the clear");
    }

    // Credential injection as a gateway does it: the client authenticates to the proxy as one of the proxy's own
    // users, with NTLM; the proxy authenticates to the server with Kerberos through the KDC proxy, trusting only
    // its CA. The client never holds the server's credentials.
    let (Some(kdc_proxy), Some(ca)) = (env("IRONMSRPC_TEST_KDC_PROXY"), env("IRONMSRPC_TEST_KDC_PROXY_CA")) else {
        return;
    };
    let ca = std::fs::read(ca).expect("the KDC proxy's CA certificate");
    let options = KdcProxyOptions::default()
        .with_exclude_system_roots(true)
        .with_ca_certificate(ca);
    let mut kerberos = Credentials::new(user, password).with_kdc_url(kdc_proxy);
    kerberos.package = AuthPackage::Kerberos;
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    let (proxy, filter) = start_reoriginating(
        target,
        spn,
        kerberos,
        vec![epm::EPM],
        Arc::new(KdcNetworkClient::new(options)),
        Some(authenticator()),
    );
    // A wrong password for the proxy's user: NTLM's third leg has no answer, so the proxy refuses the first call,
    // which never reaches the filter or the server.
    let config = BindConfig::new(vec![epm::EPM])
        .with_ndr64(false)
        .with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder(config.clone(), &ntlm("EXAMPLE\\alice", "wrong"), "host/testserver").unwrap();
    let refused = match connect(proxy, binder).await {
        Err(_) => true,
        Ok(rpc) => !matches!(
            epm::map_tcp_with(&rpc, epm::EPM).await,
            Ok(_) | Err(Error::EndpointNotFound)
        ),
    };
    assert!(refused, "a bad password for the proxy's user");
    assert!(filter.0.lock().unwrap().requests.is_empty());
    let binder = sspi_binder(config, &ntlm("EXAMPLE\\alice", "Passw0rd!"), "host/testserver").unwrap();
    let rpc = connect(proxy, binder).await.unwrap();
    for _ in 0..5 {
        let mapped = epm::map_tcp_with(&rpc, epm::EPM).await;
        assert!(matches!(mapped, Ok(_) | Err(Error::EndpointNotFound)), "{mapped:?}");
    }
    rpc.close().await.unwrap();
    let seen = filter.0.lock().unwrap();
    assert_eq!(seen.requests.len(), 5);
    assert!(seen.requests.iter().all(|(r, stub)| r.opnum == 3 && stub.is_some()));
}

/// A virtual connection to the `ncacn_http` endpoint of `server`.
async fn direct(server: &Server) -> HttpTransport {
    let channels = HttpChannels::new();
    let connect = || server.connect_http_in_memory(&channels);
    HttpTransport::direct_on(connect(), connect()).await.unwrap()
}

/// RPC over HTTP on both sides: the proxy accepts virtual connections and opens one to the server's
/// `ncacn_http` endpoint for each.
#[tokio::test(flavor = "multi_thread")]
async fn relay_over_http() {
    let calls = Arc::new(AtomicUsize::new(0));
    let services = Services::new(vec![Arc::new(Echo {
        interface: ECHO,
        calls: Arc::clone(&calls),
    })]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
    let server = Server::new(services, config);

    let filter = TestFilter::default();
    let shared = filter.clone();
    let channels = HttpChannels::new();
    let proxy = memory::serve(move |client| {
        let (channels, filter, server) = (channels.clone(), shared.clone(), server.clone());
        async move {
            let Some(inbound) = channels.offer(client).await.unwrap() else {
                return;
            };
            let outbound = direct(&server).await;
            let _ = relay(inbound, outbound, Relay::new(filter)).await;
        }
    });

    let mut config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    config.max_xmit_frag = MIN_MAX_FRAG;
    config.max_recv_frag = MIN_MAX_FRAG;
    let binder = sspi_binder(config, &ntlm("EXAMPLE\\alice", "Passw0rd!"), "host/testserver").unwrap();
    let connect = || memory::connect(proxy).unwrap();
    let transport = HttpTransport::direct_on(connect(), connect()).await.unwrap();
    let rpc = RpcClient::bind(transport, binder).await.unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
    assert_eq!(whoami.to_ascii_lowercase(), b"example\\alice");
    rpc.close().await.unwrap();
    let seen = filter.0.lock().unwrap();
    assert!(
        seen.requests
            .iter()
            .all(|(r, _)| r.visibility == StubVisibility::Sealed)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// An RPC over HTTP proxy (`/rpc/rpcproxy.dll`) made of the building blocks: the client's channels,
/// authenticated with NTLM over HTTP, paired by `RpcProxyChannels`, relayed through the filter to the server's
/// `ncacn_http` endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http_proxy() {
    use ironmsrpc_tokio::http::{ProxyAuth, ProxyOptions, RpcProxyChannels};

    let calls = Arc::new(AtomicUsize::new(0));
    let services = Services::new(vec![Arc::new(Echo {
        interface: ECHO,
        calls: Arc::clone(&calls),
    })]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
    let server = Server::new(services, config);

    let filter = TestFilter::default();
    let shared = filter.clone();
    let users = Arc::new(Mutex::new(Vec::new()));
    let seen_users = Arc::clone(&users);
    // The proxy's own users, not the server's.
    let channels = RpcProxyChannels::with_authenticator(Arc::new(SspiAuthenticator::new(
        "PROXY",
        vec![User::new("bob", "EXAMPLE", "S3cret!")],
    )));
    let proxy = memory::serve(move |client| {
        let (channels, filter, server) = (channels.clone(), shared.clone(), server.clone());
        let users = Arc::clone(&seen_users);
        async move {
            let Ok(Some(inbound)) = channels.offer(client).await else {
                return;
            };
            // The proxy decides where the client may go: here only to the one server it knows.
            assert_eq!((inbound.server.as_str(), inbound.port), ("server.example.com", 593));
            users.lock().unwrap().push(inbound.user.clone());
            let outbound = direct(&server).await;
            let _ = relay(inbound.transport, outbound, Relay::new(filter)).await;
        }
    });

    let proxy_auth = |password: &str| {
        ProxyAuth::with_credentials(
            ntlm("EXAMPLE\\bob", password),
            "HTTP/proxy.example.com",
            default_network_client(),
        )
    };
    let open = async |auth: ProxyAuth| {
        let mut options = ProxyOptions::new("proxy.example.com", "server.example.com", 593);
        options.auth = Some(auth);
        let in_channel = memory::connect(proxy).unwrap();
        let out_channel = memory::connect(proxy).unwrap();
        HttpTransport::through_proxy(in_channel, out_channel, &options).await
    };

    // The proxy authenticates bob; the server, alice.
    let mut config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    config.max_xmit_frag = MIN_MAX_FRAG;
    config.max_recv_frag = MIN_MAX_FRAG;
    let binder = sspi_binder(config, &ntlm("EXAMPLE\\alice", "Passw0rd!"), "host/testserver").unwrap();
    let transport = open(proxy_auth("S3cret!")).await.unwrap();
    let rpc = RpcClient::bind(transport, binder).await.unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
    assert_eq!(whoami.to_ascii_lowercase(), b"example\\alice");
    rpc.close().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        filter
            .0
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(r, _)| r.visibility == StubVisibility::Sealed)
    );
    assert_eq!(
        users
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .map(|u| u.to_ascii_lowercase())
            .collect::<Vec<_>>(),
        ["example\\bob"]
    );

    // A wrong proxy password: the proxy refuses the channels and never reaches the server.
    assert!(open(proxy_auth("wrong")).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// A gateway's case: the client side is a byte stream handed over (here one end of an in-memory pipe, for the
/// gateway's WebSocket), the server side the connection that the gateway opened.
#[tokio::test(flavor = "multi_thread")]
async fn relay_between_streams() {
    let (server, _) = start_server();
    let (client_end, gateway_end) = tokio::io::duplex(4096);
    let filter = TestFilter::default();
    let shared = filter.clone();
    let task = tokio::spawn(async move {
        let upstream = memory::connect(server).unwrap();
        ironmsrpc_proxy::relay_streams(gateway_end, upstream, Relay::new(shared)).await
    });
    let mut config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    config.max_xmit_frag = MIN_MAX_FRAG;
    let binder = sspi_binder(config, &ntlm("EXAMPLE\\alice", "Passw0rd!"), "host/testserver").unwrap();
    let rpc = RpcClient::bind(StreamTransport::new(client_end), binder).await.unwrap();
    let big = vec![0xA5u8; 30_000];
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    rpc.close().await.unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(filter.0.lock().unwrap().requests.len(), 1);
}

/// The lab's Kerberos service for the in-process server: `IRONMSRPC_TEST_SERVICE_SPN` registered on
/// `IRONMSRPC_TEST_SERVICE_ACCOUNT` (`account@REALM`), whose password is `IRONMSRPC_TEST_SERVICE_PASSWORD`; and the
/// client's Kerberos credentials through the KDC proxy.
struct KerberosLab {
    spn: String,
    realm: String,
    account: String,
    service_password: String,
    user: String,
    password: String,
    kdc_proxy: String,
    network: Arc<KdcNetworkClient>,
}

fn kerberos_lab() -> Option<KerberosLab> {
    let (spn, service, service_password) = (
        env("IRONMSRPC_TEST_SERVICE_SPN")?,
        env("IRONMSRPC_TEST_SERVICE_ACCOUNT")?,
        env("IRONMSRPC_TEST_SERVICE_PASSWORD")?,
    );
    let (kdc_proxy, ca) = (env("IRONMSRPC_TEST_KDC_PROXY")?, env("IRONMSRPC_TEST_KDC_PROXY_CA")?);
    let (user, password) = (env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?);
    let (account, realm) = service
        .split_once('@')
        .expect("IRONMSRPC_TEST_SERVICE_ACCOUNT is account@REALM");
    let ca = std::fs::read(ca).expect("the KDC proxy's CA certificate");
    let options = KdcProxyOptions::default()
        .with_exclude_system_roots(true)
        .with_ca_certificate(ca);
    Some(KerberosLab {
        spn,
        realm: realm.to_owned(),
        account: account.to_owned(),
        service_password,
        user,
        password,
        kdc_proxy,
        network: Arc::new(KdcNetworkClient::new(options)),
    })
}

impl KerberosLab {
    fn service(&self, password: &str) -> KerberosService {
        KerberosService::with_password(&self.spn, &self.realm, &self.account, password).unwrap()
    }

    fn binder(&self, package: AuthPackage, interfaces: Vec<SyntaxId>) -> Binder {
        let mut credentials =
            Credentials::new(self.user.clone(), self.password.clone()).with_kdc_url(self.kdc_proxy.clone());
        credentials.package = package;
        let config = BindConfig::new(interfaces)
            .with_ndr64(false)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        sspi_binder_with(config, &credentials, &self.spn, Arc::clone(&self.network) as _).unwrap()
    }

    /// The client's account name, as a ticket names it.
    fn user_name(&self) -> String {
        let user = self.user.rsplit('\\').next().unwrap_or(&self.user);
        user.split('@').next().unwrap_or(user).to_ascii_lowercase()
    }

    /// Accepts the client, whose password Kerberos does not check, next to the user of NTLM.
    fn authenticator(&self, service_password: &str) -> Arc<SspiAuthenticator> {
        let users = vec![
            User::new("alice", "EXAMPLE", "Passw0rd!"),
            User::new(self.user_name(), "", "not used"),
        ];
        Arc::new(SspiAuthenticator::new("PROXY", users).with_kerberos(self.service(service_password)))
    }
}

/// The test server accepts Kerberos with a service key, raw and through SPNEGO: the client gets its ticket from
/// the lab's KDC through the KDC proxy. A wrong key fails the bind.
#[tokio::test(flavor = "multi_thread")]
async fn live_kerberos_acceptance() {
    let Some(lab) = kerberos_lab() else { return };
    let with_kerberos = lab.authenticator(&lab.service_password);
    let (server, _) = start_server_with(with_kerberos);
    let expected = format!("{}@{}", lab.user_name(), lab.realm.to_ascii_lowercase());
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let binder = lab.binder(package, vec![ECHO]);
        let rpc = connect(server, binder).await.expect("Kerberos bind");
        let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&whoami).to_ascii_lowercase(),
            expected,
            "{package:?}"
        );
        let big = vec![0xA5u8; 40_000];
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
        rpc.close().await.unwrap();
    }
    // NTLM through SPNEGO still works next to Kerberos.
    let rpc = client(server, AuthLevel::PKT_PRIVACY, vec![ECHO]).await.unwrap();
    assert_eq!(
        rpc.call(&ECHO, OP_WHOAMI, None, b"")
            .await
            .unwrap()
            .to_ascii_lowercase(),
        b"example\\alice"
    );
    rpc.close().await.unwrap();

    let wrong = lab.authenticator("not the password");
    let (server, served) = start_server_with(wrong);
    let bound = connect(server, lab.binder(AuthPackage::Kerberos, vec![ECHO])).await;
    if let Ok(rpc) = bound {
        assert!(
            rpc.call(&ECHO, OP_ECHO, None, b"x").await.is_err(),
            "a ticket the server cannot decrypt"
        );
    }
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

/// Kerberos on both sides of the proxy, as a gateway in front of Windows: the client authenticates to the proxy
/// with a ticket for the proxy's service; the proxy authenticates to the server with its own Kerberos credentials.
#[tokio::test(flavor = "multi_thread")]
async fn live_kerberos_into_and_out_of_the_proxy() {
    let Some(lab) = kerberos_lab() else { return };
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let clients = lab.authenticator(&lab.service_password);
    let mut outbound = Credentials::new(lab.user.clone(), lab.password.clone()).with_kdc_url(lab.kdc_proxy.clone());
    outbound.package = AuthPackage::Kerberos;
    let (proxy, filter) = start_reoriginating(
        format!("{server}:{}", epm::EPM_PORT),
        env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}")),
        outbound,
        vec![epm::EPM],
        Arc::clone(&lab.network) as _,
        Some(clients),
    );
    let rpc = connect(proxy, lab.binder(AuthPackage::Negotiate, vec![epm::EPM]))
        .await
        .expect("Kerberos bind to the proxy");
    let mapped = epm::map_tcp_with(&rpc, epm::EPM).await;
    assert!(matches!(mapped, Ok(_) | Err(Error::EndpointNotFound)), "{mapped:?}");
    rpc.close().await.unwrap();
    let seen = filter.0.lock().unwrap();
    assert_eq!(seen.requests.len(), 1);
    assert_eq!(seen.requests[0].0.opnum, 3);
    // The identity the proxy verified from the client's ticket.
    let client = seen.clients[0].clone().expect("a Kerberos client");
    assert_eq!(
        client.name.to_ascii_lowercase(),
        format!("{}@{}", lab.user_name(), lab.realm.to_ascii_lowercase())
    );
    assert_eq!(client.auth_type, ironmsrpc_pdu::AuthType::GSS_NEGOTIATE);
}

/// An interface the test server does not offer.
const UNOFFERED: SyntaxId = SyntaxId::new(Uuid::new(0x0BAD_0BAD, 0, 0, [0; 8]), 1, 0);

/// The interface lists `binder_for` was called with, one per proxied connection that bound to the server.
type BoundWith = Arc<Mutex<Vec<Vec<SyntaxId>>>>;

/// A gateway-like proxy: it knows no interface, authenticates its clients as `bob` (at packet privacy), opens its
/// own stream to `server` for each client, and binds it as `outbound` only when the client first calls.
fn start_lazy(server: SocketAddr, outbound: Credentials) -> (SocketAddr, BoundWith) {
    let bound_with = BoundWith::default();
    let shared = Arc::clone(&bound_with);
    let address = memory::serve(move |client| {
        let (outbound, bound_with) = (outbound.clone(), Arc::clone(&shared));
        async move {
            let upstream = memory::connect(server).unwrap();
            let binder_for = move |interfaces: &[SyntaxId]| {
                bound_with.lock().unwrap().push(interfaces.to_vec());
                let config = BindConfig::new(interfaces.to_vec())
                    .with_ndr64(false)
                    .with_auth_level(AuthLevel::PKT_PRIVACY);
                sspi_binder(config, &outbound, "host/testserver")
            };
            let clients = SspiAuthenticator::new("PROXY", vec![User::new("bob", "GATEWAY", "pr0xy!")]);
            let inbound = ConnectionConfig::new(Vec::new())
                .with_authenticator(Arc::new(clients))
                .with_min_auth_level(AuthLevel::PKT_PRIVACY);
            let mut filter = TestFilter::default();
            if let Err(error) = reoriginate_streams(client, upstream, binder_for, inbound, &mut filter).await {
                tracing::debug!(%error, "lazy proxy ended");
            }
        }
    });
    (address, bound_with)
}

async fn bob(proxy: SocketAddr, interfaces: Vec<SyntaxId>) -> RpcClient<StreamTransport<DuplexStream>> {
    let config = BindConfig::new(interfaces).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = sspi_binder(config, &ntlm("GATEWAY\\bob", "pr0xy!"), "host/proxy").unwrap();
    connect(proxy, binder).await.unwrap()
}

/// An echoed stub without the 0 to 3 bytes of padding that aligned a verification trailer after it (the first
/// request of a protected context carries one; the server removes the trailer, not the padding).
fn echoed(mut stub: Vec<u8>) -> Vec<u8> {
    while stub.last() == Some(&0) {
        stub.pop();
    }
    stub
}

fn fault_of<T: core::fmt::Debug>(result: Result<T, Error>) -> u32 {
    match result {
        Err(Error::Fault { status, .. }) => status,
        other => panic!("expected a fault, got {other:?}"),
    }
}

/// The proxy accepts whatever the client binds, binds to the server at the first call with those interfaces and
/// its own credentials, adds later interfaces with alter_context, and leaves the server to refuse what it does
/// not offer.
#[tokio::test(flavor = "multi_thread")]
async fn reoriginate_streams_binds_lazily() {
    let (server, _) = start_server();
    let (proxy, bound_with) = start_lazy(server, ntlm("EXAMPLE\\alice", "Passw0rd!"));

    let rpc = bob(proxy, vec![ECHO, UNOFFERED]).await;
    // Bound and authenticated to the proxy, but no call yet: the proxy has not bound to the server.
    assert!(bound_with.lock().unwrap().is_empty());
    let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
    assert_eq!(whoami.to_ascii_lowercase(), b"example\\alice");
    assert_eq!(*bound_with.lock().unwrap(), [vec![ECHO, UNOFFERED]]);
    let big = vec![0xA5u8; 40_000];
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    // The server does not offer it.
    assert_eq!(
        fault_of(rpc.call(&UNOFFERED, OP_ECHO, None, b"x").await),
        status::NCA_S_UNK_IF
    );
    // A later interface reaches the server through alter_context.
    rpc.alter_context(FORBIDDEN, false).await.unwrap();
    assert_eq!(
        echoed(rpc.call(&FORBIDDEN, OP_ECHO, None, b"later").await.unwrap()),
        b"later"
    );
    assert_eq!(bound_with.lock().unwrap().len(), 1);
    rpc.close().await.unwrap();

    // A client that does not authenticate to the proxy never makes it bind to the server.
    let anonymous = client(proxy, AuthLevel::NONE, vec![ECHO]).await.unwrap();
    assert!(is_denied(&anonymous.call(&ECHO, OP_WHOAMI, None, b"").await));
    anonymous.close().await.unwrap();
    assert_eq!(bound_with.lock().unwrap().len(), 1);
}

/// When the proxy cannot bind to the server, the client's calls fault with the reason: its KDC is unreachable, the
/// server has none of the interfaces, or does not take the account. With a wrong NTLM password the bind ends with an
/// auth3 the server does not answer, so the server's own refusal reaches the client at its first call.
#[tokio::test(flavor = "multi_thread")]
async fn reoriginate_streams_outbound_failure() {
    let (server, _) = start_server();
    let mut kerberos = Credentials::new("alice@EXAMPLE.COM", "Passw0rd!").with_kdc_url("tcp://127.0.0.1:9");
    kerberos.package = AuthPackage::Kerberos;
    let (proxy, bound_with) = start_lazy(server, kerberos);
    let rpc = bob(proxy, vec![ECHO]).await;
    assert_eq!(fault_of(rpc.call(&ECHO, OP_WHOAMI, None, b"").await), 1722);
    assert_eq!(fault_of(rpc.call(&ECHO, OP_ECHO, None, b"x").await), 1722);
    // One attempt only.
    assert_eq!(bound_with.lock().unwrap().len(), 1);
    rpc.close().await.unwrap();

    let (proxy, bound_with) = start_lazy(server, ntlm("EXAMPLE\\alice", "Passw0rd!"));
    let rpc = bob(proxy, vec![UNOFFERED]).await;
    for _ in 0..2 {
        let result = rpc.call(&UNOFFERED, OP_ECHO, None, b"x").await;
        assert_eq!(fault_of(result), status::NCA_S_UNK_IF);
    }
    assert_eq!(bound_with.lock().unwrap().len(), 1);
    rpc.close().await.unwrap();

    for package in [AuthPackage::Ntlm, AuthPackage::Negotiate] {
        let (proxy, _) = start_lazy(server, ntlm("EXAMPLE\\alice", "wrong").with_package(package));
        let rpc = bob(proxy, vec![ECHO]).await;
        for _ in 0..2 {
            let result = rpc.call(&ECHO, OP_WHOAMI, None, b"").await;
            assert_eq!(fault_of(result), status::ERROR_ACCESS_DENIED, "{package:?}");
        }
        rpc.close().await.unwrap();
    }
}

/// A gateway's read-only policy for `samr` and `drsuapi` (the interface crates' `READ_ONLY_OPNUMS`), against
/// Windows through a transparent relay, sealed end to end: the reads go through, a write and `IDL_DRSGetNCChanges`
/// are denied by the proxy, the server never seeing them.
#[tokio::test(flavor = "multi_thread")]
async fn live_read_only_samr_and_drsuapi() {
    use ironmsrpc_drsr::{DRSUAPI, DrsClient, OPNUM_GET_NC_CHANGES};
    use ironmsrpc_proxy::Policy;
    use ironmsrpc_samr::{SAMR, SamClient, access};

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let policy = Policy::new()
        .allow_operations(SAMR, ironmsrpc_samr::READ_ONLY_OPNUMS.iter().copied())
        .allow_operations(DRSUAPI, ironmsrpc_drsr::READ_ONLY_OPNUMS.iter().copied())
        .require_auth_level(AuthLevel::PKT_PRIVACY);
    let connect = async |interface: SyntaxId| {
        let port = match epm::map_tcp(&server, interface).await {
            Ok(port) => port,
            Err(Error::EndpointNotFound) => return None,
            Err(error) => panic!("ept_map: {error}"),
        };
        let proxy = start_relay(format!("{server}:{port}"), policy.clone());
        let config = BindConfig::new(vec![interface]).with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &ntlm(&user, &password), &format!("host/{server}")).unwrap();
        Some(connect(proxy, binder).await.expect("bind through the proxy"))
    };

    if let Some(rpc) = connect(SAMR).await {
        let sam = SamClient::new(rpc);
        let handle = sam
            .connect(
                access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN,
            )
            .await
            .expect("SamrConnect");
        let domains = sam
            .enumerate_domains(&handle)
            .await
            .expect("SamrEnumerateDomainsInSamServer");
        let name = domains.iter().find(|d| *d != "Builtin").expect("the account domain");
        let sid = sam
            .lookup_domain(&handle, name)
            .await
            .expect("SamrLookupDomainInSamServer");
        let domain = sam
            .open_domain(
                &handle,
                &sid,
                access::DOMAIN_LIST_ACCOUNTS | access::DOMAIN_LOOKUP | access::DOMAIN_CREATE_ALIAS,
            )
            .await
            .expect("SamrOpenDomain");
        assert!(
            !sam.enumerate_users(&domain, 0)
                .await
                .expect("SamrEnumerateUsersInDomain")
                .is_empty()
        );
        // A write: denied by the proxy, before the server could create anything. On a sealed association the
        // denial ends the connection (the server's sequence numbers no longer match the client's).
        let created = sam
            .create_alias(&domain, "ironmsrpc-read-only-test", access::DELETE)
            .await;
        assert!(is_denied(&created), "{created:?}");
        assert!(sam.close(&domain).await.is_err());
    }

    if let Some(rpc) = connect(DRSUAPI).await {
        let drs = DrsClient::new(rpc);
        let binding = drs.bind().await.expect("IDL_DRSBind");
        let cracked = drs
            .crack_names(
                &binding,
                // `DOMAIN\user` or `user@REALM`: the server tells which.
                ironmsrpc_drsr::name_format::UNKNOWN,
                ironmsrpc_drsr::name_format::FQDN_1779,
                &[&user],
            )
            .await
            .expect("IDL_DRSCrackNames");
        assert_eq!(cracked[0].status, ironmsrpc_drsr::name_error::NO_ERROR, "{cracked:?}");
        drs.unbind(&binding).await.expect("IDL_DRSUnbind");
        // Replication: denied whatever the stub (the server would answer a malformed one with a fault of its own).
        let replicated = drs.rpc().call(&DRSUAPI, OPNUM_GET_NC_CHANGES, None, &[0; 32]).await;
        assert!(is_denied(&replicated), "{replicated:?}");
    }
}
