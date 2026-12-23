//! The JMUX client through a stand-in for the gateway's `/jet/jmux`: one WebSocket, a channel to the endpoint
//! mapper, then one to the port it names, flow control both ways, and a refused destination.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::jmux_server::start_jmux_server;
use common::{Compat, WsClient, memory, start_gateway};
use futures_util::AsyncWriteExt as _;
use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider};
use ironmsrpc_async::{AsyncRpcClient, epm, jmux};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::http::HttpChannels;
use tokio::io::DuplexStream;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);

struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, _call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            0 => Ok(stub.to_vec()),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

/// The test server on one port, whose endpoint mapper names that same port for `ECHO`.
fn start_server() -> SocketAddr {
    let address = memory::address();
    let mapper = EndpointMapper::new().with_endpoint(ECHO, Endpoint::Tcp(Ipv4Addr::LOCALHOST, address.port()));
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let server = Server::new(Services::new(vec![Arc::new(mapper), Arc::new(Echo)]), config);
    memory::start_at(address, server);
    address
}

/// Copies the bytes both ways, until one side ends.
async fn forward(mut client: DuplexStream, mut server: DuplexStream) {
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
}

/// The `ncacn_http` endpoint of `server`.
fn start_http(server: Server) -> SocketAddr {
    let channels = HttpChannels::new();
    memory::serve(move |stream| forward(stream, server.connect_http_in_memory(&channels)))
}

fn ntlm_binder(interfaces: Vec<SyntaxId>) -> Binder {
    ntlm_binder_with(BindConfig::new(interfaces))
}

fn ntlm_binder_with(config: BindConfig) -> Binder {
    let config = config.with_auth_level(AuthLevel::PKT_PRIVACY);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let provider = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient)).unwrap();
    Binder::with_security(config, Box::new(provider)).unwrap()
}

/// A gateway that sends more than the client's window, which nobody reads: it was kept without a limit. And one whose
/// packets are too short for any data.
#[tokio::test]
async fn a_gateway_that_ignores_the_window() {
    use jmux::proto::{Message, read_message};

    const LONG: Duration = Duration::from_secs(10);

    let (client, gateway) = tokio::io::duplex(1024 * 1024);
    let mut gateway = Compat(gateway);
    let (mux, driver) = jmux::connect(Compat(client));
    tokio::spawn(driver);
    let opening = mux.open("tcp://a:1");
    let answering = async {
        let Message::Open { sender, window, .. } = read_message(&mut gateway).await.unwrap() else {
            panic!("no CHANNEL_OPEN");
        };
        let answer = Message::OpenSuccess {
            recipient: sender,
            sender: 77,
            window: 1000,
            max_packet: 1000,
        };
        gateway.write_all(&answer.encode().unwrap()).await.unwrap();
        (sender, window)
    };
    let (channel, (recipient, window)) = tokio::join!(opening, answering);
    let _unread = channel.unwrap();
    for _ in 0..=window / 16_000 {
        let data = Message::Data {
            recipient,
            data: vec![0; 16_000],
        };
        gateway.write_all(&data.encode().unwrap()).await.unwrap();
    }
    let closed = tokio::time::timeout(LONG, read_message(&mut gateway)).await;
    assert_eq!(
        closed.expect("all of it is kept").unwrap(),
        Message::Close { recipient: 77 }
    );

    let opening = mux.open("tcp://a:2");
    let answering = async {
        let Message::Open { sender, .. } = read_message(&mut gateway).await.unwrap() else {
            panic!("no CHANNEL_OPEN");
        };
        let answer = Message::OpenSuccess {
            recipient: sender,
            sender: 78,
            window: 1000,
            max_packet: 8,
        };
        gateway.write_all(&answer.encode().unwrap()).await.unwrap();
    };
    let (channel, ()) = tokio::join!(opening, answering);
    assert!(channel.is_err(), "no data can be sent");
}

/// An `open` given up on closes the channel the gateway opened for it, whether its answer came before or after, and
/// the connection ends with its last handle: the gateway kept the channels, and the driver the connection.
#[tokio::test]
async fn abandoned_opens_and_dropped_handles() {
    use jmux::proto::{Message, read_message};

    const SOON: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(10);

    let (client, gateway) = tokio::io::duplex(64 * 1024);
    let mut gateway = Compat(gateway);
    let (mux, driver) = jmux::connect(Compat(client));
    let driver = tokio::spawn(driver);
    for (remote_id, answered_first) in [(77, false), (78, true)] {
        let mut open = Box::pin(mux.open("tcp://a:1"));
        assert!(tokio::time::timeout(SOON, &mut open).await.is_err());
        let Message::Open { sender, .. } = read_message(&mut gateway).await.unwrap() else {
            panic!("no CHANNEL_OPEN");
        };
        let answer = Message::OpenSuccess {
            recipient: sender,
            sender: remote_id,
            window: 1000,
            max_packet: 1000,
        };
        if answered_first {
            gateway.write_all(&answer.encode().unwrap()).await.unwrap();
            // The driver takes it; the future is not polled again.
            tokio::time::sleep(SOON).await;
            drop(open);
        } else {
            drop(open);
            gateway.write_all(&answer.encode().unwrap()).await.unwrap();
        }
        let closed = tokio::time::timeout(LONG, read_message(&mut gateway)).await;
        assert_eq!(
            closed.expect("the channel stays open").unwrap(),
            Message::Close { recipient: remote_id }
        );
    }
    drop(mux);
    tokio::time::timeout(LONG, driver)
        .await
        .expect("the driver goes on without handles")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_mapper_then_dynamic_port_over_one_websocket() {
    let server = start_server();
    let (jmux_server, stats) = start_jmux_server();
    // The WebSocket stand-in carries the JMUX byte stream, cut into 1000-byte messages.
    let (gateway, gateway_stats) = start_gateway(jmux_server, 1000);
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000003?token=jmux")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);

    // The endpoint mapper, as a browser would reach port 135.
    let channel = mux.open(&format!("tcp://{server}")).await.unwrap();
    let mut mapper = AsyncRpcClient::bind(channel, Binder::new(BindConfig::new(vec![epm::EPM])).unwrap(), None)
        .await
        .unwrap();
    let port = epm::map_tcp(&mut mapper, ECHO).await.unwrap();
    assert_eq!(port, server.port());

    // The dynamic port, on a second channel of the same WebSocket, while the first is still open.
    let channel = mux.open(&format!("tcp://{}:{port}", memory::HOST)).await.unwrap();
    let mut rpc = AsyncRpcClient::bind(channel, ntlm_binder(vec![ECHO]), None)
        .await
        .unwrap();
    // Larger than both windows: the client waits for the server's adjustments, and grants its own.
    let big: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
    assert_eq!(rpc.call(&ECHO, 0, None, &big).await.unwrap(), big);
    assert_eq!(rpc.call(&ECHO, 0, None, b"small").await.unwrap(), b"small");
    rpc.close().await.unwrap();
    assert_eq!(epm::map_tcp(&mut mapper, ECHO).await.unwrap(), port);
    mapper.close().await.unwrap();

    // A destination the gateway refuses.
    let refused = mux.open("tcp://192.0.2.1:135").await.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(stats.opened.load(Ordering::SeqCst), 2);
    assert_eq!(stats.refused.load(Ordering::SeqCst), 1);
    assert_eq!(
        gateway_stats.sessions.load(Ordering::SeqCst),
        1,
        "one WebSocket for everything"
    );
    assert!(!driver.is_finished());
    driver.abort();
}

/// RPC over HTTP v2 straight to the server's `ncacn_http` endpoint, its IN and OUT connections two channels of
/// one JMUX WebSocket.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http_on_two_channels() {
    let services = Services::new(vec![Arc::new(Echo)]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let server = start_http(Server::new(services, config));
    let (jmux_server, stats) = start_jmux_server();
    let (gateway, _) = start_gateway(jmux_server, 1000);
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000004?token=http")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);
    let destination = format!("tcp://{server}");
    let out_channel = mux.open(&destination).await.unwrap();
    let in_channel = mux.open(&destination).await.unwrap();
    let stream = ironmsrpc_async::http::HttpStream::direct(out_channel, in_channel)
        .await
        .unwrap();
    let mut rpc = AsyncRpcClient::bind(stream, ntlm_binder(vec![ECHO]), None)
        .await
        .unwrap();
    // Enough for several flow control acknowledgments of the OUT channel.
    let big: Vec<u8> = (0..400_000u32).map(|i| (i % 249) as u8).collect();
    assert_eq!(rpc.call(&ECHO, 0, None, &big).await.unwrap(), big);
    assert_eq!(rpc.call(&ECHO, 0, None, b"again").await.unwrap(), b"again");
    rpc.close().await.unwrap();
    assert_eq!(stats.opened.load(Ordering::SeqCst), 2);
    driver.abort();
}

/// The same over two plain connections, as a native client would.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http_on_two_connections() {
    let server = start_http(Server::new(
        Services::new(vec![Arc::new(Echo)]),
        ConnectionConfig::new(Vec::new()),
    ));
    let out_channel = Compat(memory::connect(server).unwrap());
    let in_channel = Compat(memory::connect(server).unwrap());
    let stream = ironmsrpc_async::http::HttpStream::direct(out_channel, in_channel)
        .await
        .unwrap();
    let mut rpc = AsyncRpcClient::bind(stream, Binder::new(BindConfig::new(vec![ECHO])).unwrap(), None)
        .await
        .unwrap();
    let big = vec![7u8; 150_000];
    assert_eq!(rpc.call(&ECHO, 0, None, &big).await.unwrap(), big);
    rpc.close().await.unwrap();
}

/// RPC over HTTP through an RPC proxy (the test server's), NTLM to the proxy on each connection, then a sealed
/// bind: over two plain connections and over two JMUX channels of one gateway WebSocket. Enough data both ways for
/// flow control acknowledgments, and a refused password.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http_through_a_proxy() {
    use ironmsrpc_async::http::{HttpStream, ProxyAuth, ProxyOptions};
    use ironmsrpc_tokio::http::RpcProxyChannels;

    let user = || vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    let config =
        ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(SspiAuthenticator::new("TESTSERVER", user())));
    let channels = RpcProxyChannels::with_authenticator(Arc::new(SspiAuthenticator::new("PROXY", user())));
    let server = Server::new(Services::new(vec![Arc::new(Echo)]), config);
    let proxy = memory::serve(move |stream| forward(stream, server.connect_rpc_proxy_in_memory(&channels)));
    let auth = |password: &'static str| ProxyAuth {
        scheme: String::from("NTLM"),
        make: Box::new(move || {
            let mut credentials = Credentials::new("EXAMPLE\\alice", password);
            credentials.package = AuthPackage::Ntlm;
            let provider = SspiProvider::new(&credentials, "HTTP/proxy.example.com", Arc::new(KdcClient))?.for_http();
            Ok(Box::new(provider) as Box<dyn ironmsrpc_async::connector::SecurityProvider>)
        }),
        network: None,
    };
    let options = ProxyOptions::new("proxy.example.com", "server.example.com", 593);
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 247) as u8).collect();

    let out_channel = Compat(memory::connect(proxy).unwrap());
    let in_channel = Compat(memory::connect(proxy).unwrap());
    let stream = HttpStream::through_proxy(out_channel, in_channel, &options, Some(&auth("Passw0rd!")))
        .await
        .expect("virtual connection through the proxy");
    let mut rpc = AsyncRpcClient::bind(stream, ntlm_binder(vec![ECHO]), None)
        .await
        .unwrap();
    for _ in 0..3 {
        assert_eq!(rpc.call(&ECHO, 0, None, &big).await.unwrap(), big);
    }
    rpc.close().await.unwrap();

    let (jmux_server, stats) = start_jmux_server();
    let (gateway, _) = start_gateway(jmux_server, 1000);
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000005?token=proxy")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);
    let destination = format!("tcp://{proxy}");
    let out_channel = mux.open(&destination).await.unwrap();
    let in_channel = mux.open(&destination).await.unwrap();
    let stream = HttpStream::through_proxy(out_channel, in_channel, &options, Some(&auth("Passw0rd!")))
        .await
        .expect("virtual connection through the proxy over JMUX");
    let mut rpc = AsyncRpcClient::bind(stream, ntlm_binder(vec![ECHO]), None)
        .await
        .unwrap();
    assert_eq!(rpc.call(&ECHO, 0, None, &big).await.unwrap(), big);
    rpc.close().await.unwrap();
    assert_eq!(stats.opened.load(Ordering::SeqCst), 2);
    driver.abort();

    // A wrong password: the proxy refuses the connection.
    let out_channel = Compat(memory::connect(proxy).unwrap());
    let in_channel = Compat(memory::connect(proxy).unwrap());
    let error = match HttpStream::through_proxy(out_channel, in_channel, &options, Some(&auth("wrong"))).await {
        Ok(_) => panic!("the proxy took a wrong password"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{error}");
}

/// Sealed calls whose stubs need padding, over a plain stream and over a JMUX channel, as Devolutions Gateway's
/// `msrpc_calls_over_a_jmux_channel` makes them ("over JMUX", 9 octets, as the first call of the association).
/// The auth padding to 16 octets never reaches the service. The first request carries a verification trailer
/// (header signing offer, presentation context), aligned to 4 octets ([MS-RPCE] 2.2.2.13): the service sees the
/// zero octets in front of it, as on Windows, which NDR ignores. Later requests (signed headers) carry none and
/// come back exact; without the trailer, so does the first.
///
/// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
#[tokio::test(flavor = "multi_thread")]
async fn sealed_calls_and_their_padding() {
    async fn check<S: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin + Send>(
        stream: S,
        trailer: bool,
        what: &str,
    ) {
        let binder = ntlm_binder_with(BindConfig::new(vec![ECHO]).with_verification_trailer(trailer));
        let mut rpc = AsyncRpcClient::bind(stream, binder, None).await.unwrap();
        let first = rpc.call(&ECHO, 0, None, b"over JMUX").await.unwrap();
        if trailer {
            assert_eq!(first, b"over JMUX\0\0\0", "{what}: aligned for the trailer");
        } else {
            assert_eq!(first, b"over JMUX", "{what}: no trailer");
        }
        for len in 0..=40 {
            let stub: Vec<u8> = (0..len).map(|i| i as u8 + 1).collect();
            assert_eq!(
                rpc.call(&ECHO, 0, None, &stub).await.unwrap(),
                stub,
                "{what}: {len} octets"
            );
        }
        rpc.close().await.unwrap();
    }

    let address = start_server();
    for trailer in [true, false] {
        check(Compat(memory::connect(address).unwrap()), trailer, "stream").await;
    }

    let (jmux_server, _) = start_jmux_server();
    let (gateway, _) = start_gateway(jmux_server, 1000);
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000006?token=pad")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);
    for trailer in [true, false] {
        let channel = mux.open(&format!("tcp://{address}")).await.unwrap();
        check(channel, trailer, "jmux").await;
    }
    driver.abort();
}
