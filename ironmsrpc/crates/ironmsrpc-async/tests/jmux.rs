//! The JMUX client through a stand-in for the gateway's `/jet/jmux`: one WebSocket, a channel to the endpoint
//! mapper, then one to the port it names, flow control both ways, and a refused destination.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::jmux_server::start_jmux_server;
use common::{Compat, WsClient, start_gateway};
use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider};
use ironmsrpc_async::{AsyncRpcClient, epm, jmux};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use tokio::net::{TcpListener, TcpStream};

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
async fn start_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mapper = EndpointMapper::new().with_endpoint(ECHO, Endpoint::Tcp(Ipv4Addr::LOCALHOST, address.port()));
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let server = Server::new(Services::new(vec![Arc::new(mapper), Arc::new(Echo)]), config);
    tokio::spawn(async move { server.serve_tcp(listener).await });
    address
}

fn ntlm_binder(interfaces: Vec<SyntaxId>) -> Binder {
    let config = BindConfig::new(interfaces).with_auth_level(AuthLevel::PKT_PRIVACY);
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let provider = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient)).unwrap();
    Binder::with_security(config, Box::new(provider)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_mapper_then_dynamic_port_over_one_websocket() {
    let server = start_server().await;
    let (jmux_server, stats) = start_jmux_server().await;
    // The WebSocket stand-in carries the JMUX byte stream, cut into 1000-byte messages.
    let (gateway, gateway_stats) = start_gateway(jmux_server, 1000).await;
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000003?token=jmux")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);

    // The endpoint mapper, as a browser would reach port 135.
    let channel = mux.open(&format!("tcp://127.0.0.1:{}", server.port())).await.unwrap();
    let mut mapper = AsyncRpcClient::bind(channel, Binder::new(BindConfig::new(vec![epm::EPM])).unwrap(), None)
        .await
        .unwrap();
    let port = epm::map_tcp(&mut mapper, ECHO).await.unwrap();
    assert_eq!(port, server.port());

    // The dynamic port, on a second channel of the same WebSocket, while the first is still open.
    let channel = mux.open(&format!("tcp://127.0.0.1:{port}")).await.unwrap();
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
    let (server, _task) = Server::new(services, config).spawn_local_http().await.unwrap();
    let (jmux_server, stats) = start_jmux_server().await;
    let (gateway, _) = start_gateway(jmux_server, 1000).await;
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000004?token=http")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);
    let destination = format!("tcp://127.0.0.1:{}", server.port());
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

/// The same over two plain TCP connections, as a native client would.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http_on_tcp() {
    let (server, _task) = Server::new(Services::new(vec![Arc::new(Echo)]), ConnectionConfig::new(Vec::new()))
        .spawn_local_http()
        .await
        .unwrap();
    let out_channel = Compat(TcpStream::connect(server).await.unwrap());
    let in_channel = Compat(TcpStream::connect(server).await.unwrap());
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
