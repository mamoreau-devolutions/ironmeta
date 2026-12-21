//! The JMUX client through a stand-in for the gateway's `/jet/jmux`: one WebSocket, a channel to the endpoint
//! mapper, then one to the port it names, flow control both ways, and a refused destination.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use common::{Compat, WsClient, start_gateway};
use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider};
use ironmsrpc_async::jmux::proto::{self, Message};
use ironmsrpc_async::{AsyncRpcClient, epm, jmux};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, mpsc};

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

/// The server's window and packet size: small, so that flow control matters.
const SERVER_WINDOW: u32 = 64 * 1024;
const SERVER_MAX_PACKET: u16 = 4096;

#[derive(Default)]
struct JmuxStats {
    opened: AtomicUsize,
    refused: AtomicUsize,
}

/// A JMUX server, as the gateway: opens `tcp://127.0.0.1:port` channels only, respects the client's window and
/// packet size, grants its own as it writes to the target.
async fn start_jmux_server() -> (SocketAddr, Arc<JmuxStats>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stats = Arc::new(JmuxStats::default());
    let shared = Arc::clone(&stats);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(serve_jmux(stream, Arc::clone(&shared)));
        }
    });
    (address, stats)
}

struct ServerChannel {
    /// The client's channel ID.
    client_id: u32,
    to_target: mpsc::UnboundedSender<Option<Vec<u8>>>,
    window: Arc<AtomicU32>,
    window_changed: Arc<Notify>,
}

async fn serve_jmux(stream: TcpStream, stats: Arc<JmuxStats>) {
    let (reader, writer) = stream.into_split();
    let mut reader = Compat(reader);
    let writer = Arc::new(Mutex::new(writer));
    let send = |writer: Arc<Mutex<tokio::net::tcp::OwnedWriteHalf>>, message: Message| async move {
        let bytes = message.encode().unwrap();
        writer.lock().await.write_all(&bytes).await
    };
    let mut channels: std::collections::HashMap<u32, ServerChannel> = std::collections::HashMap::new();
    let mut next_id = 1000u32;
    while let Ok(message) = proto::read_message(&mut reader).await {
        match message {
            Message::Open {
                sender,
                window,
                max_packet,
                url,
            } => {
                let target = url
                    .strip_prefix("tcp://127.0.0.1:")
                    .and_then(|port| port.parse::<u16>().ok());
                let connected = match target {
                    Some(port) => TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok(),
                    None => None,
                };
                let Some(target) = connected else {
                    stats.refused.fetch_add(1, Ordering::SeqCst);
                    let failure = Message::OpenFailure {
                        recipient: sender,
                        reason: 2,
                        description: format!("{url} is not allowed"),
                    };
                    send(Arc::clone(&writer), failure).await.unwrap();
                    continue;
                };
                stats.opened.fetch_add(1, Ordering::SeqCst);
                let id = next_id;
                next_id += 1;
                let (mut target_reader, mut target_writer) = target.into_split();
                let client_window = Arc::new(AtomicU32::new(window));
                let window_changed = Arc::new(Notify::new());
                let (to_target, mut from_client) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
                channels.insert(
                    id,
                    ServerChannel {
                        client_id: sender,
                        to_target,
                        window: Arc::clone(&client_window),
                        window_changed: Arc::clone(&window_changed),
                    },
                );
                let success = Message::OpenSuccess {
                    recipient: sender,
                    sender: id,
                    window: SERVER_WINDOW,
                    max_packet: SERVER_MAX_PACKET,
                };
                send(Arc::clone(&writer), success).await.unwrap();
                // Client -> target, granting the window back as it is written.
                let adjust_writer = Arc::clone(&writer);
                tokio::spawn(async move {
                    while let Some(Some(data)) = from_client.recv().await {
                        if target_writer.write_all(&data).await.is_err() {
                            break;
                        }
                        let adjustment = u32::try_from(data.len()).unwrap();
                        let _ = send(
                            Arc::clone(&adjust_writer),
                            Message::WindowAdjust {
                                recipient: sender,
                                adjustment,
                            },
                        )
                        .await;
                    }
                    let _ = target_writer.shutdown().await;
                });
                // Target -> client, within the client's window and packet size.
                let data_writer = Arc::clone(&writer);
                tokio::spawn(async move {
                    let mut buffer = vec![0; usize::from(max_packet)];
                    loop {
                        let n = match target_reader.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let mut sent = 0;
                        while sent < n {
                            let available = client_window.load(Ordering::SeqCst);
                            if available == 0 {
                                window_changed.notified().await;
                                continue;
                            }
                            let chunk = (n - sent).min(usize::try_from(available).unwrap());
                            client_window.fetch_sub(u32::try_from(chunk).unwrap(), Ordering::SeqCst);
                            let data = Message::Data {
                                recipient: sender,
                                data: buffer[sent..sent + chunk].to_vec(),
                            };
                            if send(Arc::clone(&data_writer), data).await.is_err() {
                                return;
                            }
                            sent += chunk;
                        }
                    }
                    let _ = send(Arc::clone(&data_writer), Message::Eof { recipient: sender }).await;
                    let _ = send(data_writer, Message::Close { recipient: sender }).await;
                });
            }
            Message::Data { recipient, data } => {
                let channel = &channels[&recipient];
                assert!(
                    data.len() <= usize::from(SERVER_MAX_PACKET),
                    "the client exceeded the packet size"
                );
                let _ = channel.to_target.send(Some(data));
            }
            Message::WindowAdjust { recipient, adjustment } => {
                let channel = &channels[&recipient];
                channel.window.fetch_add(adjustment, Ordering::SeqCst);
                channel.window_changed.notify_one();
            }
            Message::Eof { recipient } => {
                let _ = channels[&recipient].to_target.send(None);
            }
            Message::Close { recipient } => {
                if let Some(channel) = channels.remove(&recipient) {
                    let _ = channel.to_target.send(None);
                    let _ = send(
                        Arc::clone(&writer),
                        Message::Close {
                            recipient: channel.client_id,
                        },
                    )
                    .await;
                }
            }
            other => panic!("unexpected {other:?} from the client"),
        }
    }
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
