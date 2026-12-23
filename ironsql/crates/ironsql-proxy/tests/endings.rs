//! What a side writes last gets through a socket to a peer that is behind, and that still sends.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ironsql_proxy::pdu::packet::{PacketStatus, PacketType};
use ironsql_proxy::pdu::sql_batch::SqlBatch;
use ironsql_proxy::{ForwardAll, LoginDecision, RelayOptions, TerminateConfig};
use ironsql_server::{Handler, LoginRequest, Query, Reply, ServerConfig, ServerTlsConfig, Session, message_with};
use ironsql_tokio::connector::ConnectorError;
use ironsql_tokio::{Config, Credentials, EncryptionMode, Error, RawConnection};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::DirectoryName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{Instant, Sleep};

const LENGTH: usize = 150_000;
/// The packet of an attention.
const ATTENTION: [u8; 8] = [6, 1, 0, 8, 0, 0, 1, 0];

/// The two ends of a TCP connection; the first one has a small receive buffer.
async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let (near, far) = tokio::join!(socket.connect(listener.local_addr().unwrap()), listener.accept());
    let (near, far) = (near.unwrap(), far.unwrap().0);
    near.set_nodelay(true).unwrap();
    far.set_nodelay(true).unwrap();
    (near, far)
}

/// Reads little at a time, with a rest after each, and once a response is on its way sends an attention with each.
struct Slow {
    stream: TcpStream,
    rest: Pin<Box<Sleep>>,
    received: usize,
}

impl Slow {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            rest: Box::pin(tokio::time::sleep(Duration::ZERO)),
            received: 0,
        }
    }
}

impl AsyncRead for Slow {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        ready!(self.rest.as_mut().poll(cx));
        let mut data = [0; 2048];
        let length = buf.remaining().min(data.len());
        let mut part = ReadBuf::new(&mut data[..length]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut part))?;
        buf.put_slice(part.filled());
        self.received += part.filled().len();
        if self.received > 2048 {
            // The other side may be gone.
            let _ = self.stream.try_write(&ATTENTION);
        }
        let next = Instant::now() + Duration::from_millis(1);
        self.rest.as_mut().reset(next);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Slow {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Refuses `refused` with a long message, and answers a query with a large response.
struct Large;

fn decide(request: &LoginRequest) -> LoginDecision {
    match &request.credentials {
        ironsql_server::LoginCredentials::SqlServer { username, .. } if username == "refused" => {
            LoginDecision::Reject(message_with(18456, 14, "x".repeat(30_000)))
        }
        _ => LoginDecision::Accept,
    }
}

impl Handler for Large {
    fn login(&self, request: &LoginRequest) -> LoginDecision {
        decide(request)
    }

    async fn query(&self, _session: &mut Session, _query: Query) -> Vec<Reply> {
        vec![Reply::scalar("", "x".repeat(LENGTH / 2))]
    }
}

fn tls() -> ServerTlsConfig {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2024, 1, 1).unwrap(), UtcDate::ymd(2044, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("localhost"), &key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap()
        .to_der()
        .unwrap();
    ServerTlsConfig::new(vec![certificate], key.to_pkcs8().unwrap()).unwrap()
}

fn config(username: &str, encryption: EncryptionMode) -> Config {
    let mut config = Config::new();
    config.set_server("localhost").unwrap();
    config.credentials = Credentials::SqlServer {
        username: username.to_owned(),
        password: String::from("x"),
    };
    config.encryption = encryption;
    config.trust_server_certificate = true;
    config
}

/// A message that refuses the login is read whole, from the server and from the terminating proxy.
#[tokio::test]
async fn a_refused_login_says_why() {
    for proxy in [false, true] {
        let (near, far) = sockets().await;
        let serving = tokio::spawn(async move {
            if proxy {
                let config = TerminateConfig::new(config("sa", EncryptionMode::NotSupported));
                let (upstream, _server) = tokio::io::duplex(1024);
                let _ = ironsql_proxy::terminate_streams(far, upstream, &config, decide, ForwardAll).await;
            } else {
                let _ = ironsql_server::serve_stream(far, &ServerConfig::default(), Arc::new(Large)).await;
            }
        });
        let config = config("refused", EncryptionMode::NotSupported);
        match RawConnection::connect_over(Slow::new(near), config).await {
            Err(Error::Connector(ConnectorError::Login(message))) => assert_eq!(message.message.len(), 30_000),
            other => panic!("proxy {proxy}: {:?}", other.map(drop)),
        }
        serving.await.unwrap();
    }
}

/// The server answers and is gone, while the client goes on sending: the terminating proxy passes the whole answer on.
#[tokio::test]
async fn the_last_response_gets_through_the_terminating_proxy() {
    let tls = tls();
    for encryption in [EncryptionMode::NotSupported, EncryptionMode::On] {
        let (near, far) = sockets().await;
        let (upstream, server) = tokio::io::duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            let _ = ironsql_server::serve_stream(server, &ServerConfig::default(), Arc::new(Large)).await;
        });
        let proxy = TerminateConfig::new(config("sa", EncryptionMode::NotSupported)).with_tls(tls.clone());
        let serving = tokio::spawn(async move {
            ironsql_proxy::terminate_streams(far, upstream, &proxy, decide, ForwardAll)
                .await
                .map(drop)
        });
        let mut client = RawConnection::connect_over(near, config("alice", encryption))
            .await
            .unwrap();
        let batch = SqlBatch {
            headers: ironsql_proxy::pdu::headers::AllHeaders::default(),
            sql: "LARGE".into(),
        };
        let batch = ironsql_proxy::pdu::encode_vec(&batch).unwrap();
        client
            .send(PacketType::SqlBatch, PacketStatus::empty(), &batch)
            .await
            .unwrap();
        let mut received = 0;
        loop {
            let (header, payload) = client.read_packet().await.unwrap();
            if received == 0 {
                // All of the response is on its way by now.
                tokio::time::sleep(Duration::from_millis(100)).await;
                server.abort();
            }
            received += payload.len();
            if header.is_end_of_message() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            let _ = client.send(PacketType::Attention, PacketStatus::empty(), &[]).await;
        }
        assert!(received > LENGTH, "{encryption:?}: {received}");
        drop(client);
        assert!(serving.await.unwrap().is_err(), "the server was gone");
    }
}

/// As the terminating proxy does, with messages that the relay follows (a batch), and with those it only copies (TLS).
#[tokio::test]
async fn the_last_response_gets_through_the_relay() {
    for request in [batch(100), vec![0x16; 100]] {
        let (near, far) = sockets().await;
        let (upstream, mut server) = tokio::io::duplex(1024 * 1024);
        let serving = tokio::spawn(relay(far, upstream));
        let mut client = Slow::new(near);
        client.write_all(&request).await.unwrap();
        server.read_exact(&mut vec![0; request.len()]).await.unwrap();
        let response = response();
        server.write_all(&response).await.unwrap();
        drop(server);
        let mut received = Vec::new();
        let ended = client.read_to_end(&mut received).await;
        assert_eq!(received.len(), response.len(), "{ended:?}");
        drop(client);
        serving.await.unwrap();
    }
}

/// A client that leaves after its last request: the server gets all of it, though it still sends.
#[tokio::test]
async fn the_last_request_gets_through_the_relay() {
    for request in [batch(LENGTH), vec![0x16; LENGTH]] {
        let (near, far) = sockets().await;
        let (mut client, downstream) = tokio::io::duplex(1024 * 1024);
        let serving = tokio::spawn(relay(downstream, far));
        client.write_all(&request).await.unwrap();
        drop(client);
        let mut received = Vec::new();
        let ended = Slow::new(near).read_to_end(&mut received).await;
        assert_eq!(received.len(), request.len(), "{ended:?}");
        serving.await.unwrap();
    }
}

async fn relay(client: impl AsyncRead + AsyncWrite + Unpin, server: impl AsyncRead + AsyncWrite + Unpin) {
    let _ = ironsql_proxy::relay_streams(client, server, RelayOptions::default(), ForwardAll).await;
}

/// A message of about `length` bytes, in packets.
fn message(ty: u8, length: usize) -> Vec<u8> {
    let count = length.div_ceil(4088);
    (1..=count)
        .flat_map(|n| {
            let mut packet = vec![ty, u8::from(n == count), 0x10, 0, 0, 0, 1, 0];
            packet.resize(4096, 0);
            packet
        })
        .collect()
}

fn batch(length: usize) -> Vec<u8> {
    message(1, length)
}

fn response() -> Vec<u8> {
    message(4, LENGTH)
}
