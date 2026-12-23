//! What a side writes last, on real sockets, to a peer that is behind and still sends: a socket closed then resets the
//! connection, and the system drops what is on its way.

#![expect(clippy::unwrap_used, reason = "test code")]

#[path = "common/certificates.rs"]
mod certificates;

use std::sync::Arc;
use std::time::Duration;

use ironldap_connector::{Direction, Verdict};
use ironldap_pdu::{
    BindRequest, DelRequest, Filter, LdapMessage, LdapResult, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry,
    SearchScope, decode_exact, encode_vec, message_len,
};
use ironldap_server::{Directory, KdcProxy, Server, ServerConfig};
use ironldap_tokio::{Client, ClientConfig, TlsMode, proxy, server_tls_config};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::ServerName;

/// With messages of 1 KB, more than the buffers of the connections hold.
const COUNT: usize = 3000;
const PATIENCE: Duration = Duration::from_secs(30);

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}
type Boxed = Box<dyn Stream>;

struct Pki {
    ca: Vec<u8>,
    chain: Vec<Vec<u8>>,
    key: Vec<u8>,
}

impl Pki {
    fn new() -> Self {
        let (ca, chain, key) = certificates::certificates();
        Self { ca, chain, key }
    }

    fn proxy_config(&self, upstream: ClientConfig) -> proxy::ProxyConfig {
        proxy::ProxyConfig::new(upstream)
            .with_tls_certificate(&self.chain, &self.key)
            .unwrap()
    }

    async fn accept(&self, tcp: TcpStream, is_tls: bool) -> Boxed {
        if !is_tls {
            return Box::new(tcp);
        }
        let config = server_tls_config(&self.chain, &self.key).unwrap();
        Box::new(tokio_rustls::TlsAcceptor::from(config).accept(tcp).await.unwrap())
    }

    async fn connect(&self, tcp: TcpStream, is_tls: bool) -> Boxed {
        if !is_tls {
            return Box::new(tcp);
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca.clone().into()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        Box::new(connector.connect(name, tcp).await.unwrap())
    }
}

fn client_config(is_tls: bool) -> ClientConfig {
    let mut config = ClientConfig::new("localhost").trust_server_certificate();
    config.tls = if is_tls { TlsMode::Ldaps } else { TlsMode::None };
    config
}

/// A connection, whose second end has a small buffer for what it receives.
async fn connect() -> (TcpStream, TcpStream) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(8 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener: TcpListener = socket.listen(1).unwrap();
    let first = TcpStream::connect(listener.local_addr().unwrap());
    let (first, second) = tokio::join!(first, listener.accept());
    (first.unwrap(), second.unwrap().0)
}

fn dn() -> String {
    format!("CN={}", "x".repeat(1000))
}

fn request() -> ProtocolOp {
    ProtocolOp::DelRequest(DelRequest { entry: dn() })
}

fn entry() -> ProtocolOp {
    ProtocolOp::SearchResultEntry(SearchResultEntry {
        object_name: dn(),
        attributes: Vec::new(),
    })
}

/// Sends a message again and again, until the connection ends.
async fn repeat<W: AsyncWrite + Unpin>(mut writer: W, op: ProtocolOp) {
    for id in 1..u32::MAX {
        let bytes = encode_vec(&LdapMessage::new(id, op.clone())).unwrap();
        if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
            return;
        }
        if id % 64 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// What a peer receives until the end of the connection, or until it fails: read late, and slowly. Meanwhile it sends
/// what `writing` does.
async fn read_slowly<S, W>(stream: S, writing: impl FnOnce(tokio::io::WriteHalf<S>) -> W) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite,
    W: Future<Output = ()> + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let writing = tokio::spawn(writing(writer));
    let mut received = Vec::new();
    let mut buffer = vec![0; 32 * 1024];
    tokio::time::sleep(Duration::from_millis(300)).await;
    while let Ok(count @ 1..) = tokio::time::timeout(PATIENCE, reader.read(&mut buffer)).await.unwrap() {
        received.extend_from_slice(&buffer[..count]);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    writing.abort();
    received
}

fn messages(received: &[u8]) -> Vec<LdapMessage> {
    let mut messages = Vec::new();
    let mut left = received;
    while let Ok(len) = message_len(left)
        && let Some(message) = left.get(..len)
    {
        messages.push(decode_exact(message).unwrap());
        left = &left[len..];
    }
    messages
}

fn count(messages: &[LdapMessage], is: fn(&ProtocolOp) -> bool) -> usize {
    messages.iter().filter(|message| is(&message.protocol_op)).count()
}

/// A server that sends entries, whatever it reads; what it got.
async fn serve(pki: &Pki, tcp: TcpStream, is_tls: bool) -> Vec<LdapMessage> {
    let stream = pki.accept(tcp, is_tls).await;
    messages(&read_slowly(stream, |writer| repeat(writer, entry())).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn of_a_client() {
    let pki = Pki::new();
    for is_tls in [false, true] {
        let (near, far) = connect().await;
        let asking = async {
            let client = Client::connect_with_stream(pki.connect(near, is_tls).await, &client_config(is_tls))
                .await
                .unwrap();
            let requests: Vec<_> = (0..COUNT)
                .map(|_| client.send(request(), Vec::new()).unwrap())
                .collect();
            client.unbind().unwrap();
            client.closed().await;
            drop(requests);
        };
        let ((), received) = tokio::join!(asking, serve(&pki, far, is_tls));
        assert_eq!(count(&received, |op| matches!(op, ProtocolOp::DelRequest(_))), COUNT);
        assert_eq!(received.last().unwrap().protocol_op, ProtocolOp::UnbindRequest);
    }
}

/// The client leaves after its last request.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_client_through_a_relay() {
    let pki = Pki::new();
    for is_tls in [false, true] {
        let (client, client_end) = connect().await;
        let (server_end, server) = connect().await;
        let relaying = async {
            let server = pki.connect(server_end, is_tls).await;
            let filter = |_: Direction, _: &LdapMessage| Verdict::Forward;
            proxy::relay_streams(client_end, server, &pki.proxy_config(client_config(is_tls)), filter).await
        };
        let asking = async {
            let (mut reader, mut writer) = client.into_split();
            let reading = tokio::spawn(async move { while let Ok(1..) = reader.read(&mut [0; 65536]).await {} });
            for id in 1..=u32::try_from(COUNT).unwrap() {
                let bytes = encode_vec(&LdapMessage::new(id, request())).unwrap();
                writer.write_all(&bytes).await.unwrap();
            }
            writer.shutdown().await.unwrap();
            reading.await.unwrap();
        };
        let (relayed, (), received) = tokio::join!(relaying, asking, serve(&pki, server, is_tls));
        relayed.unwrap();
        assert_eq!(received.len(), COUNT);
    }
}

/// The server leaves after its last response.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_server_through_a_relay() {
    let pki = Pki::new();
    for is_tls in [false, true] {
        let (client_end, client) = connect().await;
        let (server, server_end) = connect().await;
        let relaying = async {
            let client = pki.accept(client_end, is_tls).await;
            let filter = |_: Direction, _: &LdapMessage| Verdict::Forward;
            proxy::relay_streams(client, server_end, &pki.proxy_config(client_config(false)), filter).await
        };
        let answering = async {
            let (mut reader, mut writer) = server.into_split();
            let reading = tokio::spawn(async move { while let Ok(1..) = reader.read(&mut [0; 65536]).await {} });
            for _ in 0..COUNT {
                let bytes = encode_vec(&LdapMessage::new(1, entry())).unwrap();
                writer.write_all(&bytes).await.unwrap();
            }
            writer.shutdown().await.unwrap();
            reading.await.unwrap();
        };
        let asking = async {
            let stream = pki.connect(client, is_tls).await;
            messages(&read_slowly(stream, |writer| repeat(writer, request())).await)
        };
        let (relayed, (), received) = tokio::join!(relaying, answering, asking);
        relayed.unwrap();
        assert_eq!(received.len(), COUNT);
    }
}

struct Nobody;

impl proxy::Authenticator for Nobody {
    fn authenticate(&mut self, _: &BindRequest) -> Result<(), LdapResult> {
        Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, ""))
    }
}

/// The filter ends the connection after answers of the proxy.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_proxy() {
    let pki = Pki::new();
    for (terminates, is_tls) in [(false, false), (true, false), (true, true)] {
        let (client_end, client) = connect().await;
        let (server, server_end) = connect().await;
        let mut left = COUNT;
        let filter = move |_: Direction, message: &LdapMessage| {
            if !matches!(message.protocol_op, ProtocolOp::DelRequest(_)) {
                return Verdict::Forward;
            }
            left = left.wrapping_sub(1);
            if left == usize::MAX {
                Verdict::Disconnect
            } else {
                Verdict::Deny(LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "x".repeat(1000)))
            }
        };
        let running = async {
            let config = pki.proxy_config(client_config(false));
            if terminates {
                let client = pki.accept(client_end, is_tls).await;
                proxy::terminate_streams(client, server_end, &config, Nobody, filter).await
            } else {
                proxy::relay_streams(client_end, server_end, &config, filter).await
            }
        };
        let asking = async {
            let stream = pki.connect(client, is_tls).await;
            messages(&read_slowly(stream, |writer| repeat(writer, request())).await)
        };
        let (_, received, _) = tokio::join!(running, asking, read_slowly(server, |_| async {}));
        assert_eq!(received.len(), COUNT, "terminates: {terminates}, TLS: {is_tls}");
    }
}

/// The server says why it ends the connection.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_server() {
    let pki = Pki::new();
    let server = Server::new(Directory::new(), ServerConfig::default())
        .with_tls(pki.chain.clone(), pki.key.clone(), None)
        .unwrap();
    for is_tls in [false, true] {
        let (server_end, client) = connect().await;
        let serving = async {
            if is_tls {
                server.serve_ldaps(server_end).await
            } else {
                server.serve(server_end).await
            }
        };
        let asking = async {
            let stream = pki.connect(client, is_tls).await;
            let received = read_slowly(stream, |mut writer| async move {
                let search = SearchRequest::new("", SearchScope::BaseObject, Filter::present("objectClass"));
                let mut bytes = Vec::new();
                for id in 1..=u32::try_from(COUNT).unwrap() {
                    let message = LdapMessage::new(id, ProtocolOp::SearchRequest(search.clone()));
                    bytes.extend(encode_vec(&message).unwrap());
                }
                // A message with an ID and an operation that does not exist; then more than anyone reads.
                bytes.extend([0x30, 5, 2, 1, 1, 0x7E, 0]);
                bytes.extend(vec![0; 4 << 20]);
                let _ = writer.write_all(&bytes).await;
                let _ = writer.flush().await;
            });
            messages(&received.await)
        };
        let (served, received) = tokio::join!(serving, asking);
        served.unwrap();
        let done = count(&received, |op| matches!(op, ProtocolOp::SearchResultDone(_)));
        assert_eq!(done, COUNT, "TLS: {is_tls}");
        assert_eq!(received.last().unwrap().message_id, 0);
    }
}

/// A request that is too large is refused before it is read.
#[tokio::test(flavor = "multi_thread")]
async fn of_a_kdc_proxy() {
    let pki = Pki::new();
    for is_tls in [false, true] {
        let mut proxy = KdcProxy::new("127.0.0.1:1");
        if is_tls {
            proxy = proxy.with_tls(pki.chain.clone(), pki.key.clone()).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let listening = tokio::spawn(async move { proxy.listen(listener).await });
        let stream = pki.connect(TcpStream::connect(address).await.unwrap(), is_tls).await;
        let received = read_slowly(stream, |mut writer| async move {
            let _ = writer
                .write_all(b"POST /KdcProxy HTTP/1.1\r\nContent-Length: 4000000\r\n\r\n")
                .await;
            let _ = writer.write_all(&vec![0; 4_000_000]).await;
            let _ = writer.flush().await;
        });
        let received = received.await;
        assert!(received.starts_with(b"HTTP/1.1 400 "), "TLS: {is_tls}");
        listening.abort();
    }
}
