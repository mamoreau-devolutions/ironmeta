//! The switch to TLS in the client, the proxy and the test server, in memory: the bytes around it cut at every place,
//! and in every order.

#![expect(clippy::unwrap_used, reason = "test code")]

#[path = "common/certificates.rs"]
mod certificates;

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironldap_connector::{Direction, Verdict};
use ironldap_pdu::extended::START_TLS_OID;
use ironldap_pdu::{
    BindRequest, ExtendedRequest, ExtendedResponse, LdapMessage, LdapResult, ProtocolOp, decode_exact, encode_vec,
    message_len,
};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::proxy::{self, ProxyConfig};
use ironldap_tokio::{Client, ClientConfig, Connector, TlsMode, server_tls_config};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

use self::certificates::certificates;

const PATIENCE: Duration = Duration::from_secs(20);

type Gate = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Which bytes wait for others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    Any,
    /// The proxy's handshake with the server waits until the client has begun its own.
    ClientFirst,
    /// The rest of the client's first bytes waits for the end of the proxy's handshake.
    ServerFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proxy {
    /// Forwards StartTLS to the server.
    Forwards,
    /// Answers StartTLS: its own connection to the server uses TLS already.
    Answers,
    /// Ends the client's connection.
    Terminates,
}

fn request(id: u32, request: ExtendedRequest) -> Vec<u8> {
    encode_vec(&LdapMessage::new(id, ProtocolOp::ExtendedRequest(request))).unwrap()
}

fn response(id: u32, name: Option<&str>) -> Vec<u8> {
    let response = ExtendedResponse {
        result: LdapResult::success(),
        response_name: name.map(str::to_owned),
        response_value: None,
    };
    encode_vec(&LdapMessage::new(id, ProtocolOp::ExtendedResponse(response))).unwrap()
}

/// What was read of a stream, up to the header of the first TLS record behind the StartTLS request.
#[derive(Default)]
struct Start {
    bytes: Vec<u8>,
    position: usize,
    /// Told once a byte behind the first TLS record was read: the peer has seen the answer to it.
    record_ended: Option<oneshot::Sender<()>>,
}

impl Start {
    fn record_end(&self) -> Option<usize> {
        let end = request_len() + 5;
        let len = self.bytes.get(end - 2..end)?;
        Some(end + usize::from(u16::from_be_bytes([len[0], len[1]])))
    }

    fn read(&mut self, bytes: &[u8]) {
        let missing = (request_len() + 5).saturating_sub(self.bytes.len());
        self.bytes.extend_from_slice(&bytes[..bytes.len().min(missing)]);
        self.position += bytes.len();
        if self.record_end().is_some_and(|end| self.position > end)
            && let Some(sender) = self.record_ended.take()
        {
            let _ = sender.send(());
        }
    }
}

fn request_len() -> usize {
    request(1, ExtendedRequest::start_tls()).len()
}

/// A stream whose reads never span a place, or give a byte at a time without one.
struct Split {
    stream: DuplexStream,
    cut: Option<usize>,
    position: usize,
    has_waited: bool,
    /// The bytes from here on arrive once the future has ended.
    gate: Option<(usize, Gate)>,
    start: Arc<Mutex<Start>>,
    /// Told once more was written than the StartTLS request.
    tls_sent: Option<oneshot::Sender<()>>,
    written: usize,
}

impl Split {
    fn new(stream: DuplexStream, cut: Option<usize>) -> Self {
        Self {
            stream,
            cut,
            position: 0,
            has_waited: false,
            gate: None,
            start: Arc::default(),
            tls_sent: None,
            written: 0,
        }
    }
}

impl AsyncRead for Split {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.cut.is_none_or(|cut| cut == this.position) && !this.has_waited {
            // It arrives later.
            this.has_waited = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let mut limit = match this.cut {
            None => 1,
            Some(cut) if this.position < cut => cut - this.position,
            Some(_) => usize::MAX,
        };
        if let Some((from, gate)) = &mut this.gate {
            if this.position < *from {
                limit = limit.min(*from - this.position);
            } else {
                ready!(gate.as_mut().poll(cx));
                this.gate = None;
            }
        }
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(limit.min(buf.remaining())));
        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut part))?;
        let read = part.filled();
        this.start.lock().unwrap().read(read);
        let len = read.len();
        this.position += len;
        this.has_waited = false;
        buf.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Split {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.written += written;
        if self.written > request_len()
            && let Some(sender) = self.tls_sent.take()
        {
            let _ = sender.send(());
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A server and a proxy with certificates, for many connections.
struct Pair {
    server: Server,
    config: ProxyConfig,
    client: ClientConfig,
}

impl Pair {
    fn new(upstream: TlsMode) -> Self {
        let (ca, chain, key) = certificates();
        let directory = Directory::new().with_naming_context("DC=example,DC=com", [("objectClass", vec!["domain"])]);
        let config = |tls| {
            let mut config = ClientConfig::new("localhost").with_tls(tls);
            config.tls_options.ca_certificate = Some(ca.clone());
            config
        };
        let proxy_tls = server_tls_config(&chain, &key).unwrap();
        Self {
            server: Server::new(directory, ServerConfig::default())
                .with_tls(chain, key, None)
                .unwrap(),
            config: ProxyConfig::new(config(upstream)).with_tls(proxy_tls),
            client: config(TlsMode::StartTls),
        }
    }

    /// Connects through the proxy and reads the rootDSE, with each direction of each connection cut after `cut` bytes, or
    /// after every byte. Returns where the client's first TLS record ends.
    async fn check(&self, proxy: Proxy, order: Order, cut: Option<usize>) -> usize {
        let (client, client_end) = tokio::io::duplex(64 * 1024);
        let (server_end, server) = tokio::io::duplex(64 * 1024);
        let mut client = Split::new(client, cut);
        let mut from_client = Split::new(client_end, cut);
        let mut from_proxy = Split::new(server, cut);
        let (sender, told) = oneshot::channel();
        let gate: Gate = Box::pin(async move { told.await.unwrap() });
        match order {
            Order::Any => {}
            Order::ClientFirst => {
                client.tls_sent = Some(sender);
                from_proxy.gate = Some((request_len(), gate));
            }
            Order::ServerFirst => {
                from_proxy.start.lock().unwrap().record_ended = Some(sender);
                from_client.gate = Some((cut.unwrap_or_else(|| request_len() + 1), gate));
            }
        }
        let start = Arc::clone(&from_client.start);
        let server_end = Split::new(server_end, cut);
        let proxying = async {
            let everyone = |_: &BindRequest| Ok(());
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            if proxy == Proxy::Terminates {
                proxy::terminate_streams(from_client, server_end, &self.config, everyone, forward).await
            } else {
                proxy::relay_streams(from_client, server_end, &self.config, forward).await
            }
        };
        let asking = async {
            let mut config = self.client.clone();
            let stream = Mutex::new(Some(client));
            config.connector = Some(Connector::new(move |_, _| {
                let stream = stream.lock().unwrap().take();
                async move { stream.ok_or_else(|| io::ErrorKind::ConnectionRefused.into()) }
            }));
            let client = Client::connect(&config).await?;
            client.root_dse().await?;
            client.unbind()
        };
        let all = Box::pin(async { tokio::join!(asking, proxying, self.server.serve(from_proxy)) });
        let case = format!("{proxy:?}, {order:?}, cut after {cut:?}");
        let (asked, proxied, served) = tokio::time::timeout(PATIENCE, all)
            .await
            .unwrap_or_else(|_| panic!("{case}: it waits"));
        assert!(asked.is_ok(), "{case}: {asked:?}");
        assert!(proxied.is_ok(), "{case}: {proxied:?}");
        assert!(served.is_ok(), "{case}: {served:?}");
        let start = start.lock().unwrap();
        assert_eq!(start.bytes[request_len()], 0x16, "{case}: no TLS handshake");
        start.record_end().unwrap()
    }
}

/// The cuts go from the first byte to a little behind the header of the client's first TLS record, and to its end.
#[tokio::test]
async fn cut_anywhere() {
    for (proxy, upstream) in [
        (Proxy::Forwards, TlsMode::None),
        (Proxy::Answers, TlsMode::StartTls),
        (Proxy::Terminates, TlsMode::None),
    ] {
        let pair = Pair::new(upstream);
        let end = pair.check(proxy, Order::Any, None).await;
        let ends = |first: usize| (first..=request_len() + 12).chain([end - 1, end]);
        for cut in ends(1) {
            pair.check(proxy, Order::Any, Some(cut)).await;
        }
        if proxy == Proxy::Forwards {
            for order in [Order::ClientFirst, Order::ServerFirst] {
                pair.check(proxy, order, None).await;
                for cut in ends(request_len() + 1) {
                    pair.check(proxy, order, Some(cut)).await;
                }
            }
        }
    }
}

async fn read(stream: &mut (impl AsyncRead + Unpin), buffer: &mut Vec<u8>) -> LdapMessage {
    loop {
        if let Ok(len) = message_len(buffer.as_slice())
            && buffer.len() >= len
        {
            let message = decode_exact(&buffer[..len]).unwrap();
            buffer.drain(..len);
            return message;
        }
        assert!(stream.read_buf(buffer).await.unwrap() > 0, "closed");
    }
}

/// The server's answers to StartTLS, and to a request before it, arrive together.
#[tokio::test]
async fn answer_behind_another() {
    let (ca, chain, key) = certificates();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls_config(&chain, &key).unwrap());
    let mut upstream = ClientConfig::new("localhost");
    upstream.tls_options.ca_certificate = Some(ca.clone());
    let config = ProxyConfig::new(upstream).with_tls_certificate(&chain, &key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(ca)).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let requests = [
        request(1, ExtendedRequest::who_am_i()),
        request(2, ExtendedRequest::start_tls()),
    ]
    .concat();
    let answers = [response(1, None), response(2, Some(START_TLS_OID))].concat();
    for cut in 1..=answers.len() + 1 {
        let (mut client, client_end) = tokio::io::duplex(64 * 1024);
        let (server_end, mut server) = tokio::io::duplex(64 * 1024);
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        let relayed = proxy::relay_streams(client_end, Split::new(server_end, Some(cut)), &config, forward);
        let proxying = async { relayed.await.unwrap_or_else(|error| panic!("cut after {cut}: {error}")) };
        let answering = async {
            let mut buffer = Vec::new();
            read(&mut server, &mut buffer).await;
            read(&mut server, &mut buffer).await;
            server.write_all(&answers).await.unwrap();
            let mut tls = acceptor.accept(server).await.unwrap();
            assert_eq!(read(&mut tls, &mut buffer).await.message_id, 3);
            tls.write_all(&response(3, None)).await.unwrap();
            assert_eq!(tls.read(&mut [0; 1]).await.unwrap(), 0);
        };
        let asking = async {
            client.write_all(&requests).await.unwrap();
            let mut buffer = Vec::new();
            assert_eq!(read(&mut client, &mut buffer).await.message_id, 1);
            assert_eq!(read(&mut client, &mut buffer).await.message_id, 2);
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(name, client).await.unwrap();
            tls.write_all(&request(3, ExtendedRequest::who_am_i())).await.unwrap();
            assert_eq!(read(&mut tls, &mut buffer).await.message_id, 3);
            tls.shutdown().await.unwrap();
        };
        let all = Box::pin(async { tokio::join!(proxying, asking, answering) });
        let ended = tokio::time::timeout(PATIENCE, all).await;
        assert!(matches!(ended, Ok(((), (), ()))), "cut after {cut}: {ended:?}");
    }
}
