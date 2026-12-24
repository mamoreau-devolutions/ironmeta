//! What happens at the same time on a connection: a bind and other requests, an unbind, a failed write, a proxy that is
//! stopped.

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ironldap_connector::{Direction, Verdict};
use ironldap_pdu::ad::Notification;
use ironldap_pdu::extended::NOTICE_OF_DISCONNECTION_OID;
use ironldap_pdu::{
    AbandonRequest, BindRequest, BindResponse, Control, ExtendedResponse, Filter, LdapMessage, LdapResult, ProtocolOp,
    ResultCode, SearchRequest, SearchResultEntry, SearchScope, decode_exact, encode_vec, message_len,
};
use ironldap_tokio::proxy::{ProxyConfig, terminate_streams};
use ironldap_tokio::{Auth, Client, ClientConfig, Error};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::sync::Notify;

/// The server side of an in-memory connection.
struct Server {
    stream: DuplexStream,
    received: Vec<u8>,
}

impl Server {
    fn new(stream: DuplexStream) -> Self {
        Self {
            stream,
            received: Vec::new(),
        }
    }

    /// The next message, or `None` once the client closed the connection.
    async fn next(&mut self) -> Option<LdapMessage> {
        loop {
            if let Ok(len) = message_len(&self.received)
                && self.received.len() >= len
            {
                let message = decode_exact(&self.received[..len]).unwrap();
                self.received.drain(..len);
                return Some(message);
            }
            if soon(self.stream.read_buf(&mut self.received)).await.unwrap() == 0 {
                return None;
            }
        }
    }

    async fn recv(&mut self) -> LdapMessage {
        self.next().await.expect("the client closed the connection")
    }

    async fn send(&mut self, id: u32, op: ProtocolOp) {
        self.stream
            .write_all(&encode_vec(&LdapMessage::new(id, op)).unwrap())
            .await
            .unwrap();
    }

    async fn answer_bind(&mut self, id: u32, code: ResultCode) {
        let response = BindResponse {
            result: LdapResult::new(code, ""),
            server_sasl_creds: None,
        };
        self.send(id, ProtocolOp::BindResponse(response)).await;
    }
}

async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("nothing came")
}

fn config() -> ClientConfig {
    let mut config = ClientConfig::new("dc.example.com");
    config.allow_cleartext_password = true;
    config
}

async fn connect() -> (Client, Server) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let client = Client::connect_with_stream(client, &config()).await.unwrap();
    (client, Server::new(server))
}

fn admin() -> Auth {
    Auth::Simple {
        name: String::from("cn=admin"),
        password: String::from("secret"),
    }
}

fn everything() -> SearchRequest {
    SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"))
}

fn me() -> ProtocolOp {
    ProtocolOp::ExtendedResponse(ExtendedResponse {
        result: LdapResult::success(),
        response_name: None,
        response_value: Some(b"u:me".to_vec()),
    })
}

fn is_closed<T: core::fmt::Debug>(result: &Result<T, Error>, reason: &str) -> bool {
    matches!(result, Err(Error::Closed(why)) if why.contains(reason))
}

/// What is sent during a bind waits for its end: the server takes everything after a bind with a security layer for
/// encrypted.
#[tokio::test]
async fn requests_wait_for_the_end_of_a_bind() {
    for code in [ResultCode::SUCCESS, ResultCode::INVALID_CREDENTIALS] {
        let (client, mut server) = connect().await;
        let search = client.search(everything(), Vec::new()).await.unwrap();
        let search_id = server.recv().await.message_id;
        let binder = client.clone();
        let binding = tokio::spawn(async move { binder.rebind(admin()).await });
        let bind = server.recv().await;
        assert!(matches!(bind.protocol_op, ProtocolOp::BindRequest(_)));

        // A request given up, another, and one given up before it leaves.
        drop(search);
        let asker = client.clone();
        let asking = tokio::spawn(async move { asker.who_am_i().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(client.search(everything(), Vec::new()).await.unwrap());
        let early = tokio::time::timeout(Duration::from_millis(100), server.stream.read_u8()).await;
        assert!(early.is_err(), "a request during a bind");

        server.answer_bind(bind.message_id, code).await;
        assert_eq!(soon(binding).await.unwrap().is_ok(), code == ResultCode::SUCCESS);
        assert_eq!(
            server.recv().await.protocol_op,
            ProtocolOp::AbandonRequest(AbandonRequest { message_id: search_id })
        );
        let request = server.recv().await;
        assert!(matches!(request.protocol_op, ProtocolOp::ExtendedRequest(_)));
        server.send(request.message_id, me()).await;
        assert_eq!(soon(asking).await.unwrap().unwrap(), "u:me");
    }
}

/// After an unbind no answer comes: requests fail at once, however long the server takes to close the connection.
#[tokio::test]
async fn unbind_ends_the_requests() {
    let (client, mut server) = connect().await;
    let asker = client.clone();
    let asking = tokio::spawn(async move { asker.who_am_i().await });
    server.recv().await;
    client.unbind().unwrap();
    assert!(client.is_closed());
    let quick = Duration::from_secs(2);
    let asked = tokio::time::timeout(quick, asking).await.expect("the request waits");
    assert!(is_closed(&asked.unwrap(), "unbound"));
    let late = tokio::time::timeout(quick, client.who_am_i()).await;
    assert!(is_closed(&late.expect("the late request waits"), ""));
    assert!(matches!(server.recv().await.protocol_op, ProtocolOp::UnbindRequest));
    // The connection itself still waits for the server.
    let ended = tokio::time::timeout(Duration::from_millis(50), client.closed()).await;
    assert!(ended.is_err());
    drop(server);
    soon(client.closed()).await;
}

/// The connection goes on when one of its requests is abandoned: whoever reads that one must not take it for closed.
#[tokio::test]
async fn abandoned_while_it_is_read() {
    let (client, mut server) = connect().await;
    let mut search = client.search(everything(), Vec::new()).await.unwrap();
    let id = search.message_id().unwrap();
    let reading = tokio::spawn(async move { search.next().await });
    server.recv().await;
    client.abandon(id).unwrap();
    let error = soon(reading).await.unwrap().unwrap_err();
    assert!(!matches!(error, Error::Closed(_)), "{error}");
    assert!(error.to_string().contains("abandoned"), "{error}");
}

/// A connection that gives nothing to read until a write failed.
struct Held {
    inner: DuplexStream,
    is_broken: Arc<AtomicBool>,
    failed: Pin<Box<dyn Future<Output = ()> + Send>>,
    has_failed: bool,
    fail: Arc<Notify>,
}

impl AsyncRead for Held {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.has_failed {
            core::task::ready!(self.failed.as_mut().poll(cx));
            self.has_failed = true;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Held {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.is_broken.load(Ordering::Relaxed) {
            let fail = Arc::clone(&self.fail);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                fail.notify_one();
            });
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The server answers a request, says why it leaves, and closes; the next request finds the connection closed before any
/// of that is read.
#[tokio::test]
async fn what_came_before_a_failed_write() {
    let (inner, server) = tokio::io::duplex(64 * 1024);
    let mut server = Server::new(server);
    let (is_broken, fail) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
    let failed = Arc::clone(&fail);
    let stream = Held {
        inner,
        is_broken: Arc::clone(&is_broken),
        failed: Box::pin(async move { failed.notified().await }),
        has_failed: false,
        fail,
    };
    let client = Client::connect_with_stream(stream, &config()).await.unwrap();
    let asker = client.clone();
    let first = tokio::spawn(async move { asker.who_am_i().await });
    let id = server.recv().await.message_id;
    server.send(id, me()).await;
    let notice = ExtendedResponse {
        result: LdapResult::new(ResultCode::UNAVAILABLE, "shutting down"),
        response_name: Some(NOTICE_OF_DISCONNECTION_OID.to_owned()),
        response_value: None,
    };
    server.send(0, ProtocolOp::ExtendedResponse(notice)).await;
    drop(server);
    is_broken.store(true, Ordering::Relaxed);
    let second = soon(client.who_am_i()).await;
    assert_eq!(soon(first).await.unwrap().unwrap(), "u:me");
    assert!(is_closed(&second, "shutting down"), "{second:?}");
}

/// A proxy that is stopped leaves no connection behind, not even one with a search that may stay quiet for hours.
#[tokio::test]
async fn a_stopped_proxy_closes_the_connection_to_the_server() {
    let (client, proxy_client) = tokio::io::duplex(64 * 1024);
    let (proxy_server, server) = tokio::io::duplex(64 * 1024);
    let proxy = tokio::spawn(async move {
        terminate_streams(
            proxy_client,
            proxy_server,
            &ProxyConfig::new(config()),
            |_: &BindRequest| Ok(()),
            |_: Direction, _: &LdapMessage| Verdict::Forward,
        )
        .await
    });
    let client = soon(Client::connect_with_stream(client, &config().with_auth(admin())))
        .await
        .unwrap();
    let watch = Control::from_value(&Notification, true).unwrap();
    let _search = client.search(everything(), vec![watch]).await.unwrap();
    let mut server = Server::new(server);
    assert!(matches!(server.recv().await.protocol_op, ProtocolOp::SearchRequest(_)));
    proxy.abort();
    while server.next().await.is_some() {}
}

fn entry() -> ProtocolOp {
    ProtocolOp::SearchResultEntry(SearchResultEntry {
        object_name: String::from("CN=a"),
        attributes: Vec::new(),
    })
}

/// An entry whose name is not UTF-8.
fn unreadable(id: u32) -> Vec<u8> {
    let entry = ProtocolOp::SearchResultEntry(SearchResultEntry {
        object_name: String::from("CN=~"),
        attributes: Vec::new(),
    });
    let mut bytes = encode_vec(&LdapMessage::new(id, entry)).unwrap();
    let at = bytes.iter().position(|&b| b == b'~').unwrap();
    bytes[at] = 0xff;
    bytes
}

/// A response that cannot be read fails its request, which the server is told to stop; the others go on.
#[tokio::test]
async fn an_unreadable_response_fails_its_request_only() {
    let (client, mut server) = connect().await;
    let mut search = client.search(everything(), Vec::new()).await.unwrap();
    let id = server.recv().await.message_id;
    let asker = client.clone();
    let asking = tokio::spawn(async move { asker.who_am_i().await });
    let asked = server.recv().await.message_id;
    server.send(id, entry()).await;
    server.stream.write_all(&unreadable(id)).await.unwrap();
    server.send(asked, me()).await;
    assert_eq!(soon(asking).await.unwrap().unwrap(), "u:me");
    assert!(soon(search.next()).await.unwrap().is_some());
    let failed = soon(search.next()).await;
    assert!(matches!(failed, Err(Error::Decode(_))), "{failed:?}");
    let abandon = ProtocolOp::AbandonRequest(AbandonRequest { message_id: id });
    assert_eq!(server.recv().await.protocol_op, abandon);

    // One for a request given up already.
    server.stream.write_all(&unreadable(id)).await.unwrap();
    let (asked, ()) = tokio::join!(soon(client.who_am_i()), async {
        let id = server.recv().await.message_id;
        server.send(id, me()).await;
    });
    assert_eq!(asked.unwrap(), "u:me");
}

/// A request that cannot be sent fails alone, also when it waited for the end of a bind.
#[tokio::test]
async fn a_request_that_cannot_be_sent_fails_alone() {
    for is_held in [false, true] {
        let (client, mut server) = connect().await;
        let asker = client.clone();
        let asking = tokio::spawn(async move { asker.who_am_i().await });
        let asked = server.recv().await.message_id;
        let binder = client.clone();
        let binding = is_held.then(|| tokio::spawn(async move { binder.rebind(admin()).await }));
        let bind = if is_held { server.recv().await.message_id } else { 0 };
        // Too deep to be encoded.
        let deep = (0..200).fold(Filter::present("cn"), |filter, _| Filter::Not(Box::new(filter)));
        let request = SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, deep);
        let mut search = client.search(request, Vec::new()).await.unwrap();
        if let Some(binding) = binding {
            server.answer_bind(bind, ResultCode::SUCCESS).await;
            soon(binding).await.unwrap().unwrap();
        }
        let sent = soon(search.next()).await;
        assert!(matches!(sent, Err(Error::Encode(_))), "{sent:?}");
        server.send(asked, me()).await;
        assert_eq!(soon(asking).await.unwrap().unwrap(), "u:me");
    }
}
