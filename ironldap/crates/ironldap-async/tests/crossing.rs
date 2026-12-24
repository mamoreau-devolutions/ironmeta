//! What happens at the same time on a connection: requests given up while others wait, a bind and other requests, a
//! failed write.

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

mod common;

use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use common::Compat;
use ironldap_async::connector::{Bind, Credentials, KdcClient, SaslOptions, SspiPackage};
use ironldap_async::pdu::extended::NOTICE_OF_DISCONNECTION_OID;
use ironldap_async::pdu::{
    AbandonRequest, BindResponse, ExtendedResponse, Filter, LdapMessage, LdapResult, ProtocolOp, ResultCode,
    SearchRequest, SearchResultEntry, SearchScope, decode_exact, encode_vec, message_len,
};
use ironldap_async::{Client, Error, NoNetwork};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::task::LocalSet;

async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("nothing came")
}

async fn recv(stream: &mut DuplexStream) -> LdapMessage {
    let mut buf = Vec::new();
    loop {
        if let Ok(len) = message_len(&buf)
            && buf.len() >= len
        {
            return decode_exact(&buf).unwrap();
        }
        buf.push(soon(stream.read_u8()).await.unwrap());
    }
}

async fn send(stream: &mut DuplexStream, id: u32, op: ProtocolOp) {
    let bytes = encode_vec(&LdapMessage::new(id, op)).unwrap();
    stream.write_all(&bytes).await.unwrap();
}

fn search_request() -> SearchRequest {
    SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"))
}

fn bound(code: ResultCode) -> ProtocolOp {
    ProtocolOp::BindResponse(BindResponse {
        result: LdapResult::new(code, ""),
        server_sasl_creds: None,
    })
}

fn me() -> ProtocolOp {
    ProtocolOp::ExtendedResponse(ExtendedResponse {
        result: LdapResult::success(),
        response_name: None,
        response_value: Some(b"u:me".to_vec()),
    })
}

/// A handle that stops waiting for the next response of its search, which goes on, hands the transport over: the
/// others would never learn of what comes.
#[tokio::test]
async fn a_wait_given_up_hands_the_transport_over() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut watcher = Client::new(Compat(client_side));
    let mut client = watcher.new_handle();
    LocalSet::new()
        .run_until(async move {
            let id = watcher.start_search(search_request(), Vec::new()).await.unwrap();
            recv(&mut server).await;
            let asking = tokio::task::spawn_local(async move { client.who_am_i().await });
            let request = recv(&mut server).await.message_id;

            // The last to look at the transport, on a task that ends with it.
            tokio::task::spawn_local(async move {
                let wait = watcher.next_response(id);
                assert!(tokio::time::timeout(Duration::from_millis(50), wait).await.is_err());
                watcher
            })
            .await
            .unwrap();
            send(&mut server, request, me()).await;
            assert_eq!(soon(asking).await.unwrap().unwrap(), "u:me");
        })
        .await;
}

/// As above, for a request that is given up while it writes what others queued.
#[tokio::test]
async fn a_write_given_up_hands_the_transport_over() {
    let (client_side, mut server) = tokio::io::duplex(16);
    let mut client = Client::new(Compat(client_side));
    let mut other = client.new_handle();
    LocalSet::new()
        .run_until(async move {
            let asking = tokio::task::spawn_local(async move { client.who_am_i().await });
            tokio::time::sleep(Duration::from_millis(20)).await;
            tokio::task::spawn_local(async move {
                let abandon = other.abandon(100);
                assert!(tokio::time::timeout(Duration::from_millis(50), abandon).await.is_err());
                other
            })
            .await
            .unwrap();
            let request = recv(&mut server).await.message_id;
            assert_eq!(
                recv(&mut server).await.protocol_op,
                ProtocolOp::AbandonRequest(AbandonRequest { message_id: 100 })
            );
            send(&mut server, request, me()).await;
            assert_eq!(soon(asking).await.unwrap().unwrap(), "u:me");
        })
        .await;
}

/// What is sent during a bind waits for its end: the server takes everything after a bind with a security layer for
/// encrypted.
#[tokio::test]
async fn requests_wait_for_the_end_of_a_bind() {
    for code in [ResultCode::SUCCESS, ResultCode::INVALID_CREDENTIALS] {
        let (client_side, mut server) = tokio::io::duplex(64 * 1024);
        let mut client = Client::new(Compat(client_side));
        let (mut searcher, mut asker) = (client.new_handle(), client.new_handle());
        LocalSet::new()
            .run_until(async move {
                let search = searcher.start_search(search_request(), Vec::new()).await.unwrap();
                recv(&mut server).await;
                let binding = tokio::task::spawn_local(async move { client.simple_bind("cn=admin", "secret").await });
                let bind = recv(&mut server).await;
                assert!(matches!(bind.protocol_op, ProtocolOp::BindRequest(_)));

                // A request given up, another, and one given up before it leaves.
                searcher.abandon(search).await.unwrap();
                let asking = tokio::task::spawn_local(async move { asker.who_am_i().await });
                tokio::time::sleep(Duration::from_millis(20)).await;
                let given_up = searcher.search(search_request(), Vec::new());
                assert!(tokio::time::timeout(Duration::from_millis(20), given_up).await.is_err());
                let early = tokio::time::timeout(Duration::from_millis(100), server.read_u8()).await;
                assert!(early.is_err(), "a request during a bind");

                send(&mut server, bind.message_id, bound(code)).await;
                assert_eq!(soon(binding).await.unwrap().is_ok(), code == ResultCode::SUCCESS);
                assert_eq!(
                    recv(&mut server).await.protocol_op,
                    ProtocolOp::AbandonRequest(AbandonRequest { message_id: search })
                );
                let request = recv(&mut server).await;
                assert!(matches!(request.protocol_op, ProtocolOp::ExtendedRequest(_)));
                send(&mut server, request.message_id, me()).await;
                assert_eq!(soon(asking).await.unwrap().unwrap(), "u:me");
            })
            .await;
    }
}

/// A bind that the server accepts and the client does not: the server did not prove who it is, and nobody knows which
/// identity the connection has.
#[tokio::test]
async fn a_bind_refused_by_the_client() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    let credentials = Credentials::new("EXAMPLE\\admin", "secret").with_package(SspiPackage::Ntlm);
    let bind = Bind::sasl(&credentials, "localhost", &SaslOptions::default(), Arc::new(KdcClient)).unwrap();
    let (result, ()) = tokio::join!(client.bind(bind, &NoNetwork), async {
        let id = recv(&mut server).await.message_id;
        send(&mut server, id, bound(ResultCode::SUCCESS)).await;
    });
    assert!(result.is_err());
    let next = tokio::time::timeout(Duration::from_secs(5), client.who_am_i()).await;
    assert!(matches!(next, Ok(Err(Error::Closed(_)))), "{next:?}");
}

/// A connection whose writes fail from some time on.
struct Broken {
    inner: Compat<DuplexStream>,
    is_broken: Rc<Cell<bool>>,
}

impl futures_util::io::AsyncRead for Broken {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl futures_util::io::AsyncWrite for Broken {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.is_broken.get() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

/// The server says why it leaves, and closes; the next request finds the connection closed before that is read.
#[tokio::test]
async fn what_came_before_a_failed_write() {
    for has_notice in [true, false] {
        let (client_side, mut server) = tokio::io::duplex(64 * 1024);
        let is_broken = Rc::new(Cell::new(true));
        let mut client = Client::new(Broken {
            inner: Compat(client_side),
            is_broken,
        });
        if has_notice {
            let notice = ExtendedResponse {
                result: LdapResult::new(ResultCode::UNAVAILABLE, "shutting down"),
                response_name: Some(NOTICE_OF_DISCONNECTION_OID.to_owned()),
                response_value: None,
            };
            send(&mut server, 0, ProtocolOp::ExtendedResponse(notice)).await;
        }
        let error = soon(client.who_am_i()).await.unwrap_err();
        assert_eq!(error.to_string().contains("shutting down"), has_notice, "{error}");
        assert!(matches!(soon(client.who_am_i()).await, Err(Error::Closed(_))));
    }
}

/// A response that cannot be read fails its request, which the server is told to stop; the others go on.
#[tokio::test]
async fn an_unreadable_response_fails_its_request_only() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    let mut searcher = client.new_handle();
    let search = searcher.start_search(search_request(), Vec::new()).await.unwrap();
    let id = recv(&mut server).await.message_id;
    let entry = ProtocolOp::SearchResultEntry(SearchResultEntry {
        object_name: String::from("CN=~"),
        attributes: Vec::new(),
    });
    let mut unreadable = encode_vec(&LdapMessage::new(id, entry.clone())).unwrap();
    let at = unreadable.iter().position(|&b| b == b'~').unwrap();
    unreadable[at] = 0xff;
    let answer = async {
        let asked = recv(&mut server).await.message_id;
        send(&mut server, id, entry).await;
        server.write_all(&unreadable).await.unwrap();
        send(&mut server, asked, me()).await;
    };
    let (asked, ()) = tokio::join!(soon(client.who_am_i()), answer);
    assert_eq!(asked.unwrap(), "u:me");
    soon(searcher.next_response(search)).await.unwrap();
    let failed = soon(searcher.next_response(search)).await;
    assert!(matches!(failed, Err(Error::Decode(_))), "{failed:?}");

    // The abandon request leaves with the next one. Another response to the request given up changes nothing.
    server.write_all(&unreadable).await.unwrap();
    let answer = async {
        let abandon = ProtocolOp::AbandonRequest(AbandonRequest { message_id: id });
        assert_eq!(recv(&mut server).await.protocol_op, abandon);
        let asked = recv(&mut server).await.message_id;
        send(&mut server, asked, me()).await;
    };
    let (asked, ()) = tokio::join!(soon(client.who_am_i()), answer);
    assert_eq!(asked.unwrap(), "u:me");
}
