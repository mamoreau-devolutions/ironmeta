//! The client against a scripted server over an in-memory stream: what a well-behaved server does not show.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use std::time::Duration;

use common::Compat;
use ironldap_async::connector::ConnectorError;
use ironldap_async::pdu::ad::DirSyncFlags;
use ironldap_async::pdu::controls::PagedResults;
use ironldap_async::pdu::{
    AbandonRequest, BindResponse, Control, ExtendedRequest, Filter, LdapMessage, LdapResult, PartialAttribute,
    ProtocolOp, SearchRequest, SearchResultEntry, SearchScope, decode_exact, encode_vec, message_len,
};
use ironldap_async::{Client, Error, ResultLimits};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

async fn recv(stream: &mut DuplexStream) -> LdapMessage {
    let mut buf = Vec::new();
    loop {
        if let Ok(len) = message_len(&buf)
            && buf.len() >= len
        {
            return decode_exact(&buf).unwrap();
        }
        let byte = tokio::time::timeout(Duration::from_secs(20), stream.read_u8()).await;
        buf.push(byte.expect("nothing came").unwrap());
    }
}

async fn send(stream: &mut DuplexStream, id: u32, op: ProtocolOp) {
    let bytes = encode_vec(&LdapMessage::new(id, op)).unwrap();
    stream.write_all(&bytes).await.unwrap();
}

fn search_request() -> SearchRequest {
    SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"))
}

/// A bind given up before the server's answer closes the connection: nobody knows which identity, and which
/// security layer, it has.
#[tokio::test]
async fn bind_given_up() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    let bind = client.simple_bind("cn=admin", "secret");
    assert!(tokio::time::timeout(Duration::from_millis(50), bind).await.is_err());
    let id = recv(&mut server).await.message_id;
    let response = BindResponse {
        result: LdapResult::success(),
        server_sasl_creds: None,
    };
    send(&mut server, id, ProtocolOp::BindResponse(response)).await;
    let next = tokio::time::timeout(Duration::from_secs(5), client.who_am_i()).await;
    assert!(matches!(next, Ok(Err(Error::Closed(_)))), "{next:?}");
}

/// Requests without a response, or that change the connection, are refused instead of awaited forever.
#[tokio::test]
async fn requests_that_change_the_connection_are_refused() {
    let (client_side, _server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    for op in [
        ProtocolOp::UnbindRequest,
        ProtocolOp::AbandonRequest(AbandonRequest { message_id: 1 }),
        ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()),
        ProtocolOp::SearchResultDone(LdapResult::success()),
    ] {
        let refused = tokio::time::timeout(Duration::from_secs(5), client.request(op, Vec::new())).await;
        assert!(matches!(refused, Ok(Err(Error::Protocol(_)))), "{refused:?}");
    }
    let start_tls = client.extended(ExtendedRequest::start_tls(), Vec::new());
    let refused = tokio::time::timeout(Duration::from_secs(5), start_tls).await;
    assert!(matches!(refused, Ok(Err(Error::Protocol(_)))), "{refused:?}");
}

/// A search dropped while it is still being sent is abandoned: nobody has its message ID.
#[tokio::test]
async fn start_search_given_up() {
    let (client_side, mut server) = tokio::io::duplex(16);
    let mut client = Client::new(Compat(client_side));
    let start = client.start_search(search_request(), Vec::new());
    assert!(tokio::time::timeout(Duration::from_millis(50), start).await.is_err());
    let serve = async {
        let id = recv(&mut server).await.message_id;
        assert_eq!(
            recv(&mut server).await.protocol_op,
            ProtocolOp::AbandonRequest(AbandonRequest { message_id: id })
        );
    };
    tokio::select! {
        response = client.who_am_i() => panic!("{response:?}"),
        () = serve => {}
    }
}

/// A page size of 0 asks for no entry: the search would succeed and find nothing.
#[tokio::test]
async fn page_size_zero_is_refused() {
    let (client_side, _server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    let result = client.search_paged(search_request(), Vec::new(), 0);
    let result = tokio::time::timeout(Duration::from_secs(5), result).await;
    assert!(
        matches!(result, Ok(Err(Error::Connector(ConnectorError::Config(_))))),
        "{result:?}"
    );
}

/// Once there is a next page, one without the control is not the last: the rest is missing.
#[tokio::test]
async fn page_without_its_control() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    let serve = async {
        let id = recv(&mut server).await.message_id;
        let more = PagedResults {
            size: 0,
            cookie: vec![1],
        };
        let first = LdapMessage::new(id, ProtocolOp::SearchResultDone(LdapResult::success()))
            .with_controls(vec![Control::from_value(&more, false).unwrap()]);
        server.write_all(&encode_vec(&first).unwrap()).await.unwrap();
        let id = recv(&mut server).await.message_id;
        send(&mut server, id, ProtocolOp::SearchResultDone(LdapResult::success())).await;
    };
    let (result, ()) = tokio::join!(client.search_paged(search_request(), Vec::new(), 2), serve);
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
}

/// Values that do not go on where the last ones ended would be missing or there twice.
#[tokio::test]
async fn ranges_that_do_not_follow() {
    for second in ["member;range=0-*", "member;range=5-*"] {
        let (client_side, mut server) = tokio::io::duplex(64 * 1024);
        let mut client = Client::new(Compat(client_side));
        let serve = async {
            for returned in ["member;range=0-1", second] {
                let id = recv(&mut server).await.message_id;
                let entry = SearchResultEntry {
                    object_name: String::from("CN=g,DC=example,DC=com"),
                    attributes: vec![PartialAttribute::new(returned, ["CN=a", "CN=b"])],
                };
                send(&mut server, id, ProtocolOp::SearchResultEntry(entry)).await;
                send(&mut server, id, ProtocolOp::SearchResultDone(LdapResult::success())).await;
            }
        };
        let (values, ()) = tokio::join!(client.read_all_values("CN=g,DC=example,DC=com", "member", None), serve);
        assert!(matches!(values, Err(Error::Protocol(_))), "{values:?}");
    }
}

/// A range that ends at the largest number has nothing after it.
#[tokio::test]
async fn the_last_range_of_all() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    let serve = async {
        let id = recv(&mut server).await.message_id;
        let entry = SearchResultEntry {
            object_name: String::from("CN=g,DC=example,DC=com"),
            attributes: vec![PartialAttribute::new("member;range=0-4294967295", ["CN=a"])],
        };
        send(&mut server, id, ProtocolOp::SearchResultEntry(entry)).await;
        send(&mut server, id, ProtocolOp::SearchResultDone(LdapResult::success())).await;
    };
    let reading = client.read_all_values("CN=g,DC=example,DC=com", "member", None);
    let (values, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(5), reading), serve);
    assert_eq!(values.expect("it asks for more").unwrap().len(), 1);
}

/// A server whose rootDSE has no end.
#[tokio::test]
async fn endless_root_dse() {
    let (client_side, mut server) = tokio::io::duplex(1024);
    let mut client = Client::new(Compat(client_side));
    let serve = async {
        let id = recv(&mut server).await.message_id;
        let entry = SearchResultEntry {
            object_name: String::new(),
            attributes: vec![PartialAttribute::new("dnsHostName", ["dc.example.com"])],
        };
        let bytes = encode_vec(&LdapMessage::new(id, ProtocolOp::SearchResultEntry(entry))).unwrap();
        while server.write_all(&bytes).await.is_ok() {}
    };
    let read = async {
        tokio::select! {
            read = client.root_dse() => read,
            () = serve => panic!("the client closed the connection"),
        }
    };
    let read = tokio::time::timeout(Duration::from_secs(20), read).await;
    assert!(matches!(read, Ok(Err(Error::Protocol(_)))), "{read:?}");
}

/// Every call that gathers results, against a server that sends more than the limit and never an end.
#[tokio::test]
async fn limits_on_gathered_results() {
    for limits in [
        ResultLimits {
            max_results: Some(3),
            max_bytes: None,
        },
        ResultLimits {
            max_results: None,
            max_bytes: Some(200),
        },
    ] {
        let (client_side, mut server) = tokio::io::duplex(64 * 1024);
        let mut client = Client::new(Compat(client_side));
        client.set_result_limits(limits);
        for call in 0..5 {
            let calling = async {
                let result = match call {
                    0 => client.search(search_request(), Vec::new()).await.map(drop),
                    1 => client.search_paged(search_request(), Vec::new(), 2).await.map(drop),
                    2 => {
                        let dirsync = client.dirsync(search_request(), DirSyncFlags::empty(), Vec::new());
                        dirsync.await.map(drop)
                    }
                    3 => client.read_all_values("CN=g", "member", None).await.map(drop),
                    _ => {
                        let request = ProtocolOp::SearchRequest(search_request());
                        client.request(request, Vec::new()).await.map(drop)
                    }
                };
                // The abandon request leaves with what the next request writes.
                let next = client.start_search(search_request(), Vec::new()).await.unwrap();
                client.abandon(next).await.unwrap();
                result
            };
            let serving = async {
                let id = recv(&mut server).await.message_id;
                for _ in 0..7 {
                    let entry = SearchResultEntry {
                        object_name: String::from("CN=x,DC=example,DC=com"),
                        attributes: vec![PartialAttribute::new("cn", ["x"])],
                    };
                    send(&mut server, id, ProtocolOp::SearchResultEntry(entry)).await;
                }
                let abandon = recv(&mut server).await.protocol_op;
                assert!(
                    matches!(&abandon, ProtocolOp::AbandonRequest(request) if request.message_id == id),
                    "call {call}: {abandon:?}"
                );
                for _ in 0..2 {
                    recv(&mut server).await;
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(calling, serving) })
                .await
                .unwrap_or_else(|_| panic!("call {call} goes on"));
            assert!(
                matches!(result, Err(Error::LimitExceeded(_))),
                "call {call}: {result:?}"
            );
        }
    }
}

/// The limits are for all the pages together, also when every page is empty.
#[tokio::test]
async fn limits_on_pages_without_end() {
    let (client_side, mut server) = tokio::io::duplex(64 * 1024);
    let mut client = Client::new(Compat(client_side));
    client.set_result_limits(ResultLimits {
        max_results: None,
        max_bytes: Some(1000),
    });
    let serving = async {
        for page in 0u32..1000 {
            let id = recv(&mut server).await.message_id;
            let more = PagedResults {
                size: 0,
                cookie: page.to_be_bytes().to_vec(),
            };
            let message = LdapMessage::new(id, ProtocolOp::SearchResultDone(LdapResult::success()))
                .with_controls(vec![Control::from_value(&more, false).unwrap()]);
            server.write_all(&encode_vec(&message).unwrap()).await.unwrap();
        }
    };
    let searching = async {
        tokio::select! {
            result = client.search_paged(search_request(), Vec::new(), 2) => result,
            () = serving => panic!("the client keeps asking"),
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(20), searching).await;
    assert!(matches!(result, Ok(Err(Error::LimitExceeded(_)))), "{result:?}");
}
