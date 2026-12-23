//! The client against a scripted server over an in-memory stream: what a well-behaved server does not show.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use std::time::Duration;

use common::Compat;
use ironldap_async::connector::ConnectorError;
use ironldap_async::pdu::{
    AbandonRequest, BindResponse, ExtendedRequest, Filter, LdapMessage, LdapResult, PartialAttribute, ProtocolOp,
    SearchRequest, SearchResultEntry, SearchScope, decode_exact, encode_vec, message_len,
};
use ironldap_async::{Client, Error};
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
    use ironldap_async::pdu::Control;
    use ironldap_async::pdu::controls::PagedResults;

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
