//! A relay between two streams the caller connected, as a gateway would feed it: the async client on one end of an
//! in-memory pipe, `ironldap_tokio::proxy::relay_streams` between the pipe's other end and a TCP connection to the
//! test server, with a filter that refuses deletes.

mod common;

use std::sync::Arc;

use common::Compat;
use common::server::{ADMIN, BASE, PASSWORD, USERS, directory};
use ironldap_async::Client;
use ironldap_async::connector::{Direction, Verdict};
use ironldap_async::pdu::{Filter, LdapMessage, LdapResult, ProtocolOp, ResultCode, SearchRequest, SearchScope};
use ironldap_server::{Server, ServerConfig};
use ironldap_tokio::ClientConfig;
use ironldap_tokio::proxy::{ProxyConfig, relay_streams};

#[tokio::test]
async fn relay_between_given_streams() {
    let server = Server::new(directory(), ServerConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { server.listen(listener).await });

    let (client_end, proxy_end) = tokio::io::duplex(4096);
    let upstream = tokio::net::TcpStream::connect(address).await.unwrap();
    let config = Arc::new(ProxyConfig::new(
        ClientConfig::new("127.0.0.1").with_port(address.port()),
    ));
    let filter = |direction: Direction, message: &LdapMessage| match (direction, &message.protocol_op) {
        (Direction::ClientToServer, ProtocolOp::DelRequest(_)) => Verdict::Deny(LdapResult::new(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            "no deletes through this proxy",
        )),
        _ => Verdict::Forward,
    };
    let relay = tokio::spawn(async move { relay_streams(proxy_end, upstream, &config, filter).await });

    let mut client = Client::new(Compat(client_end));
    client.simple_bind(ADMIN, PASSWORD).await.unwrap();
    let users = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
    assert_eq!(
        client.search_paged(users, Vec::new(), 4).await.unwrap().entries.len(),
        USERS
    );
    let error = client
        .delete(&format!("CN=User0,CN=Users,{BASE}"), Vec::new())
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS));
    client.unbind().await.unwrap();
    relay.await.unwrap().unwrap();
}
