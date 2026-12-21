//! The async client over a WebSocket, through an in-process stand-in for Devolutions Gateway's `/jet/fwd/tcp`
//! route, against `ironldap-server`: what the browser does, natively.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{WsClient, start_gateway};
use ironldap_async::connector::{Bind, Credentials, KdcClient, SaslOptions, SecurityLayer, SspiPackage};
use ironldap_async::pdu::{
    AddRequest, AttributeValueAssertion, Change, CompareRequest, Filter, ModifyOperation, ModifyRequest,
    PartialAttribute, ResultCode, SearchRequest, SearchScope,
};
use ironldap_async::{Client, NoNetwork};
use ironldap_server::{Directory, Server, ServerConfig};

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,CN=Users,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
const USERS: usize = 9;

fn directory() -> Directory {
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(format!("CN=Users,{BASE}"), [("objectClass", vec!["container"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec!["user"]),
                ("cn", vec!["Admin"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    for i in 0..USERS {
        directory = directory.with_entry(
            format!("CN=User{i},CN=Users,{BASE}"),
            [
                ("objectClass", vec!["user".to_owned()]),
                ("cn", vec![format!("User{i}")]),
            ],
        );
    }
    directory
}

/// The test server behind the gateway stand-in, which cuts what it sends into 7-byte messages.
async fn start() -> (std::net::SocketAddr, Arc<common::GatewayStats>) {
    let server = Server::new(directory(), ServerConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move { server.listen(listener).await });
    start_gateway(target, 7).await
}

async fn connect(gateway: std::net::SocketAddr) -> Client<WsClient> {
    Client::new(
        WsClient::connect(gateway, "/jet/fwd/tcp/0d5e4f0a?token=t")
            .await
            .unwrap(),
    )
}

fn ntlm(password: &str, sicily: bool) -> Bind {
    let credentials = Credentials::new("EXAMPLE\\admin", password).with_package(SspiPackage::Ntlm);
    let options = SaslOptions {
        security_layer: SecurityLayer::Seal,
        ..SaslOptions::default()
    };
    if sicily {
        Bind::sicily(&credentials, "dc.example.com", &options, Arc::new(KdcClient)).unwrap()
    } else {
        Bind::sasl(&credentials, "dc.example.com", &options, Arc::new(KdcClient)).unwrap()
    }
}

/// `GSS-SPNEGO` and Sicily NTLM binds with sealing, then a paged search, a modify, a compare, an add and a delete,
/// all sealed, through the WebSocket.
#[tokio::test]
async fn sealed_session_through_the_gateway() {
    let (gateway, stats) = start().await;
    for sicily in [false, true] {
        let mut client = connect(gateway).await;
        client.bind(ntlm(PASSWORD, sicily), &NoNetwork).await.unwrap();
        assert!(client.has_sasl_layer());
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));

        let users = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap())
            .with_attributes(["cn"]);
        let paged = client.search_paged(users.clone(), Vec::new(), 2).await.unwrap();
        assert_eq!(paged.entries.len(), USERS);
        assert_eq!(paged.result.result_code, ResultCode::SUCCESS);

        let description = if sicily { "sicily" } else { "spnego" };
        let modify = ModifyRequest {
            object: ADMIN.to_owned(),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("description", [description]),
            )],
        };
        client.modify(modify, Vec::new()).await.unwrap();
        let compare = |value: &str| CompareRequest {
            entry: ADMIN.to_owned(),
            ava: AttributeValueAssertion::new("description", value),
        };
        assert!(client.compare(compare(description), Vec::new()).await.unwrap());
        assert!(!client.compare(compare("other"), Vec::new()).await.unwrap());

        let dn = format!("CN=Temp{description},CN=Users,{BASE}");
        let add = AddRequest {
            entry: dn.clone(),
            attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
        };
        client.add(add, Vec::new()).await.unwrap();
        client.delete(&dn, Vec::new()).await.unwrap();
        let error = client.delete(&dn, Vec::new()).await.unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT));

        let root = client.root_dse().await.unwrap();
        assert_eq!(root.default_naming_context.as_deref(), Some(BASE));
        client.unbind().await.unwrap();
    }
    assert_eq!(stats.sessions.load(Ordering::SeqCst), 2);
    assert!(stats.messages_in.load(Ordering::SeqCst) > 20);
}

/// A wrong password is refused with `invalidCredentials`; a simple bind works without a security layer.
#[tokio::test]
async fn refused_and_simple_binds() {
    let (gateway, _) = start().await;
    let mut client = connect(gateway).await;
    let error = client.bind(ntlm("wrong", false), &NoNetwork).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");

    let mut client = connect(gateway).await;
    client.simple_bind(ADMIN, PASSWORD).await.unwrap();
    assert!(!client.has_sasl_layer());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    client.unbind().await.unwrap();
}

/// The stand-in refuses an upgrade without a token, as the gateway does.
#[tokio::test]
async fn gateway_needs_a_token() {
    let (gateway, stats) = start().await;
    assert!(WsClient::connect(gateway, "/jet/fwd/tcp/0d5e4f0a").await.is_err());
    assert_eq!(stats.sessions.load(Ordering::SeqCst), 0);
}
