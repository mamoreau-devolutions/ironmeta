//! The Active Directory helpers of the async client against the test server: DirSync, ranged retrieval, password
//! change and reset over a sealed NTLM bind, dynamic objects and fast concurrent bind.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::Arc;

use common::Compat;
use common::server::{ADMIN, BASE, PASSWORD, USERS, directory};
use ironldap_async::connector::{Bind, Credentials, KdcClient, SaslOptions, SspiPackage};
use ironldap_async::pdu::ad::DirSyncFlags;
use ironldap_async::pdu::{
    AddRequest, Change, Filter, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode, SearchRequest,
    SearchScope,
};
use ironldap_async::{Client, NoNetwork};
use ironldap_server::{Server, ServerConfig};
use tokio::net::TcpStream;

async fn start(config: ServerConfig) -> std::net::SocketAddr {
    let server = Server::new(directory(), config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { server.listen(listener).await });
    address
}

async fn simple(address: std::net::SocketAddr) -> Client<Compat<TcpStream>> {
    let mut client = Client::new(Compat(TcpStream::connect(address).await.unwrap()));
    client.simple_bind(ADMIN, PASSWORD).await.unwrap();
    client
}

async fn sealed(address: std::net::SocketAddr, password: &str) -> ironldap_async::Result<Client<Compat<TcpStream>>> {
    let mut client = Client::new(Compat(TcpStream::connect(address).await.unwrap()));
    let credentials = Credentials::new("EXAMPLE\\admin", password).with_package(SspiPackage::Ntlm);
    let bind = Bind::sasl(&credentials, "localhost", &SaslOptions::default(), Arc::new(KdcClient)).unwrap();
    client.bind(bind, &NoNetwork).await?;
    assert!(client.has_sasl_layer());
    Ok(client)
}

#[tokio::test]
async fn dirsync_and_ranged_values() {
    let address = start(ServerConfig {
        max_value_range: 3,
        ..ServerConfig::default()
    })
    .await;
    let mut client = simple(address).await;

    let request = || SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap());
    let (entries, cookie) = client
        .dirsync(request(), DirSyncFlags::empty(), Vec::new())
        .await
        .unwrap();
    assert_eq!(entries.len(), USERS);
    let (entries, cookie) = client.dirsync(request(), DirSyncFlags::empty(), cookie).await.unwrap();
    assert!(entries.is_empty());
    let changed = format!("CN=User4,CN=Users,{BASE}");
    let modify = ModifyRequest {
        object: changed.clone(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["changed"]),
        )],
    };
    client.modify(modify, Vec::new()).await.unwrap();
    let (entries, _) = client.dirsync(request(), DirSyncFlags::empty(), cookie).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].object_name.eq_ignore_ascii_case(&changed));

    // A group larger than the server's MaxValRange (3).
    let group = format!("CN=Everyone,{BASE}");
    let members: Vec<String> = (0..USERS).map(|i| format!("CN=User{i},CN=Users,{BASE}")).collect();
    let add = AddRequest {
        entry: group.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["group"]),
            PartialAttribute::new("member", members.iter().map(String::as_str)),
        ],
    };
    client.add(add, Vec::new()).await.unwrap();
    for page in [None, Some(2), Some(100)] {
        let values = client.read_all_values(&group, "member", page).await.unwrap();
        assert_eq!(values.len(), USERS, "{page:?}");
    }
    client.unbind().await.unwrap();
}

#[tokio::test]
async fn passwords_dynamic_objects_and_fast_bind() {
    let address = start(ServerConfig::default()).await;

    // Passwords need an encrypted connection.
    let mut plain = simple(address).await;
    let error = plain.reset_password(ADMIN, "N3w-p@ss", Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM));

    let mut client = sealed(address, PASSWORD).await.unwrap();
    let error = client.change_password(ADMIN, "wrong", "N3w-p@ss").await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::CONSTRAINT_VIOLATION));
    client.change_password(ADMIN, PASSWORD, "N3w-p@ss").await.unwrap();
    assert!(sealed(address, PASSWORD).await.is_err());
    let mut client = sealed(address, "N3w-p@ss").await.unwrap();
    client.reset_password(ADMIN, PASSWORD, Vec::new()).await.unwrap();
    client.unbind().await.unwrap();

    // A dynamic object's time to live; the server raises it to its minimum.
    let dn = format!("CN=Session,CN=Users,{BASE}");
    let add = AddRequest {
        entry: dn.clone(),
        attributes: vec![
            PartialAttribute::new("objectClass", ["contact", "dynamicObject"]),
            PartialAttribute::new("entryTTL", ["1000"]),
        ],
    };
    plain.add(add, Vec::new()).await.unwrap();
    assert_eq!(plain.ttl_refresh(&dn, 2000).await.unwrap(), 2000);
    assert_eq!(plain.ttl_refresh(&dn, 10).await.unwrap(), 900);

    // A batch: the second add fails, and the first one is undone.
    let contact = |name: &str| {
        let add = AddRequest {
            entry: format!("CN={name},{BASE}"),
            attributes: vec![PartialAttribute::new("objectClass", ["contact"])],
        };
        (ironldap_pdu::ProtocolOp::AddRequest(add), Vec::new())
    };
    let response = plain.batch(vec![contact("One"), contact("Two")]).await.unwrap();
    assert_eq!(response.failure(), None);
    let response = plain.batch(vec![contact("Three"), contact("One")]).await.unwrap();
    let (id, result) = response.failure().unwrap();
    assert_eq!((id, result.result_code), (2, ResultCode::ENTRY_ALREADY_EXISTS));
    let error = plain.delete(&format!("CN=Three,{BASE}"), Vec::new()).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    plain.unbind().await.unwrap();

    // Fast concurrent bind: binds check the password and leave the connection anonymous.
    let mut fast = Client::new(Compat(TcpStream::connect(address).await.unwrap()));
    fast.fast_bind().await.unwrap();
    fast.simple_bind(ADMIN, PASSWORD).await.unwrap();
    let error = fast.simple_bind(ADMIN, "wrong").await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS));
    assert_eq!(fast.who_am_i().await.unwrap(), "");
    fast.unbind().await.unwrap();
}
