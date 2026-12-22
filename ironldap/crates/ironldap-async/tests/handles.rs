//! Several handles on one connection, without tasks: a change notification search on one while the others run
//! operations, concurrent searches, a request dropped while it watched the transport, abandon and unbind.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::Compat;
use common::server::{BASE, USERS, directory};
use ironldap_async::connector::{Bind, Credentials, KdcClient, SaslOptions, SspiPackage};
use ironldap_async::pdu::ad::Notification;
use ironldap_async::pdu::{
    AttributeValueAssertion, Change, CompareRequest, Control, Filter, ModifyOperation, ModifyRequest, PartialAttribute,
    ProtocolOp, SearchRequest, SearchScope,
};
use ironldap_async::{Client, NoNetwork};
use ironldap_server::{Server, ServerConfig};
use tokio::net::TcpStream;

/// A sealed NTLM session against the test server: the handles share its security layer.
async fn sealed() -> Client<Compat<TcpStream>> {
    let server = Server::new(directory(), ServerConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { server.listen(listener).await });
    let mut client = Client::new(Compat(TcpStream::connect(address).await.unwrap()));
    let credentials = Credentials::new("EXAMPLE\\admin", "P@ssw0rd").with_package(SspiPackage::Ntlm);
    let bind = Bind::sasl(&credentials, "localhost", &SaslOptions::default(), Arc::new(KdcClient)).unwrap();
    client.bind(bind, &NoNetwork).await.unwrap();
    assert!(client.has_sasl_layer());
    client
}

fn users() -> String {
    format!("CN=Users,{BASE}")
}

fn describe(dn: String, text: &str) -> ModifyRequest {
    ModifyRequest {
        object: dn,
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", [text]),
        )],
    }
}

fn all_users() -> SearchRequest {
    SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::parse("(cn=User*)").unwrap())
}

#[tokio::test]
async fn notification_search_beside_other_operations() {
    let mut watcher = sealed().await;
    let mut client = watcher.new_handle();
    assert_eq!(client.handles(), 2);
    let request = SearchRequest::new(users(), SearchScope::SingleLevel, Filter::present("objectClass"))
        .with_attributes(["description"]);
    let notification = Control::from_value(&Notification, true).unwrap();
    let id = watcher.start_search(request, vec![notification]).await.unwrap();

    // Nothing changed yet; the other handle's requests go on meanwhile.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), watcher.next_response(id))
            .await
            .is_err()
    );
    assert_eq!(
        client.search(all_users(), Vec::new()).await.unwrap().entries.len(),
        USERS
    );

    // The watch waits on the transport while the other handle changes an entry: both get their answer.
    let user = format!("CN=User1,{}", users());
    let (change, modified) = tokio::join!(watcher.next_response(id), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.modify(describe(user.clone(), "watched"), Vec::new()).await
    });
    modified.unwrap();
    let ProtocolOp::SearchResultEntry(entry) = change.unwrap().protocol_op else {
        panic!("not an entry");
    };
    assert_eq!(entry.object_name, user);

    // Abandoned, the watch keeps nothing more; the handle runs other requests.
    watcher.abandon(id).await.unwrap();
    client.modify(describe(user, "again"), Vec::new()).await.unwrap();
    assert!(watcher.next_response(id).await.is_err());
    assert_eq!(
        watcher.who_am_i().await.unwrap(),
        format!("dn:{}", common::server::ADMIN)
    );

    // The unbind waits for the other handles to go.
    let Err(error) = watcher.unbind().await else {
        panic!("unbound with another handle");
    };
    assert!(error.to_string().contains("other handles"), "{error}");
    client.unbind().await.unwrap();
}

#[tokio::test]
async fn concurrent_requests_and_a_dropped_one() {
    let first = sealed().await;
    let (mut a, mut b, mut c) = (first.new_handle(), first.new_handle(), first.new_handle());
    let (x, y, z) = tokio::join!(
        a.search(all_users(), Vec::new()),
        b.who_am_i(),
        c.search(all_users(), Vec::new())
    );
    assert_eq!(x.unwrap().entries.len(), USERS);
    assert!(!y.unwrap().is_empty());
    assert_eq!(z.unwrap().entries.len(), USERS);

    // A notification search that times out while it watches the transport: dropped, it hands the transport
    // over, and its responses are no longer kept.
    let request = SearchRequest::new(users(), SearchScope::SingleLevel, Filter::present("objectClass"));
    let notification = Control::from_value(&Notification, true).unwrap();
    let mut watch = first.new_handle();
    let id = watch.start_search(request, vec![notification]).await.unwrap();
    let (timed_out, searched) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(50), watch.next_response(id)),
        async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            a.search(all_users(), Vec::new()).await
        }
    );
    assert!(timed_out.is_err());
    assert_eq!(searched.unwrap().entries.len(), USERS);
    watch.abandon(id).await.unwrap();
    assert_eq!(b.search(all_users(), Vec::new()).await.unwrap().entries.len(), USERS);
}

#[tokio::test]
async fn unread_responses_are_bounded() {
    let mut watcher = sealed().await;
    let mut client = watcher.new_handle();
    client.set_max_unread(256);
    let request = SearchRequest::new(users(), SearchScope::SingleLevel, Filter::present("objectClass"))
        .with_attributes(["description"]);
    let notification = Control::from_value(&Notification, true).unwrap();
    let id = watcher.start_search(request, vec![notification]).await.unwrap();

    // A search larger than the limit, while the watch waits on the transport: read as it comes, it completes.
    let everything = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let (waited, found) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(300), watcher.next_response(id)),
        client.search(everything, Vec::new())
    );
    assert!(waited.is_err());
    let found = found.unwrap();
    let size: usize = found
        .entries
        .iter()
        .map(|entry| {
            entry.object_name.len()
                + entry
                    .attributes
                    .iter()
                    .flat_map(|a| &a.values)
                    .map(Vec::len)
                    .sum::<usize>()
        })
        .sum();
    assert!(size > 256, "{size}");

    // Changes nobody reads: past the limit, the watch is abandoned and the other handle goes on.
    for round in 0..4 {
        for i in 0..USERS {
            let text = format!("round {round} {}", "x".repeat(64));
            client
                .modify(describe(format!("CN=User{i},{}", users()), &text), Vec::new())
                .await
                .unwrap();
        }
    }
    let error = watcher.next_response(id).await.unwrap_err();
    assert!(error.to_string().contains("abandoned"), "{error}");
    assert_eq!(
        client.search(all_users(), Vec::new()).await.unwrap().entries.len(),
        USERS
    );
}

/// A dropped search is abandoned at the server: more change notifications than a connection may have at once, one
/// after the other.
#[tokio::test]
async fn dropped_searches_are_abandoned() {
    let mut client = sealed().await;
    for _ in 0..8 {
        let request = SearchRequest::new(users(), SearchScope::SingleLevel, Filter::present("objectClass"));
        let notification = Control::from_value(&Notification, true).unwrap();
        let search = client.search(request, vec![notification]);
        let ended = tokio::time::timeout(Duration::from_millis(100), search).await;
        assert!(ended.is_err(), "{ended:?}");
    }
}

/// A handle that waits for the next response of a search is woken when another handle abandons it.
#[tokio::test]
async fn abandon_wakes_the_waiting_handle() {
    let mut watcher = sealed().await;
    let mut client = watcher.new_handle();
    let request = SearchRequest::new(users(), SearchScope::SingleLevel, Filter::present("objectClass"));
    let notification = Control::from_value(&Notification, true).unwrap();
    let id = watcher.start_search(request, vec![notification]).await.unwrap();
    // Each on a task of its own: polled together, one would find what the other changed without being woken.
    let local = tokio::task::LocalSet::new();
    let waiting = local.spawn_local(async move { watcher.next_response(id).await });
    let response = local
        .run_until(async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            client.abandon(id).await.unwrap();
            tokio::time::timeout(Duration::from_secs(20), waiting).await
        })
        .await
        .expect("the waiting handle was not woken");
    assert!(response.unwrap().is_err());
}

/// A message too large for the security layer is refused, and the connection goes on: sealed and then dropped, it
/// would have taken a sequence number, and the server would refuse the next message.
#[tokio::test]
async fn too_large_a_message_does_not_break_the_layer() {
    let mut client = sealed().await;
    let before = client.who_am_i().await.unwrap();
    let request = CompareRequest {
        entry: users(),
        ava: AttributeValueAssertion::new("description", vec![b'x'; 11 << 20]),
    };
    assert!(client.compare(request, Vec::new()).await.is_err());
    assert_eq!(client.who_am_i().await.unwrap(), before);
}
