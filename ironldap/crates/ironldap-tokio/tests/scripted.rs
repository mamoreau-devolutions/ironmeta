//! The client against a scripted server over an in-memory stream: binding, concurrent requests, paged
//! searches, abandon, the Notice of Disconnection, rebinds and referrals.

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ironldap_connector::{Credentials, Direction, SspiPackage, Verdict};
use ironldap_pdu::controls::{PAGED_RESULTS_OID, PagedResults};
use ironldap_pdu::extended::NOTICE_OF_DISCONNECTION_OID;
use ironldap_pdu::{
    BindResponse, Control, ExtendedRequest, ExtendedResponse, Filter, LdapMessage, LdapResult, PartialAttribute,
    ProtocolOp, ResultCode, SearchRequest, SearchResultEntry, SearchScope, decode_exact, encode_vec, find_control,
    message_len,
};
use ironldap_tokio::proxy::{ProxyConfig, relay_streams, terminate_streams};
use ironldap_tokio::{Auth, Client, ClientConfig, Error, SearchItem};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;

/// The server side of the in-memory connection.
struct Server {
    stream: DuplexStream,
    buf: Vec<u8>,
}

impl Server {
    async fn recv(&mut self) -> LdapMessage {
        loop {
            if let Ok(len) = message_len(&self.buf)
                && self.buf.len() >= len
            {
                let message = decode_exact(&self.buf[..len]).unwrap();
                self.buf.drain(..len);
                return message;
            }
            let n = self.stream.read_buf(&mut self.buf).await.unwrap();
            assert!(n > 0, "client closed the connection");
        }
    }

    async fn send(&mut self, id: u32, op: ProtocolOp, controls: Vec<Control>) {
        let bytes = encode_vec(&LdapMessage::new(id, op).with_controls(controls)).unwrap();
        self.stream.write_all(&bytes).await.unwrap();
    }

    /// Accepts the anonymous bind.
    async fn accept_bind(&mut self) {
        let message = self.recv().await;
        assert!(matches!(message.protocol_op, ProtocolOp::BindRequest(_)));
        let response = BindResponse {
            result: LdapResult::success(),
            server_sasl_creds: None,
        };
        self.send(message.message_id, ProtocolOp::BindResponse(response), Vec::new())
            .await;
    }
}

fn entry(name: &str) -> ProtocolOp {
    ProtocolOp::SearchResultEntry(SearchResultEntry {
        object_name: format!("CN={name},DC=example,DC=com"),
        attributes: vec![PartialAttribute::new("cn", [name])],
    })
}

fn done() -> ProtocolOp {
    ProtocolOp::SearchResultDone(LdapResult::success())
}

fn search_request() -> SearchRequest {
    SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"))
}

async fn connect() -> (Client, Server) {
    connect_with(ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous)).await
}

async fn connect_with(config: ClientConfig) -> (Client, Server) {
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let mut server = Server {
        stream: server_side,
        buf: Vec::new(),
    };
    let (client, ()) = tokio::join!(
        async { Client::connect_with_stream(client_side, &config).await.unwrap() },
        server.accept_bind()
    );
    (client, server)
}

#[tokio::test]
async fn concurrent_searches_are_multiplexed() {
    let (client, mut server) = connect().await;
    assert!(!client.has_sasl_layer());

    let mut first = client.search(search_request(), Vec::new()).await.unwrap();
    let second = client.search(search_request(), Vec::new()).await.unwrap();
    let a = server.recv().await.message_id;
    let b = server.recv().await.message_id;
    assert_eq!(Some(a), first.message_id());
    assert_eq!(Some(b), second.message_id());

    // Interleaved answers, the second search finishing first.
    server.send(b, entry("b1"), Vec::new()).await;
    server.send(a, entry("a1"), Vec::new()).await;
    server.send(b, done(), Vec::new()).await;
    server.send(a, entry("a2"), Vec::new()).await;
    server.send(a, done(), Vec::new()).await;

    let (entries, result) = second.collect().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert!(result.result.is_success());
    let mut names = Vec::new();
    while let Some(item) = first.next().await.unwrap() {
        let SearchItem::Entry(entry) = item else {
            panic!("expected an entry");
        };
        names.push(entry.object_name);
    }
    assert_eq!(names.len(), 2);
    assert!(first.done().is_some());
}

#[tokio::test]
async fn paged_search_follows_the_cookie() {
    let (client, mut server) = connect().await;
    let server_task = tokio::spawn(async move {
        for page in 0..3u8 {
            let message = server.recv().await;
            let request: PagedResults = find_control(&message.controls).unwrap().unwrap();
            assert_eq!(request.size, 2);
            assert_eq!(request.cookie, if page == 0 { Vec::new() } else { vec![page] });
            let id = message.message_id;
            server.send(id, entry(&format!("p{page}a")), Vec::new()).await;
            server.send(id, entry(&format!("p{page}b")), Vec::new()).await;
            let cookie = if page == 2 { Vec::new() } else { vec![page + 1] };
            let response = PagedResults { size: 0, cookie };
            server
                .send(id, done(), vec![Control::from_value(&response, false).unwrap()])
                .await;
        }
        server
    });
    let mut paged = client.search_paged(search_request(), 2, Vec::new());
    let mut entries = 0;
    while let Some(item) = paged.next().await.unwrap() {
        assert!(matches!(item, SearchItem::Entry(_)));
        entries += 1;
    }
    assert_eq!(entries, 6);
    assert_eq!(paged.pages(), 3);
    server_task.await.unwrap();
}

/// Once there is a next page, one without the control is not the last: the rest is missing. The first page may lack
/// it, as that of the rootDSE does on a domain controller.
#[tokio::test]
async fn page_without_its_control() {
    let (client, mut server) = connect().await;
    let mut paged = client.search_paged(search_request(), 2, Vec::new());
    let answer = async {
        let id = server.recv().await.message_id;
        server.send(id, done(), Vec::new()).await;
    };
    let (item, ()) = tokio::join!(paged.next(), answer);
    assert!(item.unwrap().is_none());

    let mut paged = client.search_paged(search_request(), 2, Vec::new());
    let answer = async {
        let id = server.recv().await.message_id;
        let more = PagedResults {
            size: 0,
            cookie: vec![1],
        };
        server
            .send(id, done(), vec![Control::from_value(&more, false).unwrap()])
            .await;
        let id = server.recv().await.message_id;
        server.send(id, done(), Vec::new()).await;
    };
    let (item, ()) = tokio::join!(paged.next(), answer);
    assert!(matches!(item, Err(Error::Protocol(_))), "{item:?}");
}

#[tokio::test]
async fn failed_operations_and_abandon() {
    let (client, mut server) = connect().await;

    let search = client.search(search_request(), Vec::new()).await.unwrap();
    let id = server.recv().await.message_id;
    drop(search);
    let abandon = server.recv().await;
    assert_eq!(
        abandon.protocol_op,
        ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: id })
    );
    // A late entry of the abandoned search is dropped.
    server.send(id, entry("late"), Vec::new()).await;

    let request = tokio::spawn({
        let client = client.clone();
        async move { client.delete("CN=x,DC=example,DC=com", Vec::new()).await }
    });
    let message = server.recv().await;
    let result = LdapResult::new(ResultCode::NO_SUCH_OBJECT, "gone");
    server
        .send(message.message_id, ProtocolOp::DelResponse(result), Vec::new())
        .await;
    let error = request.await.unwrap().unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::NO_SUCH_OBJECT));
    assert!(error.to_string().contains("noSuchObject"), "{error}");
}

#[tokio::test]
async fn notice_of_disconnection_fails_pending_requests() {
    let (client, mut server) = connect().await;
    let request = tokio::spawn({
        let client = client.clone();
        async move { client.extended(ExtendedRequest::who_am_i(), Vec::new()).await }
    });
    server.recv().await;
    let notice = ExtendedResponse {
        result: LdapResult::new(ResultCode::UNAVAILABLE, "shutting down"),
        response_name: Some(NOTICE_OF_DISCONNECTION_OID.into()),
        response_value: None,
    };
    server.send(0, ProtocolOp::ExtendedResponse(notice), Vec::new()).await;
    let error = request.await.unwrap().unwrap_err();
    let Error::Closed(reason) = &error else {
        panic!("expected a closed connection, got {error}");
    };
    assert!(reason.contains("Notice of Disconnection"), "{reason}");
    let error = client.who_am_i().await.unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
}

#[tokio::test]
async fn cleartext_simple_bind_is_refused() {
    let (client_side, _server_side) = tokio::io::duplex(1024);
    let config = ClientConfig::new("dc.example.com").with_auth(Auth::Simple {
        name: "cn=admin".into(),
        password: "secret".into(),
    });
    let error = Client::connect_with_stream(client_side, &config).await.unwrap_err();
    assert!(matches!(error, Error::Config(_)), "{error}");
}

/// A password is not sent in clear for the server to refuse: nothing goes out.
#[tokio::test]
async fn cleartext_password_change_is_refused() {
    let (client, mut server) = connect().await;
    let change = client.change_password("CN=a", "old", "new");
    let change = tokio::time::timeout(Duration::from_secs(5), change).await;
    assert!(matches!(change, Ok(Err(Error::Config(_)))), "{change:?}");
    let reset = client.reset_password("CN=a", "new");
    let reset = tokio::time::timeout(Duration::from_secs(5), reset).await;
    assert!(matches!(reset, Ok(Err(Error::Config(_)))), "{reset:?}");
    let search = client.search(search_request(), Vec::new()).await.unwrap();
    assert!(matches!(server.recv().await.protocol_op, ProtocolOp::SearchRequest(_)));
    drop(search);
}

/// A rebind pauses reading after the bind response and resumes once the client has handled it: a response
/// in the same read still reaches its request. A refused rebind is an error and the connection goes on.
#[tokio::test]
async fn rebind_pauses_and_resumes() {
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
    config.allow_cleartext_password = true;
    let (client, mut server) = connect_with(config).await;
    let search = client.search(search_request(), Vec::new()).await.unwrap();
    let search_id = server.recv().await.message_id;

    let server_task = tokio::spawn(async move {
        let bind = server.recv().await;
        let ProtocolOp::BindRequest(request) = &bind.protocol_op else {
            panic!("expected a bind request");
        };
        assert_eq!(request.name, "cn=admin,dc=example,dc=com");
        // The bind response and the end of the search in one write.
        let mut bytes = encode_vec(&LdapMessage::new(
            bind.message_id,
            ProtocolOp::BindResponse(BindResponse {
                result: LdapResult::success(),
                server_sasl_creds: None,
            }),
        ))
        .unwrap();
        bytes.extend(encode_vec(&LdapMessage::new(search_id, done())).unwrap());
        server.stream.write_all(&bytes).await.unwrap();

        let bind = server.recv().await;
        let refused = BindResponse {
            result: LdapResult::new(ResultCode::INVALID_CREDENTIALS, "no"),
            server_sasl_creds: None,
        };
        server
            .send(bind.message_id, ProtocolOp::BindResponse(refused), Vec::new())
            .await;
        let compare = server.recv().await;
        server
            .send(
                compare.message_id,
                ProtocolOp::CompareResponse(LdapResult::new(ResultCode::COMPARE_TRUE, "")),
                Vec::new(),
            )
            .await;
    });

    let admin = Auth::Simple {
        name: String::from("cn=admin,dc=example,dc=com"),
        password: String::from("secret"),
    };
    client.rebind(admin.clone()).await.unwrap();
    let (entries, result) = search.collect().await.unwrap();
    assert!(entries.is_empty() && result.result.is_success());

    let error = client.rebind(admin).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS));
    let compare = ironldap_pdu::CompareRequest {
        entry: String::from("CN=x,DC=example,DC=com"),
        ava: ironldap_pdu::AttributeValueAssertion::new("cn", "x"),
    };
    assert!(client.compare(compare, Vec::new()).await.unwrap());
    server_task.await.unwrap();

    assert!(matches!(client.rebind(Auth::None).await, Err(Error::Config(_))));
}

/// A referral result surfaces its URLs.
#[tokio::test]
async fn referral_result() {
    let (client, mut server) = connect().await;
    let search = client.search(search_request(), Vec::new()).await.unwrap();
    let id = server.recv().await.message_id;
    let mut result = LdapResult::new(ResultCode::REFERRAL, "");
    result.referral = Some(vec![String::from("ldap://other.example.com/DC=example,DC=com")]);
    server.send(id, ProtocolOp::SearchResultDone(result), Vec::new()).await;
    let error = search.collect().await.unwrap_err();
    assert_eq!(
        error.referrals(),
        Some(&[String::from("ldap://other.example.com/DC=example,DC=com")][..])
    );
}

/// Ranged retrieval follows the ranges the server returns until `*`.
#[tokio::test]
async fn ranged_values() {
    let (client, mut server) = connect().await;
    let server_task = tokio::spawn(async move {
        for (asked, returned, value) in [
            ("member;range=0-1", "member;range=0-0", "CN=a"),
            ("member;range=1-2", "member;range=1-*", "CN=b"),
        ] {
            let message = server.recv().await;
            let ProtocolOp::SearchRequest(request) = &message.protocol_op else {
                panic!("expected a search");
            };
            assert_eq!(request.attributes, [asked]);
            let entry = ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=g,DC=example,DC=com"),
                attributes: vec![PartialAttribute::new(returned, [value])],
            });
            server.send(message.message_id, entry, Vec::new()).await;
            server.send(message.message_id, done(), Vec::new()).await;
        }
    });
    let values = client
        .read_all_values("CN=g,DC=example,DC=com", "member", Some(2))
        .await
        .unwrap();
    assert_eq!(values, [b"CN=a".to_vec(), b"CN=b".to_vec()]);
    server_task.await.unwrap();
}

/// A page size of 0 asks for no entry: the search would succeed and find nothing.
#[tokio::test]
async fn page_size_zero_is_refused() {
    let (client, _server) = connect().await;
    let request = SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"));
    let entries = client.search_paged(request, 0, Vec::new()).collect();
    let entries = tokio::time::timeout(Duration::from_secs(5), entries).await;
    assert!(matches!(entries, Ok(Err(Error::Config(_)))), "{entries:?}");
}

/// A range without values (a filtering proxy removed them) is not the end, nor an error.
#[tokio::test]
async fn empty_range() {
    let (client, mut server) = connect().await;
    let serve = async {
        for (returned, values) in [("member;range=0-1", vec![]), ("member;range=2-*", vec!["CN=a"])] {
            let id = server.recv().await.message_id;
            let entry = ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=g,DC=example,DC=com"),
                attributes: vec![PartialAttribute::new(returned, values)],
            });
            server.send(id, entry, Vec::new()).await;
            server.send(id, done(), Vec::new()).await;
        }
    };
    let read = async {
        let values = client.read_all_values("CN=g,DC=example,DC=com", "member", None).await;
        assert_eq!(values.unwrap(), [b"CN=a".to_vec()]);
    };
    tokio::select! {
        () = async { tokio::join!(serve, read); } => {}
        () = tokio::time::sleep(Duration::from_secs(20)) => panic!("no end"),
    }
}

/// The client reads while it writes: a server that sends a response before it reads the next request does not
/// block a client whose requests fill the transport too.
#[tokio::test]
async fn reads_while_it_writes() {
    let (client, mut server) = connect().await;
    let large = "x".repeat(1024 * 1024);
    let request = || SearchRequest::new(large.clone(), SearchScope::BaseObject, Filter::present("cn"));
    let first = client.search(request(), Vec::new()).await.unwrap();
    let second = client.search(request(), Vec::new()).await.unwrap();
    let serve = async {
        for _ in 0..2 {
            let id = server.recv().await.message_id;
            server.send(id, entry(&large), Vec::new()).await;
            server.send(id, done(), Vec::new()).await;
        }
    };
    let exchange = async { tokio::join!(serve, first.collect(), second.collect()) };
    let ((), first, second) = tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .expect("both sides wait for the other to read");
    assert_eq!(first.unwrap().0.len(), 1);
    assert_eq!(second.unwrap().0.len(), 1);
}

/// The unbind request of a dropped client has a message ID, as any request (0 is for the server's unsolicited
/// notifications).
#[tokio::test]
async fn unbind_on_drop_has_a_message_id() {
    let (client, mut server) = connect().await;
    drop(client);
    let unbind = server.recv().await;
    assert!(matches!(unbind.protocol_op, ProtocolOp::UnbindRequest));
    assert_ne!(unbind.message_id, 0);
}

/// With `max_unread_bytes`, a server whose responses nobody reads waits instead of filling the memory; all of them
/// come once they are read.
#[tokio::test]
async fn unread_responses_make_the_server_wait() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    const ENTRIES: usize = 200;
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
    config.max_unread_bytes = Some(256 * 1024);
    let (client, mut server) = connect_with(config).await;
    let mut search = client.search(search_request(), Vec::new()).await.unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&sent);
    let serve = tokio::spawn(async move {
        let id = server.recv().await.message_id;
        let name = "x".repeat(32 * 1024);
        for _ in 0..ENTRIES {
            server.send(id, entry(&name), Vec::new()).await;
            counter.fetch_add(1, Ordering::Relaxed);
        }
        server.send(id, done(), Vec::new()).await;
        server
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let waiting = sent.load(Ordering::Relaxed);
    assert!(waiting < ENTRIES / 2, "{waiting} entries of 64 KiB held");
    let mut count = 0;
    while search.next().await.unwrap().is_some() {
        count += 1;
    }
    assert_eq!(count, ENTRIES);
    serve.await.unwrap();
}

/// A DirSync round that says there is more with the cookie it was given would go on forever.
#[tokio::test]
async fn dirsync_without_progress() {
    use ironldap_pdu::ad::{DirSyncFlags, DirSyncResponse};

    let (client, mut server) = connect().await;
    let serve = async {
        for _ in 0..3 {
            let id = server.recv().await.message_id;
            let response = DirSyncResponse {
                more_results: true,
                cookie: b"same".to_vec(),
            };
            let control = Control::from_value(&response, false).unwrap();
            server.send(id, done(), vec![control]).await;
        }
    };
    let dirsync = client.dirsync(search_request(), DirSyncFlags::empty(), Vec::new());
    tokio::select! {
        result = dirsync => assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}"),
        () = serve => panic!("the client keeps asking"),
    }
}

/// A change notification search outlives the operation timeout; any other search does not, unless told to.
#[tokio::test]
async fn quiet_searches() {
    use std::time::Duration;

    use ironldap_pdu::ad::Notification;

    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
    config.operation_timeout = Some(Duration::from_millis(100));
    let (client, mut server) = connect_with(config).await;
    let notification = Control::from_value(&Notification, true).unwrap();
    let watch = client.search(search_request(), vec![notification]).await.unwrap();
    let mut patient = client.search(search_request(), Vec::new()).await.unwrap();
    patient.set_timeout(None);
    let mut ids = Vec::new();
    for _ in 0..2 {
        ids.push(server.recv().await.message_id);
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        for id in ids {
            server.send(id, entry("CN=changed"), Vec::new()).await;
        }
        core::future::pending::<()>().await;
        drop(server);
    });
    for mut search in [watch, patient] {
        assert!(search.next().await.unwrap().is_some());
    }
    let mut search = client.search(search_request(), Vec::new()).await.unwrap();
    assert!(matches!(search.next().await, Err(Error::Timeout)));
}

#[test]
fn debug_output_has_no_password() {
    let config = ClientConfig::new("dc.example.com").with_auth(Auth::Simple {
        name: String::from("CN=Admin"),
        password: String::from("hunter2"),
    });
    let debug = format!("{config:?}");
    assert!(debug.contains("CN=Admin") && !debug.contains("hunter2"), "{debug}");
}

/// A search that times out goes on: its next result is still read, and it does not pass for a search that ended.
/// Dropped, it is abandoned.
#[tokio::test]
async fn search_goes_on_after_a_timeout() {
    use std::time::Duration;

    let (client, mut server) = connect().await;
    let mut search = client.search(search_request(), Vec::new()).await.unwrap();
    search.set_timeout(Some(Duration::from_millis(50)));
    let id = server.recv().await.message_id;
    assert!(matches!(search.next().await, Err(Error::Timeout)));
    assert!(matches!(search.next().await, Err(Error::Timeout)));
    search.set_timeout(Some(Duration::from_secs(20)));
    server.send(id, entry("late"), Vec::new()).await;
    assert!(matches!(search.next().await, Ok(Some(SearchItem::Entry(_)))));
    drop(search);
    let abandon = server.recv().await;
    assert_eq!(
        abandon.protocol_op,
        ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: id })
    );
}

/// The intermediate responses of an operation (RFC 4511 4.13) come before its response, not instead of it.
#[tokio::test]
async fn intermediate_responses_before_the_response() {
    let (client, mut server) = connect().await;
    let serve = async {
        let id = server.recv().await.message_id;
        let progress = ironldap_pdu::IntermediateResponse {
            response_name: Some(String::from("1.2.3")),
            response_value: None,
        };
        server
            .send(id, ProtocolOp::IntermediateResponse(progress), Vec::new())
            .await;
        let response = ExtendedResponse {
            result: LdapResult::success(),
            response_name: None,
            response_value: Some(b"u:admin".to_vec()),
        };
        server
            .send(id, ProtocolOp::ExtendedResponse(response), Vec::new())
            .await;
    };
    let (identity, ()) = tokio::join!(client.who_am_i(), serve);
    assert_eq!(identity.unwrap(), "u:admin");
}

/// A request given up (here by the operation timeout) is abandoned.
#[tokio::test]
async fn timed_out_requests_are_abandoned() {
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
    config.operation_timeout = Some(Duration::from_millis(50));
    let (client, mut server) = connect_with(config).await;
    assert!(matches!(client.who_am_i().await, Err(Error::Timeout)));
    let id = server.recv().await.message_id;
    let next = tokio::time::timeout(Duration::from_secs(20), server.recv()).await;
    assert_eq!(
        next.expect("no abandon").protocol_op,
        ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: id })
    );
}

/// An unbind or StartTLS as a plain request would leave the client and the server in different states.
#[tokio::test]
async fn requests_that_change_the_connection_are_refused() {
    let (client, _server) = connect().await;
    for op in [
        ProtocolOp::UnbindRequest,
        ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: 1 }),
        ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()),
        done(),
    ] {
        let error = client.request(op, Vec::new()).await.unwrap_err();
        assert!(matches!(error, Error::Config(_)), "{error}");
    }
}

/// A rebind given up before the server's answer closes the connection: nobody knows which identity, and which
/// security layer, it has.
#[tokio::test]
async fn rebind_given_up() {
    let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
    config.allow_cleartext_password = true;
    let (client, mut server) = connect_with(config).await;
    let admin = Auth::Simple {
        name: String::from("cn=admin,dc=example,dc=com"),
        password: String::from("secret"),
    };
    let given_up = tokio::time::timeout(Duration::from_millis(50), client.rebind(admin)).await;
    assert!(given_up.is_err());
    // The bind takes effect all the same.
    let id = server.recv().await.message_id;
    let response = BindResponse {
        result: LdapResult::success(),
        server_sasl_creds: None,
    };
    let bytes = encode_vec(&LdapMessage::new(id, ProtocolOp::BindResponse(response))).unwrap();
    let _ = server.stream.write_all(&bytes).await;
    let error = tokio::time::timeout(Duration::from_secs(5), client.who_am_i()).await;
    assert!(matches!(error, Ok(Err(Error::Closed(_)))), "{error:?}");
}

/// A range that ends at the largest number has nothing after it.
#[tokio::test]
async fn the_last_range_of_all() {
    let (client, mut server) = connect().await;
    let serve = async {
        for returned in ["member;range=0-1", "member;range=2-4294967295"] {
            let id = server.recv().await.message_id;
            let entry = ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=g,DC=example,DC=com"),
                attributes: vec![PartialAttribute::new(returned, ["CN=a", "CN=b"])],
            });
            server.send(id, entry, Vec::new()).await;
            server.send(id, done(), Vec::new()).await;
        }
    };
    let reading = client.read_all_values("CN=g,DC=example,DC=com", "member", None);
    let (values, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(5), reading), serve);
    assert_eq!(values.expect("it asks for more").unwrap().len(), 4);
}

/// A page whose control cannot be read ends the search: going on would give its entries again.
#[tokio::test]
async fn page_with_an_unreadable_control() {
    let (client, mut server) = connect().await;
    let mut paged = client.search_paged(search_request(), 2, Vec::new());
    let answer = async {
        let id = server.recv().await.message_id;
        let control = Control::new(PAGED_RESULTS_OID, false, Some(vec![1, 2, 3]));
        server.send(id, done(), vec![control]).await;
    };
    let (item, ()) = tokio::join!(paged.next(), answer);
    assert!(matches!(item, Err(Error::Decode(_))), "{item:?}");
    let next = tokio::time::timeout(Duration::from_secs(1), paged.next()).await;
    assert!(matches!(next, Ok(Ok(None))), "{next:?}");
}

/// Values that do not go on where the last ones ended would be missing or there twice.
#[tokio::test]
async fn ranges_that_do_not_follow() {
    for second in ["member;range=0-*", "member;range=5-*"] {
        let (client, mut server) = connect().await;
        let serve = async {
            for returned in ["member;range=0-1", second] {
                let id = server.recv().await.message_id;
                let entry = ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: String::from("CN=g,DC=example,DC=com"),
                    attributes: vec![PartialAttribute::new(returned, ["CN=a", "CN=b"])],
                });
                server.send(id, entry, Vec::new()).await;
                server.send(id, done(), Vec::new()).await;
            }
        };
        let (values, ()) = tokio::join!(client.read_all_values("CN=g,DC=example,DC=com", "member", None), serve);
        assert!(matches!(values, Err(Error::Protocol(_))), "{values:?}");
    }
}

/// A bind that the server accepts and the client does not: the server did not prove who it is, and nobody knows which
/// identity the connection has.
#[tokio::test]
async fn rebind_refused_by_the_client() {
    let (client, mut server) = connect().await;
    let auth = Auth::Sasl(
        Credentials::new("EXAMPLE\\admin", "secret")
            .with_package(SspiPackage::Ntlm)
            .with_spn("ldap/dc.example.com"),
    );
    let (result, ()) = tokio::join!(client.rebind(auth), server.accept_bind());
    assert!(result.is_err());
    let next = tokio::time::timeout(Duration::from_secs(5), client.who_am_i()).await;
    assert!(matches!(next, Ok(Err(Error::Closed(_)))), "{next:?}");
}

/// The relay reads the responses of a server that does not read further requests until they are taken.
#[tokio::test]
async fn relay_reads_while_it_writes() {
    let (client_side, proxy_client) = tokio::io::duplex(1024);
    let (proxy_server, server_side) = tokio::io::duplex(1024);
    let config = ProxyConfig::new(ClientConfig::new("dc.example.com"));
    tokio::spawn(async move {
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        relay_streams(proxy_client, proxy_server, &config, forward).await
    });
    let mut server = Server {
        stream: server_side,
        buf: Vec::new(),
    };
    tokio::spawn(async move {
        loop {
            let id = server.recv().await.message_id;
            server.send(id, entry(&"x".repeat(20_000)), Vec::new()).await;
            server.send(id, done(), Vec::new()).await;
        }
    });
    let config = ClientConfig::new("dc.example.com");
    let client = Client::connect_with_stream(client_side, &config).await.unwrap();
    let searches: Vec<_> = (0..20)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move {
                let request = SearchRequest::new("x".repeat(20_000), SearchScope::BaseObject, Filter::present("cn"));
                client.search(request, Vec::new()).await?.collect().await
            })
        })
        .collect();
    let all = async {
        for search in searches {
            assert_eq!(search.await.unwrap().unwrap().0.len(), 1);
        }
    };
    tokio::time::timeout(Duration::from_secs(20), all).await.unwrap();
}

const PATIENCE: Duration = Duration::from_secs(20);

/// A relay between two pipes of 1 KiB: the far ends of the client and of the server, and the relay's result.
fn relay(
    mut config: ProxyConfig,
    filter: impl FnMut(Direction, &LdapMessage) -> Verdict + Send + 'static,
) -> (DuplexStream, DuplexStream, JoinHandle<Result<(), Error>>) {
    let (client, proxy_client) = tokio::io::duplex(1024);
    let (proxy_server, server) = tokio::io::duplex(1024);
    config.upstream.host = String::from("dc.example.com");
    let relay = tokio::spawn(async move { relay_streams(proxy_client, proxy_server, &config, filter).await });
    (client, server, relay)
}

fn proxy_config() -> ProxyConfig {
    ProxyConfig::new(ClientConfig::new("dc.example.com"))
}

/// A client that sends requests the proxy refuses, and does not read the refusals, is read no more: the proxy does not
/// hold any number of them.
#[tokio::test]
async fn relay_does_not_hold_refusals() {
    const REQUESTS: usize = 100_000;
    let refuse = |direction: Direction, _: &LdapMessage| match direction {
        Direction::ClientToServer => Verdict::Deny(LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "not here")),
        Direction::ServerToClient => Verdict::Forward,
    };
    let (client, _server, _relay) = relay(proxy_config(), refuse);
    let (mut reader, mut writer) = tokio::io::split(client);
    let delete = ProtocolOp::DelRequest(ironldap_pdu::DelRequest {
        entry: String::from("CN=x"),
    });
    let request = encode_vec(&LdapMessage::new(1, delete)).unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&sent);
    let sending = tokio::spawn(async move {
        for _ in 0..REQUESTS {
            writer.write_all(&request).await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    let mut before = usize::MAX;
    while before != sent.load(Ordering::Relaxed) {
        before = sent.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(before < REQUESTS / 2, "{before} refusals wait");

    // It goes on once the client reads.
    let reading = tokio::spawn(async move { tokio::io::copy(&mut reader, &mut tokio::io::sink()).await });
    tokio::time::timeout(PATIENCE, sending).await.unwrap().unwrap();
    reading.abort();
}

/// A connection that was reset, once what came before is read.
struct Reset(DuplexStream);

impl AsyncRead for Reset {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        Poll::Ready(if buf.filled().len() == before {
            Err(io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(())
        })
    }
}

impl AsyncWrite for Reset {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// What a side sent before its connection was reset still reaches the other, however slowly it reads.
#[tokio::test]
async fn relay_sends_what_came_before_a_reset() {
    for from_server in [false, true] {
        let (client, proxy_client) = tokio::io::duplex(1024);
        let (proxy_server, server) = tokio::io::duplex(1024);
        let relay = tokio::spawn(async move {
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            relay_streams(Reset(proxy_client), Reset(proxy_server), &proxy_config(), forward).await
        });
        let (mut from, stream) = if from_server {
            (server, client)
        } else {
            (client, server)
        };
        let bytes = encode_vec(&LdapMessage::new(1, entry(&"x".repeat(20_000)))).unwrap();
        from.write_all(&bytes).await.unwrap();
        drop(from);
        // The relay has seen the reset by then.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut to = Server {
            stream,
            buf: Vec::new(),
        };
        assert_eq!(to.recv().await.message_id, 1);
        drop(to);
        let ended = tokio::time::timeout(PATIENCE, relay).await.expect("the relay goes on");
        assert!(matches!(ended.unwrap(), Err(Error::Io(_))));
    }
}

/// What came before a message that the relay cannot read still gets to the other side, also from the same read.
#[tokio::test]
async fn relay_sends_what_came_before_an_unreadable_message() {
    for from_server in [false, true] {
        let (mut client, mut server, relay) = relay(proxy_config(), |_: Direction, _: &LdapMessage| Verdict::Forward);
        let (from, stream) = if from_server {
            (&mut server, client)
        } else {
            (&mut client, server)
        };
        let mut bytes = encode_vec(&LdapMessage::new(1, entry("a"))).unwrap();
        bytes.extend([4, 0]);
        from.write_all(&bytes).await.unwrap();
        let mut to = Server {
            stream,
            buf: Vec::new(),
        };
        let received = tokio::time::timeout(PATIENCE, to.recv()).await.unwrap();
        assert_eq!(received.message_id, 1);
        drop(to);
        let ended = tokio::time::timeout(PATIENCE, relay).await.expect("the relay goes on");
        assert!(ended.unwrap().is_err());
    }
}

/// A connection that takes nothing more.
struct Deaf(DuplexStream);

impl AsyncRead for Deaf {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Deaf {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A side that leaves is found out by a write to it: what it sent last still gets to the other, however slowly that one
/// reads.
#[tokio::test]
async fn relay_sends_what_came_before_a_failed_write() {
    for from_server in [false, true] {
        let (client, proxy_client) = tokio::io::duplex(1024);
        let (proxy_server, server) = tokio::io::duplex(1024 * 1024);
        let (mut from, mut stream) = (server, client);
        // The side that leaves sent this, and the other one writes to it.
        let count = 100;
        for id in 1..=count {
            let bytes = encode_vec(&LdapMessage::new(id, entry(&"x".repeat(2000)))).unwrap();
            from.write_all(&bytes).await.unwrap();
        }
        drop(from);
        stream
            .write_all(&encode_vec(&LdapMessage::new(200, done())).unwrap())
            .await
            .unwrap();
        let relay = tokio::spawn(async move {
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            if from_server {
                relay_streams(proxy_client, Deaf(proxy_server), &proxy_config(), forward).await
            } else {
                relay_streams(Deaf(proxy_server), proxy_client, &proxy_config(), forward).await
            }
        });
        let mut to = Server {
            stream,
            buf: Vec::new(),
        };
        for id in 1..=count {
            let received = tokio::time::timeout(PATIENCE, to.recv()).await.unwrap();
            assert_eq!(received.message_id, id);
        }
        drop(to);
        let ended = tokio::time::timeout(PATIENCE, relay).await.expect("the relay goes on");
        assert!(matches!(ended.unwrap(), Err(Error::Io(_))));
    }
}

/// One side closes its connection, and the other does not take what is left for it: the relay ends.
#[tokio::test]
async fn relay_ends_with_a_peer_that_does_not_read() {
    for from_server in [false, true] {
        let (mut client, mut server, relay) = relay(proxy_config(), |_: Direction, _: &LdapMessage| Verdict::Forward);
        let bytes = encode_vec(&LdapMessage::new(1, entry(&"x".repeat(20_000)))).unwrap();
        // The other one stays open.
        let from = if from_server { &mut server } else { &mut client };
        from.write_all(&bytes).await.unwrap();
        from.shutdown().await.unwrap();
        let ended = tokio::time::timeout(PATIENCE, relay).await.expect("the relay goes on");
        assert!(ended.unwrap().is_err());
    }
}

/// A client that takes nothing of its responses for the idle time is closed, as an idle one is.
#[tokio::test]
async fn terminated_client_that_does_not_read() {
    let (client, end) = tokio::io::duplex(1024);
    let (upstream, server) = tokio::io::duplex(1024);
    let mut config = proxy_config();
    config.max_idle_time = Some(Duration::from_secs(1));
    let serving = tokio::spawn(async move {
        let accept = |_: &ironldap_pdu::BindRequest| Ok(());
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        terminate_streams(end, upstream, &config, accept, forward).await
    });
    let mut server = Server {
        stream: server,
        buf: Vec::new(),
    };
    let mut client = Server {
        stream: client,
        buf: Vec::new(),
    };
    let root_dse = SearchRequest::new("", SearchScope::BaseObject, Filter::present("objectClass"));
    client.send(1, ProtocolOp::SearchRequest(root_dse), Vec::new()).await;
    let id = server.recv().await.message_id;
    server.send(id, entry(&"x".repeat(20_000)), Vec::new()).await;
    let ended = tokio::time::timeout(PATIENCE, serving)
        .await
        .expect("the client stays connected");
    assert!(matches!(ended.unwrap(), Err(Error::Timeout)));
}

/// A server whose rootDSE has no end, before the bind and after it.
#[tokio::test]
async fn endless_root_dse() {
    async fn answer(mut server: Server) {
        let id = server.recv().await.message_id;
        let bytes = encode_vec(&LdapMessage::new(id, entry("root"))).unwrap();
        // Until the client closes the connection, or the test ends.
        while server.stream.write_all(&bytes).await.is_ok() {}
    }

    let (client, server) = connect().await;
    let answering = tokio::spawn(answer(server));
    let read = tokio::time::timeout(PATIENCE, client.root_dse())
        .await
        .expect("the search goes on");
    assert!(matches!(read, Err(Error::Protocol(_))), "{read:?}");
    answering.abort();

    let (stream, server) = tokio::io::duplex(1024);
    let answering = tokio::spawn(answer(Server {
        stream: server,
        buf: Vec::new(),
    }));
    // The SPN comes from the rootDSE.
    let config = ClientConfig::new("10.0.0.1").with_auth(Auth::Sasl(
        Credentials::new("EXAMPLE\\admin", "secret").with_package(SspiPackage::Ntlm),
    ));
    let connected = tokio::time::timeout(PATIENCE, Client::connect_with_stream(stream, &config))
        .await
        .expect("the search goes on");
    assert!(matches!(connected, Err(Error::Protocol(_))), "{connected:?}");
    answering.abort();
}

/// However many intermediate responses come before a result.
#[tokio::test]
async fn many_intermediate_responses() {
    let (client, mut server) = connect().await;
    let serving = tokio::spawn(async move {
        let id = server.recv().await.message_id;
        let intermediate = ProtocolOp::IntermediateResponse(ironldap_pdu::IntermediateResponse {
            response_name: None,
            response_value: None,
        });
        let many = encode_vec(&LdapMessage::new(id, intermediate)).unwrap().repeat(1000);
        for _ in 0..200 {
            server.stream.write_all(&many).await.unwrap();
        }
        server.send(id, entry("last"), Vec::new()).await;
        server.send(id, done(), Vec::new()).await;
        server
    });
    let search = client.search(search_request(), Vec::new()).await.unwrap();
    let (entries, _) = search.collect().await.unwrap();
    assert_eq!(entries.len(), 1);
    serving.await.unwrap();
}

/// Every call that gathers results, against a server that sends more than the limit and never an end: it fails, and
/// gives the search up. A caller that reads the results one by one decides itself.
#[tokio::test]
async fn limits_on_gathered_results() {
    use ironldap_pdu::ad::{DirSyncFlags, PrincipalKind};
    use ironldap_tokio::{LimitExceeded, ResultLimits};

    let by_count = ResultLimits {
        max_results: Some(3),
        max_bytes: None,
    };
    let by_size = ResultLimits {
        max_results: None,
        max_bytes: Some(200),
    };
    for limits in [by_count, by_size] {
        let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
        config.result_limits = limits;
        let (client, mut server) = connect_with(config).await;
        for call in 0..5 {
            let calling = async {
                match call {
                    0 => {
                        let search = client.search(search_request(), Vec::new()).await?;
                        search.collect().await.map(drop)
                    }
                    1 => client
                        .search_paged(search_request(), 2, Vec::new())
                        .collect()
                        .await
                        .map(drop),
                    2 => {
                        let dirsync = client.dirsync(search_request(), DirSyncFlags::empty(), Vec::new());
                        dirsync.await.map(drop)
                    }
                    3 => client.read_all_values("CN=g", "member", None).await.map(drop),
                    _ => {
                        let found = client.find_principals("DC=example", "x", &[PrincipalKind::User], 0);
                        found.await.map(drop)
                    }
                }
            };
            let serving = async {
                let id = server.recv().await.message_id;
                let reference = ironldap_pdu::SearchResultReference {
                    uris: vec![String::from("ldap://other.example.com/")],
                };
                server
                    .send(id, ProtocolOp::SearchResultReference(reference), Vec::new())
                    .await;
                for _ in 0..6 {
                    server.send(id, entry("x"), Vec::new()).await;
                }
                let abandon = server.recv().await.protocol_op;
                assert!(
                    matches!(&abandon, ProtocolOp::AbandonRequest(request) if request.message_id == id),
                    "call {call}: {abandon:?}"
                );
            };
            let (result, ()) = tokio::time::timeout(PATIENCE, async { tokio::join!(calling, serving) })
                .await
                .unwrap_or_else(|_| panic!("call {call} goes on"));
            let expected = match limits.max_results {
                Some(max) => LimitExceeded::Results(max),
                None => LimitExceeded::Bytes(200),
            };
            assert!(
                matches!(&result, Err(Error::LimitExceeded(limit)) if *limit == expected),
                "call {call}: {result:?}"
            );
        }

        // As many as the limit, and one by one more than that.
        let mut search = client.search(search_request(), Vec::new()).await.unwrap();
        let id = server.recv().await.message_id;
        for _ in 0..6 {
            server.send(id, entry("x"), Vec::new()).await;
            assert!(search.next().await.unwrap().is_some());
        }
        if limits == by_count {
            for _ in 0..3 {
                server.send(id, entry("x"), Vec::new()).await;
            }
            server.send(id, done(), Vec::new()).await;
            assert_eq!(search.collect().await.unwrap().0.len(), 3);
        }
    }
}

/// The limits are for all the pages together, also when every page is empty.
#[tokio::test]
async fn limits_on_pages_without_end() {
    for limit_bytes in [true, false] {
        let mut config = ClientConfig::new("dc.example.com").with_auth(Auth::Anonymous);
        if limit_bytes {
            config.result_limits.max_bytes = Some(1000);
        } else {
            config.result_limits.max_results = Some(10);
        }
        let (client, mut server) = connect_with(config).await;
        let serving = async {
            for page in 0u32..1000 {
                let id = server.recv().await.message_id;
                if !limit_bytes {
                    server.send(id, entry("x"), Vec::new()).await;
                }
                let more = PagedResults {
                    size: 0,
                    cookie: page.to_be_bytes().to_vec(),
                };
                let more = Control::from_value(&more, false).unwrap();
                server.send(id, done(), vec![more]).await;
            }
        };
        let search = client.search_paged(search_request(), 2, Vec::new());
        let result = tokio::time::timeout(PATIENCE, async {
            tokio::select! {
                result = search.collect() => result,
                () = serving => panic!("the client keeps asking"),
            }
        });
        let result = result.await.expect("the search goes on");
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
    }
}

/// Of two controls that say whether there is another page, one says that there is not: entries would be missing
/// without a word.
#[tokio::test]
async fn doubled_controls_in_an_answer() {
    use ironldap_pdu::ad::{DirSyncFlags, DirSyncResponse};

    let (client, mut server) = connect().await;
    let paged = |cookie: &[u8]| {
        let value = PagedResults {
            size: 0,
            cookie: cookie.to_vec(),
        };
        Control::from_value(&value, false).unwrap()
    };
    let serving = async {
        let id = server.recv().await.message_id;
        server.send(id, done(), vec![paged(b""), paged(b"more")]).await;
    };
    let search = client.search_paged(search_request(), 2, Vec::new());
    let (result, ()) = tokio::join!(search.collect(), serving);
    assert!(matches!(result, Err(Error::Decode(_))), "{result:?}");

    let synchronized = |more_results| {
        let cookie = b"next".to_vec();
        Control::from_value(&DirSyncResponse { more_results, cookie }, false).unwrap()
    };
    let serving = async {
        let id = server.recv().await.message_id;
        server
            .send(id, done(), vec![synchronized(false), synchronized(true)])
            .await;
    };
    let dirsync = client.dirsync(search_request(), DirSyncFlags::empty(), Vec::new());
    let (result, ()) = tokio::join!(dirsync, serving);
    assert!(matches!(result, Err(Error::Decode(_))), "{result:?}");
}
