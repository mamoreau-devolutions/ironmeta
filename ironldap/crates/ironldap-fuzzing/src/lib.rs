#![doc = include_str!("../README.md")]
#![expect(clippy::panic, reason = "fuzzing oracles report broken invariants by panicking")]

use core::fmt::Debug;
use std::time::Duration;

use ironldap_pdu::ad::{
    Asq, AsqResponse, CrossDomainMoveTarget, DirSyncExRequest, DirSyncRequest, DirSyncResponse, DnInput, DomainScope,
    ExpectedEntryCount, ExtendedDn, GetStats, GetStatsResponse, PolicyHints, PolicyHintsDeprecated, Quota, SdFlags,
    SearchHints, SearchOptions, SetCorrelationId, SetOwner, TreeDeleteEx, UpdateStatsResponse, VerifyName,
};
use ironldap_pdu::controls::{
    Assertion, PagedResults, ProxiedAuthorization, SortRequest, SortResponse, VlvRequest, VlvResponse,
};
use ironldap_pdu::{
    ControlValue, Filter, LdapMessage, LdapUrl, ProtocolOp, SearchRequest, SearchScope, ValueRange, decode_exact,
    encode_vec, message_len,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Decodes an LDAP message; a decoded message must encode, and decode again to itself.
pub fn message(data: &[u8]) {
    let _ = message_len(data);
    let Ok(message) = decode_exact::<LdapMessage>(data) else {
        return;
    };
    round_trip(&message);
    // The values of extended requests a server decodes: they must not panic.
    // A batch response holds messages of its own, which must round-trip too.
    if let ProtocolOp::ExtendedResponse(response) = &message.protocol_op
        && let Ok(batch) = ironldap_pdu::extended::BatchResponse::decode(response)
    {
        let _ = batch.failure();
        batch.messages.iter().for_each(round_trip);
    }
    if let ProtocolOp::ExtendedRequest(request) = &message.protocol_op {
        let _ = ironldap_pdu::extended::decode_cancel_request(request);
        let _ = ironldap_pdu::extended::decode_batch_request(request);
        if let Ok((name, ttl)) = ironldap_pdu::extended::decode_ttl_refresh_request(request) {
            let again = ironldap_pdu::ExtendedRequest::ttl_refresh(&name, ttl);
            assert_eq!(
                ironldap_pdu::extended::decode_ttl_refresh_request(&again).ok(),
                Some((name, ttl))
            );
        }
    }
}

/// Decodes what Active Directory Web Services send: the frames, and two messages of one session. A document that is read
/// must be written, and read again as the same document.
pub fn adws(data: &[u8]) {
    use ironldap_adws::binary::{Limits, ReceivedStrings, SentStrings, decode_message, encode_message};
    use ironldap_adws::{framing, negotiate};

    let _ = framing::Record::read(data, 1 << 20);
    let _ = negotiate::Handshake::read(data);
    let _ = negotiate::read_data(data);
    let mut received = ReceivedStrings::default();
    let mut sent = SentStrings::default();
    let mut again = ReceivedStrings::default();
    // The first byte is where the second message starts.
    let (first, second) = data.split_at(data.first().map_or(0, |at| usize::from(*at).min(data.len())));
    for message in [first.get(1..).unwrap_or_default(), second] {
        let Ok(document) = decode_message(message, &mut received, &Limits::default()) else {
            continue;
        };
        let bytes = encode_message(&document, &mut sent)
            .unwrap_or_else(|error| panic!("a document that was read cannot be written: {error}"));
        let copy = decode_message(&bytes, &mut again, &Limits::default())
            .unwrap_or_else(|error| panic!("a document that was written cannot be read: {error}"));
        assert_eq!(copy.to_xml(), document.to_xml(), "the document changed in a round trip");
        // What the client reads of an answer.
        if let Ok(message) = ironldap_adws::soap::Message::from_element(&document) {
            let _ = ironldap_adws::requests::directory_port(&message);
            let _ = ironldap_adws::requests::Request::read(&message);
            let _ = ironldap_adws::operations::read_context(&message);
            let _ = ironldap_adws::operations::read_page(&message);
            let _ = ironldap_adws::operations::read_created(&message);
            custom_action::<ironldap_adws::actions::GetGroupMembers>(&message);
            custom_action::<ironldap_adws::actions::GetDirectGroups>(&message);
            custom_action::<ironldap_adws::actions::TranslateNames>(&message);
            custom_action::<ironldap_adws::actions::GetDomain>(&message);
            custom_action::<ironldap_adws::actions::GetForest>(&message);
            custom_action::<ironldap_adws::actions::GetDomainControllers>(&message);
            custom_action::<ironldap_adws::actions::GetVersion>(&message);
            custom_action::<ironldap_adws::actions::ChangePassword>(&message);
            custom_action::<ironldap_adws::actions::MoveOperationMasterRole>(&message);
            custom_action::<ironldap_adws::actions::ChangeOptionalFeature>(&message);
            if let Err(error) = ironldap_adws::operations::read_object(&message) {
                let _ = error.to_string();
            }
        }
    }
}

/// A message through the rules of a proxy for the web services, as a request and as an answer. The first byte picks the
/// service and whether the policy only reads. What goes on must be allowed again once the server has read it, and stay as it is.
pub fn adws_proxy(data: &[u8]) {
    use ironldap_adws::binary::{Limits, ReceivedStrings, SentStrings, decode_message, encode_message};
    use ironldap_adws::operations::Service;
    use ironldap_adws::proxy::{Decision, Rules};
    use ironldap_adws::xml::Element;
    use ironldap_connector::Policy;

    const SERVICES: [Service; 5] = [
        Service::Resource,
        Service::ResourceFactory,
        Service::Enumeration,
        Service::AccountManagement,
        Service::TopologyManagement,
    ];

    fn sent(document: &Element) -> Element {
        let bytes = encode_message(document, &mut SentStrings::default())
            .unwrap_or_else(|error| panic!("what the proxy sends cannot be written: {error}"));
        decode_message(&bytes, &mut ReceivedStrings::default(), &Limits::default())
            .unwrap_or_else(|error| panic!("what the proxy sends cannot be read: {error}"))
    }

    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    let Ok(document) = decode_message(data, &mut ReceivedStrings::default(), &Limits::default()) else {
        return;
    };
    let read_only = kind & 0x80 != 0;
    let policy = Policy {
        read_only,
        subtrees: vec!["OU=Sales,DC=example,DC=com".to_owned()],
        hidden_attributes: vec!["member".to_owned()],
        denied_controls: vec!["1.2.3".to_owned()],
        ..Policy::default()
    };
    let service = SERVICES[usize::from(kind & 0x7f) % SERVICES.len()];
    let rules = Rules::new(policy, service, "net.tcp://real:9389/x");

    match rules.request(document.clone()) {
        Ok(Decision::Forward(request)) => {
            let request = sent(&request);
            check_names(&request);
            if read_only {
                let message = ironldap_adws::soap::Message::from_element(&request)
                    .unwrap_or_else(|error| panic!("the server cannot read the request: {error}"));
                let name = message.action.rsplit('/').next().unwrap_or_default();
                let reads = ["Get", "Enumerate", "Pull", "Release"].contains(&name) || name.starts_with("Get");
                assert!(reads, "{name} went through a policy that only reads");
            }
            match rules.request(request.clone()) {
                Ok(Decision::Forward(again)) => {
                    assert_eq!(again.to_xml(), request.to_xml(), "the request changed the second time");
                }
                other => panic!("the server reads a request that the policy refuses: {other:?}"),
            }
        }
        Ok(Decision::Refuse(answer)) => {
            sent(&answer);
        }
        Err(_) => {}
    }
    if let Ok(answer) = rules.answer(document) {
        let answer = sent(&answer);
        let again = rules
            .answer(answer.clone())
            .unwrap_or_else(|error| panic!("an answer cannot be read the second time: {error}"));
        assert_eq!(again.to_xml(), answer.to_xml(), "the answer changed the second time");
    }
}

/// No part that names an object, or an attribute to write, compare or sort by, has one that the policy of [`adws_proxy`]
/// refuses, however the proxy reads it. A request may ask for a hidden attribute: the answer goes without it.
fn check_names(element: &ironldap_adws::xml::Element) {
    let text = element.text();
    let text = text.trim().to_ascii_lowercase();
    let is_refused = match element.name.as_str() {
        "objectReferenceProperty" | "BaseObject" => text == "dc=example,dc=com" || text.contains("<guid="),
        "SortingProperty" => text.rsplit(':').next() == Some("member"),
        "Filter" => text.contains("(member=") || text.contains("(memberof="),
        "Change" | "AttributeTypeAndValue" => element
            .elements()
            .any(|child| child.name == "AttributeType" && child.text().trim().eq_ignore_ascii_case("addata:member")),
        _ => false,
    };
    assert!(!is_refused, "the policy refuses {text} in {}", element.name);
    element.elements().for_each(check_names);
}

/// Reads the message as a request and as an answer.
fn custom_action<A: ironldap_adws::actions::Action>(message: &ironldap_adws::soap::Message) {
    let _ = ironldap_adws::actions::directory_port(message);
    let _ = A::from_message(message);
    if let Err(error) = A::read_response(message) {
        let _ = error.to_string();
    }
}

fn round_trip(message: &LdapMessage) {
    let bytes = match encode_vec(message) {
        Ok(bytes) => bytes,
        // Some decoded values cannot be encoded again (a message ID above `maxInt`, say).
        Err(_) => return,
    };
    let again: LdapMessage =
        decode_exact(&bytes).unwrap_or_else(|e| panic!("a re-encoded message does not decode: {e}\n{message:?}"));
    assert_eq!(&again, message, "the message changed in a round trip");
}

fn control<T: ControlValue + PartialEq + Debug>(value: Option<&[u8]>) {
    let Ok(decoded) = T::decode_value(value) else {
        return;
    };
    let Ok(encoded) = decoded.encode_value() else {
        return;
    };
    let again = T::decode_value(encoded.as_deref())
        .unwrap_or_else(|e| panic!("a re-encoded {} value does not decode: {e}", T::OID));
    assert_eq!(again, decoded, "the {} value changed in a round trip", T::OID);
}

/// Decodes a control value: the first byte picks the control (and whether the value is absent), the rest is
/// the value.
pub fn controls(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    // The same bytes as a security descriptor that a search under SD flags filters: it must not panic, and a
    // filtered descriptor filters to itself.
    let flags = ironldap_pdu::ad::SecurityInformation::from_bits_truncate(u32::from(selector));
    if let Some(filtered) = ironldap_pdu::ad::filter_security_descriptor(rest, flags) {
        assert_eq!(
            ironldap_pdu::ad::filter_security_descriptor(&filtered, flags).as_ref(),
            Some(&filtered)
        );
    }
    // And as a security descriptor written in SDDL: it must not panic.
    let _ = ironldap_pdu::sddl::security_descriptor(rest);
    let _ = ironldap_pdu::sddl::sid(rest);
    let value = (selector & 0x80 == 0).then_some(rest);
    let decoders: [fn(Option<&[u8]>); 30] = [
        control::<PagedResults>,
        control::<SortRequest>,
        control::<SortResponse>,
        control::<VlvRequest>,
        control::<VlvResponse>,
        control::<ProxiedAuthorization>,
        control::<Assertion>,
        control::<DomainScope>,
        control::<SdFlags>,
        control::<SearchOptions>,
        control::<DirSyncRequest>,
        control::<DirSyncExRequest>,
        control::<DirSyncResponse>,
        control::<ExtendedDn>,
        control::<GetStats>,
        control::<GetStatsResponse>,
        control::<VerifyName>,
        control::<Asq>,
        control::<AsqResponse>,
        control::<Quota>,
        control::<DnInput>,
        control::<PolicyHints>,
        control::<PolicyHintsDeprecated>,
        control::<UpdateStatsResponse>,
        control::<TreeDeleteEx>,
        control::<SearchHints>,
        control::<ExpectedEntryCount>,
        control::<SetOwner>,
        control::<SetCorrelationId>,
        control::<CrossDomainMoveTarget>,
    ];
    decoders[usize::from(selector & 0x7f) % decoders.len()](value);
}

/// Parses text: a filter (which must print and parse back to itself, and survive a BER round trip), an LDAP
/// URL, and a ranged attribute description.
pub fn text(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = LdapUrl::parse(&text);
    let _ = ValueRange::parse_description(&text);
    let Ok(filter) = Filter::parse(&text) else {
        return;
    };
    let printed = filter.to_string();
    let parsed = Filter::parse(&printed).unwrap_or_else(|e| panic!("`{printed}` does not parse: {e}"));
    assert_eq!(parsed, filter, "`{text}` printed as `{printed}`");
    let search = SearchRequest::new("", SearchScope::BaseObject, filter);
    round_trip(&LdapMessage::new(1, ProtocolOp::SearchRequest(search)));
}

/// Runs a proxy [`Policy`](ironldap_connector::Policy) with every kind of rule on a message: the first byte picks
/// the direction, the rest is the message. The policy must not panic; a message it rewrites must keep its
/// message ID, encode, and pass the policy unchanged when checked again.
pub fn policy(data: &[u8]) {
    use ironldap_connector::{Direction, Operation, Policy, Verdict};

    let Some((&direction, data)) = data.split_first() else {
        return;
    };
    let Ok(message) = decode_exact::<LdapMessage>(data) else {
        return;
    };
    let policy = Policy {
        read_only: false,
        denied_operations: vec![Operation::Compare],
        subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
        hidden_attributes: vec![String::from("member"), String::from("telephoneNumber")],
        denied_controls: vec![String::from("1.2.840.113556.1.4.417")],
    };
    let direction = if direction % 2 == 0 {
        Direction::ClientToServer
    } else {
        Direction::ServerToClient
    };
    if let Verdict::Rewrite(rewritten) = policy.check(direction, &message) {
        assert_eq!(
            rewritten.message_id, message.message_id,
            "a rewrite changed the message ID"
        );
        let bytes = encode_vec(&rewritten).unwrap_or_else(|e| panic!("a rewritten message does not encode: {e}"));
        let again: LdapMessage =
            decode_exact(&bytes).unwrap_or_else(|e| panic!("a rewritten message does not decode: {e}"));
        assert_eq!(
            policy.check(direction, &again),
            Verdict::Forward,
            "a rewritten message does not pass the policy: {again:?}"
        );
    }
}

/// Feeds bytes to the test server as a client would: it must neither panic nor hang.
pub fn server(data: &[u8]) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_time().build() else {
        return;
    };
    runtime.block_on(async {
        let directory = ironldap_server::Directory::new()
            .with_naming_context("DC=example,DC=com", [("objectClass", vec!["domain"])])
            .with_entry(
                "CN=Admin,DC=example,DC=com",
                [
                    ("objectClass", vec!["user"]),
                    ("sAMAccountName", vec!["admin"]),
                    ("userPassword", vec!["secret"]),
                    ("member", vec!["CN=a", "CN=b", "CN=c"]),
                ],
            )
            // A referral object (RFC 3296) and an entry below it, which only ManageDsaIT shows.
            .with_entry(
                "OU=Remote,DC=example,DC=com",
                [
                    ("objectClass", vec!["referral"]),
                    ("ref", vec!["ldap://remote.example.com/OU=Remote,DC=example,DC=com"]),
                ],
            )
            .with_entry("CN=Far,OU=Remote,DC=example,DC=com", [("objectClass", vec!["user"])]);
        // Kerberos next to NTLM, so that SPNEGO tokens also reach the Kerberos acceptor (any key will do: no
        // ticket decrypts, but every token is parsed).
        let config = ironldap_server::ServerConfig {
            max_value_range: 2,
            kerberos: Some(ironldap_server::KerberosService::new(
                "ldap/dc.example.com",
                "EXAMPLE.COM",
                vec![0x11; 32],
            )),
            ..ironldap_server::ServerConfig::default()
        };
        let server = ironldap_server::Server::new(directory, config);
        let (mut client, server_side) = tokio::io::duplex(64 * 1024);
        let serve = server.serve(server_side);
        let talk = async {
            let _ = client.write_all(data).await;
            let _ = client.shutdown().await;
            let mut sink = Vec::new();
            let _ = client.read_to_end(&mut sink).await;
        };
        let done = tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(serve, talk) }).await;
        assert!(done.is_ok(), "the server hangs on {} bytes", data.len());
    });
}

/// The server's side of a connection, scripted: once the client wrote `requests` messages (a server answers only
/// what it received), its reads return the fuzzed bytes in pieces (every other one after a `Pending`, so that the
/// requests hand the transport over), then the end; its writes go nowhere.
struct Scripted {
    data: Vec<u8>,
    position: usize,
    pending: bool,
    requests: usize,
    written: usize,
}

impl futures_util::io::AsyncRead for Scripted {
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buf: &mut [u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        self.pending = !self.pending;
        if self.pending || self.written < self.requests {
            cx.waker().wake_by_ref();
            return core::task::Poll::Pending;
        }
        // Pieces of 1 to 64 bytes, sized by the data itself.
        let rest = self.data.get(self.position..).unwrap_or_default();
        let piece = usize::from(rest.first().copied().unwrap_or(0) % 64) + 1;
        let n = piece.min(rest.len()).min(buf.len());
        if let (Some(target), Some(source)) = (buf.get_mut(..n), rest.get(..n)) {
            target.copy_from_slice(source);
        }
        self.position += n;
        core::task::Poll::Ready(Ok(n))
    }
}

impl futures_util::io::AsyncWrite for Scripted {
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
        buf: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        // Each message goes in one write.
        self.written += 1;
        core::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::task::Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::task::Poll::Ready(Ok(()))
    }
}

/// Feeds bytes to the async client as a server's responses, while four handles on its connection run requests at
/// once (message IDs 1 to 4: a search, who am I, a notification search read message by message, a modify), with a
/// small limit of unread bytes: it must neither panic nor hang, and every request must end.
pub fn client(data: &[u8]) {
    use ironldap_async::Client;
    use ironldap_pdu::{Change, ModifyOperation, ModifyRequest, PartialAttribute};

    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_time().build() else {
        return;
    };
    runtime.block_on(async {
        let stream = Scripted {
            data: data.to_vec(),
            position: 0,
            pending: false,
            requests: 4,
            written: 0,
        };
        let mut search = Client::new(stream);
        search.set_max_unread(512);
        let (mut who, mut watch, mut modify) = (search.new_handle(), search.new_handle(), search.new_handle());
        // Reads the notification search later (any handle reads a request by its message ID).
        let mut later = search.new_handle();
        let request = || SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, Filter::present("cn"));
        // The notification search reads one message, then nothing until the others ended: what comes for it
        // meanwhile waits, up to the limit.
        let watching = async {
            let id = watch.start_search(request(), Vec::new()).await?;
            let first = watch.next_response(id).await?;
            Ok::<_, ironldap_async::Error>((id, first))
        };
        let change = ModifyRequest {
            object: String::from("CN=Admin,DC=example,DC=com"),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("description", ["x"]),
            )],
        };
        let all = async {
            futures_util::future::join4(
                search.search(request(), Vec::new()),
                who.who_am_i(),
                watching,
                modify.modify(change, Vec::new()),
            )
            .await
        };
        let rest = async {
            let (searched, identity, watched, modified) = all.await;
            let mut read = Vec::new();
            if let Ok((id, first)) = &watched {
                let mut ended = matches!(first.protocol_op, ProtocolOp::SearchResultDone(_));
                for _ in 0..16 {
                    if ended {
                        break;
                    }
                    let message = later.next_response(*id).await;
                    ended = !matches!(&message, Ok(m) if !matches!(m.protocol_op, ProtocolOp::SearchResultDone(_)));
                    read.push(message);
                }
                if !ended {
                    let _ = later.abandon(*id).await;
                }
            }
            (searched, identity, watched.map(|_| read), modified)
        };
        let done = tokio::time::timeout(Duration::from_secs(10), rest).await;
        assert!(done.is_ok(), "the client hangs on {} bytes", data.len());
        // The connection is still usable, or fails cleanly, afterwards.
        drop((who, watch, modify, later));
        let _ = search.who_am_i().await;
    });
}
