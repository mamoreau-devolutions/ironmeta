//! A session between the client and the server of this crate, without a network.

use std::sync::Arc;

use ironldap_adws::AdwsError;
use ironldap_adws::framing::Record;
use ironldap_adws::negotiate::MAX_DATA;
use ironldap_adws::operations::{Service, get};
use ironldap_adws::session::{ClientSession, Incoming, Progress, ServerSession, SessionLimits};
use ironldap_adws::soap::Message;
use ironldap_adws::xml::Element;
use ironldap_connector::acceptor::{Acceptor, AuthPackage, NtlmUser};
use ironldap_connector::{Credentials, KdcClient, Negotiation, SspiPackage};

const PASSWORD: &str = "Sample-Passw0rd";

fn start(password: &str) -> (ClientSession, ServerSession, Vec<u8>) {
    let mut credentials = Credentials::new("alice", password);
    credentials.package = SspiPackage::Ntlm;
    credentials.domain = Some("EXAMPLE".to_owned());
    let negotiation =
        Negotiation::new(&credentials, "host/dc.example.com", "CLIENT", Arc::new(KdcClient)).expect("a negotiation");
    assert!(!negotiation.is_complete());
    let users = [NtlmUser::new("alice", PASSWORD)];
    let acceptor = Acceptor::new("DC", "EXAMPLE", &users, None).expect("an acceptor");
    let via = Service::Resource.address("dc.example.com", 9389);
    let (client, first) = ClientSession::new(&via, negotiation, SessionLimits::default()).expect("a session");
    (client, ServerSession::new(acceptor, SessionLimits::default()), first)
}

/// Opens the session, with each side given the bytes of the other one `step` at a time.
fn open(password: &str, step: usize) -> Result<(ClientSession, ServerSession), Box<(AdwsError, AdwsError)>> {
    let (mut client, mut server, mut to_server) = start(password);
    let mut to_client = Vec::new();
    let (mut client_open, mut server_open) = (false, false);
    for _ in 0..100_000 {
        if client_open && server_open {
            return Ok((client, server));
        }
        let len = to_server.len().min(step);
        server.receive(&to_server.drain(..len).collect::<Vec<_>>());
        match server.advance() {
            Ok(Progress::Send(bytes)) => to_client.extend(bytes),
            Ok(Progress::Receive) => {}
            Ok(Progress::Open) => server_open = true,
            Err(error) => {
                client.receive(&ServerSession::refusal(&error).expect("a refusal"));
                return Err(Box::new((client.advance().expect_err("refused"), error)));
            }
        }
        let len = to_client.len().min(step);
        client.receive(&to_client.drain(..len).collect::<Vec<_>>());
        match client.advance().expect("the client") {
            Progress::Send(bytes) => to_server.extend(bytes),
            Progress::Receive => {}
            Progress::Open => client_open = true,
        }
    }
    panic!("the session does not open");
}

#[test]
fn opens_and_exchanges_messages() {
    for step in [1, 7, usize::MAX] {
        let (client, server) = open(PASSWORD, step).expect("open");
        assert_eq!(
            server.via(),
            "net.tcp://dc.example.com:9389/ActiveDirectoryWebServices/Windows/Resource"
        );
        let identity = server.client().expect("a client");
        assert!(identity.account.eq_ignore_ascii_case("alice"), "{identity:?}");
        assert_eq!(identity.package, AuthPackage::Ntlm);
        let mut client = client.into_channel().expect("open");
        let mut server = server.into_channel().expect("open");

        // The second message refers to the strings of the first one.
        let to = Service::Resource.address("dc.example.com", 9389);
        let mut lengths = Vec::new();
        for id in ["urn:uuid:1", "urn:uuid:2"] {
            let request = get(&to, id, 389, "", &["cn".to_owned()], &[]).expect("a request");
            let bytes = client.message(&request.to_element()).expect("encode");
            lengths.push(bytes.len());
            server.receive(&bytes);
            let Some(Incoming::Message(message)) = server.read().expect("read") else {
                panic!("no message");
            };
            let received = Message::from_element(&message).expect("a message");
            assert_eq!(received.message_id.as_deref(), Some(id));
            assert_eq!(received.to, to);
            assert_eq!(received.header("instance").expect("a header").text(), "ldap:389");
            assert_eq!(server.read().expect("read"), None);
        }
        assert!(lengths[1] < lengths[0], "{lengths:?}");

        // More than one frame holds.
        let large = Element::new("", "", "large").with_text(vec![7_u8; 3 * MAX_DATA]);
        let bytes = server.message(&large).expect("encode");
        let (start, end) = bytes.split_at(bytes.len() / 2);
        client.receive(start);
        assert_eq!(client.read().expect("read"), None);
        client.receive(end);
        assert_eq!(client.read().expect("read"), Some(Incoming::Message(large)));

        client.receive(&server.record(&Record::End).expect("encode"));
        assert_eq!(client.read().expect("read"), Some(Incoming::End));
    }
}

#[test]
fn refuses_a_wrong_password() {
    let (client, server) = *open("another", usize::MAX).expect_err("refused");
    assert!(matches!(client, AdwsError::Refused(0x8009_030C)), "{client:?}");
    assert!(matches!(server, AdwsError::Connector(_)), "{server:?}");
}

#[test]
fn stops_at_what_is_not_expected() {
    let fails = |bytes: &[u8]| {
        let (mut client, _, _) = start(PASSWORD);
        client.receive(bytes);
        let error = client.advance().expect_err("an error");
        client.advance().expect_err("the session stays failed");
        error
    };
    let uri = "http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound";
    let mut fault = Vec::new();
    Record::Fault(uri).write(&mut fault).expect("encode");
    assert!(matches!(fails(&fault), AdwsError::Framing(found) if found == uri));
    // The server goes on without the protection.
    assert!(matches!(fails(&[0x0B]), AdwsError::Protocol(_)));

    // The server ends the authentication before the client knows it.
    let (mut client, _, _) = start(PASSWORD);
    client.receive(&[0x0A]);
    assert!(matches!(client.advance().expect("a token"), Progress::Send(_)));
    client.receive(&[0x14, 1, 0, 0, 0]);
    assert!(matches!(client.advance(), Err(AdwsError::Protocol(_))));

    // A message larger than the limit, and one that was changed on the way.
    let (client, server) = open(PASSWORD, usize::MAX).expect("open");
    let (mut client, mut server) = (
        client.into_channel().expect("open"),
        server.into_channel().expect("open"),
    );
    let bytes = client
        .record(&Record::SizedEnvelope(&vec![0; SessionLimits::default().message + 1]))
        .expect("encode");
    server.receive(&bytes);
    server.read().expect_err("too large");
    let (client, server) = open(PASSWORD, usize::MAX).expect("open");
    let (mut client, mut server) = (
        client.into_channel().expect("open"),
        server.into_channel().expect("open"),
    );
    let mut bytes = client.record(&Record::End).expect("encode");
    *bytes.last_mut().expect("bytes") ^= 1;
    server.receive(&bytes);
    server.read().expect_err("changed");
}
