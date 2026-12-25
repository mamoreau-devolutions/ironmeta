//! The security context of an association, with a provider that only numbers what the server sends.

#![allow(clippy::unwrap_used, clippy::panic, unused_crate_dependencies)]

use std::sync::Arc;

use ironmsrpc_connector::{
    AuthPackage, Credentials, KdcClient, ProtectedPdu, SecurityProvider as _, SecurityToken, SspiProvider,
};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_pdu::{
    AuthLevel, AuthType, AuthVerifier, Bind, ContextElement, NDR20, Pdu, PduBody, PfcFlags, Request, SyntaxId, status,
};
use ironmsrpc_server::{
    Authenticator, CallInfo, ConnectionConfig, KerberosService, PipeEndpoint, PipeServer, ServerResult,
    ServerSecurityProvider, Service, Services, SspiAuthenticator, StubInput, StubOutput, User,
};

const INTERFACE: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const AUTH_CONTEXT: u32 = 79_231;

/// Every operation streams, and answers with its request.
struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        INTERFACE
    }

    fn call(&self, _: &CallInfo<'_>, _: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(stub.to_vec())
    }

    fn streams(&self, _: u16) -> bool {
        true
    }

    fn call_streaming(
        &self,
        _: &CallInfo<'_>,
        _: u16,
        input: &mut StubInput,
        output: &mut StubOutput,
    ) -> Result<(), u32> {
        output.send(input.by_ref().flatten().collect());
        Ok(())
    }
}

/// Its exchange takes two tokens from the client.
#[derive(Debug)]
struct TwoLegs;

impl Authenticator for TwoLegs {
    fn acceptor(&self, _: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        Some(Box::new(Numbering { sent: 0, legs: 2 }))
    }
}

#[derive(Debug)]
struct Numbers;

impl Authenticator for Numbers {
    fn acceptor(&self, _: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        Some(Box::new(Numbering { sent: 0, legs: 1 }))
    }
}

/// Its tokens are the numbers of the PDUs.
#[derive(Debug)]
struct Numbering {
    sent: u32,
    /// The client's tokens still to come.
    legs: u32,
}

impl ServerSecurityProvider for Numbering {
    fn auth_type(&self) -> AuthType {
        AuthType::WINNT
    }

    fn accept(&mut self, _: &[u8]) -> ServerResult<SecurityToken> {
        self.legs -= 1;
        Ok(SecurityToken {
            token: vec![0xAA; 4],
            complete: self.legs == 0,
        })
    }

    fn client_name(&self) -> Option<String> {
        None
    }

    fn token_size(&mut self, _level: AuthLevel) -> ServerResult<usize> {
        Ok(4)
    }

    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        pdu.token.copy_from_slice(&self.sent.to_le_bytes());
        self.sent += 1;
        Ok(())
    }

    fn unprotect(&mut self, _: ProtectedPdu<'_>) -> ServerResult<()> {
        Ok(())
    }
}

fn protected(call_id: u32, body: PduBody, flags: PfcFlags) -> Vec<u8> {
    let mut pdu = Pdu::new(call_id, body).with_flags(flags);
    pdu.auth = Some(AuthVerifier {
        auth_type: AuthType::WINNT,
        auth_level: AuthLevel::PKT_INTEGRITY,
        pad_length: 0,
        context_id: AUTH_CONTEXT,
        token: vec![0; 4],
    });
    encode_vec(&pdu).unwrap()
}

fn bind() -> Bind {
    Bind {
        contexts: vec![ContextElement::new(0, INTERFACE, vec![NDR20])],
        ..Bind::default()
    }
}

fn request(call_id: u32, context_id: u16, flags: PfcFlags) -> Vec<u8> {
    let request = Request {
        alloc_hint: 0,
        context_id,
        opnum: 0,
        object: None,
        stub_data: vec![0x55; 8],
    };
    protected(call_id, PduBody::Request(request), flags)
}

fn open() -> PipeServer {
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(Numbers));
    PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), config).open()
}

fn answers(pipe: &mut PipeServer) -> Vec<Pdu> {
    core::iter::from_fn(|| pipe.next_message())
        .map(|message| Pdu::decode(&mut ReadCursor::new(&message)).unwrap())
        .collect()
}

/// A call refused while another one streams: its fault was numbered before the fragments sent ahead of it, and the
/// client gave up the connection. And the answers name the security context as the client does.
#[test]
fn a_refused_call_is_numbered_when_it_is_answered() {
    let mut pipe = open();
    pipe.write(&protected(1, PduBody::Bind(bind()), PfcFlags::SINGLE_FRAG));
    pipe.write(&request(2, 0, PfcFlags::FIRST_FRAG));
    pipe.write(&request(3, 9, PfcFlags::SINGLE_FRAG));
    pipe.write(&request(2, 0, PfcFlags::LAST_FRAG));
    let answers = answers(&mut pipe);
    assert!(!pipe.is_closed());
    let mut numbers = Vec::new();
    for pdu in &answers {
        let auth = pdu.auth.as_ref().unwrap();
        match &pdu.body {
            PduBody::BindAck(_) => continue,
            PduBody::Response(_) => assert_eq!(pdu.call_id, 2),
            PduBody::Fault(fault) => assert_eq!((pdu.call_id, fault.status), (3, status::NCA_S_UNK_IF)),
            other => panic!("{other:?}"),
        }
        numbers.push(u32::from_le_bytes(auth.token.as_slice().try_into().unwrap()));
    }
    assert!(numbers.len() >= 2);
    assert!(numbers.is_sorted(), "sent out of order: {numbers:?}");
}

#[test]
fn answers_carry_the_auth_context_id_of_the_client() {
    let mut pipe = open();
    pipe.write(&protected(1, PduBody::Bind(bind()), PfcFlags::SINGLE_FRAG));
    pipe.write(&request(2, 0, PfcFlags::SINGLE_FRAG));
    pipe.write(&request(3, 9, PfcFlags::SINGLE_FRAG));
    let ids: Vec<u32> = answers(&mut pipe)
        .iter()
        .map(|pdu| pdu.auth.as_ref().unwrap().context_id)
        .collect();
    assert!(ids.len() >= 3);
    assert!(ids.iter().all(|&id| id == AUTH_CONTEXT), "{ids:?}");
}

/// An association that is not authenticated does not become so: the client was told its verifier was accepted.
#[test]
fn an_alter_context_cannot_start_authenticating() {
    let mut pipe = open();
    pipe.write(&encode_vec(&Pdu::new(1, PduBody::Bind(bind()))).unwrap());
    pipe.write(&protected(2, PduBody::AlterContext(bind()), PfcFlags::SINGLE_FRAG));
    match &answers(&mut pipe).pop().unwrap().body {
        PduBody::Fault(fault) => assert_eq!(fault.status, status::ERROR_ACCESS_DENIED),
        other => panic!("{other:?}"),
    }
}

/// The second leg of an exchange names the security context and the level of the first: one that names others was
/// taken for it, and the association went on at the first level.
#[test]
fn a_leg_of_another_context_is_refused() {
    let leg = |body, auth_level, context_id| {
        let mut pdu = Pdu::new(1, body).with_flags(PfcFlags::SINGLE_FRAG);
        pdu.auth = Some(AuthVerifier {
            auth_type: AuthType::WINNT,
            auth_level,
            pad_length: 0,
            context_id,
            token: vec![0; 4],
        });
        encode_vec(&pdu).unwrap()
    };
    for (level, context_id, accepted) in [
        (AuthLevel::PKT, 0, true),
        (AuthLevel::PKT_PRIVACY, 0, false),
        (AuthLevel::PKT, 5, false),
    ] {
        let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(TwoLegs));
        let mut pipe = PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), config).open();
        pipe.write(&leg(PduBody::Bind(bind()), AuthLevel::PKT, 0));
        pipe.write(&leg(PduBody::AlterContext(bind()), level, context_id));
        let answers = answers(&mut pipe);
        let altered = matches!(answers[1].body, PduBody::AlterContextResponse(_));
        assert_eq!(
            altered, accepted,
            "level {level:?}, context {context_id}: {:?}",
            answers[1].body
        );
    }
}

/// A MIC token of Kerberos is shorter than what sealing needs: the PDUs had 48 null bytes after it, which the C# port of
/// this server refused.
#[test]
fn kerberos_signs_with_a_token_of_its_size() {
    let credentials = Credentials::new("alice@EXAMPLE.COM", "Passw0rd!").with_package(AuthPackage::Kerberos);
    let mut client = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient)).unwrap();
    assert_eq!(client.token_size(AuthLevel::PKT_INTEGRITY).unwrap(), 28);
    let service = KerberosService::with_key("host/testserver", vec![1; 32]);
    let mut server = SspiAuthenticator::new("TESTSERVER", Vec::new())
        .with_kerberos(service)
        .acceptor(AuthType::GSS_KERBEROS)
        .unwrap();
    assert_eq!(server.token_size(AuthLevel::PKT_INTEGRITY).unwrap(), 28);
}

/// Signed PDUs under NTLM, raw or chosen through SPNEGO: SPNEGO signed the header alone, all with the number 0, so
/// that Windows refused them and this server took a stub that was altered or sent again.
#[test]
fn ntlm_signs_the_whole_pdu_and_numbers_it() {
    #[derive(Clone)]
    struct Parts([Vec<u8>; 4]);

    impl Parts {
        fn pdu(&mut self, sign_header: bool) -> ProtectedPdu<'_> {
            let [header, body, trailer, token] = &mut self.0;
            ProtectedPdu {
                header,
                body,
                trailer,
                token,
                sign_header,
                seal: false,
            }
        }
    }

    for (package, auth_type) in [
        (AuthPackage::Ntlm, AuthType::WINNT),
        (AuthPackage::Negotiate, AuthType::GSS_NEGOTIATE),
    ] {
        for sign_header in [true, false] {
            // What is changed in the second PDU: a part, or nothing and the first one is sent again.
            for altered in [Some(0), Some(1), Some(2), Some(3), None] {
                let credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!").with_package(package);
                let mut client = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient)).unwrap();
                let mut server = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")])
                    .acceptor(auth_type)
                    .unwrap();
                let mut reply: Option<Vec<u8>> = None;
                loop {
                    let sent = client.step(reply.as_deref()).unwrap();
                    if sent.token.is_empty() {
                        break;
                    }
                    let received = server.accept(&sent.token).unwrap();
                    if received.token.is_empty() {
                        break;
                    }
                    reply = Some(received.token);
                }

                let token = client.token_size(AuthLevel::PKT_INTEGRITY).unwrap();
                let mut send = |fill: u8| {
                    let mut parts = Parts([vec![fill; 24], vec![fill; 16], vec![fill; 8], vec![0; token]]);
                    client.protect(parts.pdu(sign_header)).unwrap();
                    parts
                };
                let (first, mut second) = (send(1), send(2));
                server.unprotect(first.clone().pdu(sign_header)).unwrap();
                match altered {
                    Some(part) => second.0[part][5] ^= 1,
                    None => second = first,
                }
                assert!(
                    server.unprotect(second.pdu(sign_header)).is_err(),
                    "{package:?}, header signing {sign_header}, altered {altered:?}"
                );
            }
        }
    }
}

/// The name that the server gives a client, if it lets it in.
fn log_in(package: AuthPackage, auth_type: AuthType, user: &str, password: &str) -> Option<String> {
    let users = vec![
        User::new("alice", "EXAMPLE", "Passw0rd!"),
        User::new("bob", "EXAMPLE", "first"),
        User::new("bob", "OTHER", "second"),
    ];
    let mut server = SspiAuthenticator::new("TESTSERVER", users).acceptor(auth_type).unwrap();
    let credentials = Credentials::new(user, password).with_package(package);
    let mut client = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient)).unwrap();
    let mut reply: Option<Vec<u8>> = None;
    loop {
        let sent = client.step(reply.as_deref()).ok()?;
        let answer = server.accept(&sent.token).ok()?;
        if answer.complete {
            return server.client_name();
        }
        reply = Some(answer.token);
    }
}

#[test]
fn ntlm_clients_may_leave_their_domain_out() {
    for (package, auth_type) in [
        (AuthPackage::Ntlm, AuthType::WINNT),
        (AuthPackage::Negotiate, AuthType::GSS_NEGOTIATE),
    ] {
        for (user, password, may) in [
            ("EXAMPLE\\alice", "Passw0rd!", true),
            ("alice", "Passw0rd!", true),
            ("alice", "wrong", false),
            ("OTHER\\alice", "Passw0rd!", false),
            ("nobody", "Passw0rd!", false),
            // Two users of the same name: without a domain, only the first.
            ("EXAMPLE\\bob", "first", true),
            ("OTHER\\bob", "second", true),
            ("bob", "first", true),
            ("EXAMPLE\\bob", "second", false),
            ("OTHER\\bob", "first", false),
            ("bob", "second", false),
        ] {
            let name = log_in(package, auth_type, user, password);
            assert_eq!(name.as_deref(), may.then_some(user), "{package:?} {user} {password}");
        }
    }
}
