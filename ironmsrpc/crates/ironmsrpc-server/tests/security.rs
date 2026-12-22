//! The security context of an association, with a provider that only numbers what the server sends.

#![allow(clippy::unwrap_used, clippy::panic, unused_crate_dependencies)]

use std::sync::Arc;

use ironmsrpc_connector::{ProtectedPdu, SecurityToken};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_pdu::{
    AuthLevel, AuthType, AuthVerifier, Bind, ContextElement, NDR20, Pdu, PduBody, PfcFlags, Request, SyntaxId, status,
};
use ironmsrpc_server::{
    Authenticator, CallInfo, ConnectionConfig, PipeEndpoint, PipeServer, ServerResult, ServerSecurityProvider, Service,
    Services, StubInput, StubOutput,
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

    fn token_size(&mut self) -> ServerResult<usize> {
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
