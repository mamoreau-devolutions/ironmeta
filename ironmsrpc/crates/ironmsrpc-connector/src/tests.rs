use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_pdu::{
    AuthLevel, AuthType, AuthVerifier, BindAck, BindNak, BindTimeFeatures, ContextResult, Fault, NDR20, NDR64, Pdu,
    PduBody, PfcFlags, ProviderReason, RejectReason, Response, SyntaxId, VerificationTrailer, verification,
};

use crate::association::{Security, protect};
use crate::epm::{self, EptMapRequest, EptMapResponse, Tower};
use crate::security::{ProtectedPdu, SecurityProvider, SecurityToken};
use crate::{Association, BindConfig, BindStep, Binder, ConnectorError, ConnectorResult, Received};

const IFACE_A: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1234_5678,
        0x1234,
        0xABCD,
        [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB],
    ),
    1,
    0,
);
const IFACE_B: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x8765_4321,
        0x4321,
        0xDCBA,
        [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE],
    ),
    2,
    1,
);
const TOKEN_SIZE: usize = 16;

/// A toy security provider: a sequence-numbered FNV MAC, and XOR "sealing".
#[derive(Debug)]
struct MockProvider {
    auth_type: AuthType,
    /// Tokens to send at each step, with the token expected from the server before it.
    legs: Vec<(&'static [u8], &'static [u8], bool)>,
    leg: usize,
    send_seq: u64,
    recv_seq: u64,
}

impl MockProvider {
    /// NTLM-like: negotiate, then authenticate after the challenge (auth3).
    fn three_leg() -> Self {
        Self::new(
            AuthType::WINNT,
            vec![(b"", b"NEGOTIATE", false), (b"CHALLENGE", b"AUTHENTICATE", true)],
        )
    }

    /// GSS-like: two tokens each way, the last client token sent in an alter_context.
    fn four_leg() -> Self {
        Self::new(
            AuthType::GSS_NEGOTIATE,
            vec![
                (b"", b"AP-REQ", false),
                (b"AP-REP", b"MIC", false),
                (b"MIC-REPLY", b"", true),
            ],
        )
    }

    fn new(auth_type: AuthType, legs: Vec<(&'static [u8], &'static [u8], bool)>) -> Self {
        Self {
            auth_type,
            legs,
            leg: 0,
            send_seq: 0,
            recv_seq: 0,
        }
    }

    fn mac(seq: u64, pdu: &ProtectedPdu<'_>) -> [u8; TOKEN_SIZE] {
        let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
        let mut feed = |bytes: &[u8]| {
            for &b in bytes {
                hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3);
            }
        };
        feed(&seq.to_le_bytes());
        if pdu.sign_header {
            feed(pdu.header);
        }
        feed(pdu.body);
        if pdu.sign_header {
            feed(pdu.trailer);
        }
        let mut token = [0u8; TOKEN_SIZE];
        token[..8].copy_from_slice(&seq.to_le_bytes());
        token[8..].copy_from_slice(&hash.to_le_bytes());
        token
    }
}

impl SecurityProvider for MockProvider {
    fn auth_type(&self) -> AuthType {
        self.auth_type
    }

    fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SecurityToken> {
        let (expected, token, complete) = self.legs[self.leg];
        assert_eq!(server_token.unwrap_or_default(), expected, "leg {}", self.leg);
        self.leg += 1;
        Ok(SecurityToken {
            token: token.to_vec(),
            complete,
        })
    }

    fn token_size(&mut self, _level: AuthLevel) -> ConnectorResult<usize> {
        Ok(TOKEN_SIZE)
    }

    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        let mac = Self::mac(self.send_seq, &pdu);
        self.send_seq += 1;
        pdu.token.copy_from_slice(&mac);
        if pdu.seal {
            pdu.body.iter_mut().for_each(|b| *b ^= 0xA5);
        }
        Ok(())
    }

    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        if pdu.seal {
            pdu.body.iter_mut().for_each(|b| *b ^= 0xA5);
        }
        let mac = Self::mac(self.recv_seq, &pdu);
        self.recv_seq += 1;
        if pdu.token != mac {
            return Err(ConnectorError::protocol("bad signature"));
        }
        Ok(())
    }
}

fn bind_ack(results: Vec<ContextResult>) -> BindAck {
    BindAck {
        max_xmit_frag: 5840,
        max_recv_frag: 5840,
        assoc_group_id: 0x1AD0,
        secondary_address: String::from("135"),
        results,
    }
}

fn server_pdu(pdu: Pdu) -> Vec<u8> {
    encode_vec(&pdu).unwrap()
}

fn decode(bytes: &[u8]) -> Pdu {
    Pdu::decode(&mut ReadCursor::new(bytes)).unwrap()
}

/// Binds without authentication, the server answering as Windows does: NDR64 and both features.
fn bind_windows_like(config: BindConfig) -> Association {
    let mut binder = Binder::new(config).unwrap();
    let bind = decode(&binder.start().unwrap());
    let PduBody::Bind(bind) = bind.body else { panic!() };
    let results = bind
        .contexts
        .iter()
        .map(|c| match c.transfer_syntaxes[0] {
            NDR64 => ContextResult::accepted(NDR64),
            NDR20 => ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
            other => ContextResult::negotiate_ack(other.bind_time_features().unwrap()),
        })
        .collect();
    let ack = server_pdu(Pdu::new(1, PduBody::BindAck(bind_ack(results))));
    match binder.step(&ack).unwrap() {
        BindStep::Done {
            auth3: None,
            association,
        } => *association,
        other => panic!("{other:?}"),
    }
}

fn contexts_of(pdu: &Pdu) -> Vec<(u16, SyntaxId, Vec<SyntaxId>)> {
    let (PduBody::Bind(bind) | PduBody::AlterContext(bind)) = &pdu.body else {
        panic!("{pdu:?}")
    };
    bind.contexts
        .iter()
        .map(|c| (c.context_id, c.abstract_syntax, c.transfer_syntaxes.clone()))
        .collect()
}

#[test]
fn bind_offers_both_syntaxes_and_prefers_ndr64() {
    let mut binder = Binder::new(BindConfig::new(vec![IFACE_A, IFACE_B])).unwrap();
    let bind = decode(&binder.start().unwrap());
    assert_eq!(bind.call_id, 1);
    assert_eq!(bind.flags, PfcFlags::SINGLE_FRAG | PfcFlags::CONC_MPX);
    assert!(bind.auth.is_none());
    // The bind holds the first interface only.
    let btfn = SyntaxId::bind_time_feature_negotiation(BindTimeFeatures::all());
    assert_eq!(
        contexts_of(&bind),
        vec![
            (0, IFACE_A, vec![NDR20]),
            (1, IFACE_A, vec![NDR64]),
            (2, IFACE_A, vec![btfn]),
        ]
    );
    let ack = bind_ack(vec![
        ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
        ContextResult::accepted(NDR64),
        ContextResult::negotiate_ack(BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING),
    ]);
    // Then an alter_context adds the second.
    let BindStep::Send(pdus) = binder.step(&server_pdu(Pdu::new(1, PduBody::BindAck(ack)))).unwrap() else {
        panic!()
    };
    assert_eq!(pdus.len(), 1);
    let alter = decode(&pdus[0]);
    assert_eq!(alter.call_id, 1);
    assert_eq!(
        contexts_of(&alter),
        vec![(3, IFACE_B, vec![NDR20]), (4, IFACE_B, vec![NDR64])]
    );
    let response = bind_ack(vec![
        ContextResult::accepted(NDR20),
        ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
    ]);
    let BindStep::Done { auth3, association } = binder
        .step(&server_pdu(Pdu::new(1, PduBody::AlterContextResponse(response))))
        .unwrap()
    else {
        panic!()
    };
    assert!(auth3.is_none());
    assert_eq!(association.context(&IFACE_A).unwrap().context_id, 1);
    assert_eq!(association.context(&IFACE_A).unwrap().syntax, NdrSyntax::Ndr64);
    assert_eq!(association.context(&IFACE_B).unwrap().context_id, 3);
    assert_eq!(association.context(&IFACE_B).unwrap().syntax, NdrSyntax::Ndr20);
    assert_eq!(
        association.bind_time_features(),
        BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING
    );
    assert_eq!(association.assoc_group_id(), 0x1AD0);
    assert_eq!(association.secondary_address(), "135");
    assert_eq!(association.auth_level(), AuthLevel::NONE);
}

#[test]
fn rejected_additional_interface_is_left_out() {
    let mut binder = Binder::new(BindConfig::new(vec![IFACE_A, IFACE_B]).with_ndr64(false)).unwrap();
    binder.start().unwrap();
    let ack = bind_ack(vec![
        ContextResult::accepted(NDR20),
        ContextResult::negotiate_ack(BindTimeFeatures::all()),
    ]);
    let BindStep::Send(_) = binder.step(&server_pdu(Pdu::new(1, PduBody::BindAck(ack)))).unwrap() else {
        panic!()
    };
    let response = bind_ack(vec![ContextResult::rejected(
        ProviderReason::ABSTRACT_SYNTAX_NOT_SUPPORTED,
    )]);
    let BindStep::Done { association, .. } = binder
        .step(&server_pdu(Pdu::new(1, PduBody::AlterContextResponse(response))))
        .unwrap()
    else {
        panic!()
    };
    assert!(association.context(&IFACE_A).is_some());
    assert!(association.context(&IFACE_B).is_none());
}

#[test]
fn bind_without_ndr64_or_features() {
    let config = BindConfig {
        bind_time_features: BindTimeFeatures::empty(),
        ..BindConfig::new(vec![IFACE_A]).with_ndr64(false)
    };
    let mut binder = Binder::new(config).unwrap();
    let PduBody::Bind(bind) = decode(&binder.start().unwrap()).body else {
        panic!()
    };
    assert_eq!(bind.contexts.len(), 1);
    let ack = server_pdu(Pdu::new(
        1,
        PduBody::BindAck(bind_ack(vec![ContextResult::accepted(NDR20)])),
    ));
    let BindStep::Done { association, .. } = binder.step(&ack).unwrap() else {
        panic!()
    };
    assert_eq!(association.contexts()[0].syntax, NdrSyntax::Ndr20);
    assert!(association.bind_time_features().is_empty());
}

#[test]
fn bind_failures() {
    let mut binder = Binder::new(BindConfig::new(vec![IFACE_A])).unwrap();
    binder.start().unwrap();
    let nak = BindNak {
        reject_reason: RejectReason::AUTHENTICATION_TYPE_NOT_RECOGNIZED,
        versions: Vec::new(),
        extended_error: None,
    };
    let error = binder
        .step(&server_pdu(Pdu::new(1, PduBody::BindNak(nak))))
        .unwrap_err();
    assert!(matches!(
        error,
        ConnectorError::BindNak(RejectReason::AUTHENTICATION_TYPE_NOT_RECOGNIZED)
    ));

    let mut binder = Binder::new(BindConfig::new(vec![IFACE_A])).unwrap();
    binder.start().unwrap();
    let rejected = ContextResult::rejected(ProviderReason::ABSTRACT_SYNTAX_NOT_SUPPORTED);
    let ack = bind_ack(vec![
        rejected.clone(),
        rejected,
        ContextResult::negotiate_ack(BindTimeFeatures::all()),
    ]);
    let error = binder
        .step(&server_pdu(Pdu::new(1, PduBody::BindAck(ack))))
        .unwrap_err();
    assert!(matches!(error, ConnectorError::NoContextAccepted));

    // A result count that does not match the offer.
    let mut binder = Binder::new(BindConfig::new(vec![IFACE_A])).unwrap();
    binder.start().unwrap();
    let ack = bind_ack(vec![ContextResult::accepted(NDR20)]);
    assert!(matches!(
        binder.step(&server_pdu(Pdu::new(1, PduBody::BindAck(ack)))),
        Err(ConnectorError::Protocol(_))
    ));

    assert!(Binder::new(BindConfig::new(Vec::new())).is_err());
}

fn auth(auth_type: AuthType, token: &[u8]) -> AuthVerifier {
    AuthVerifier {
        auth_type,
        auth_level: AuthLevel::PKT_PRIVACY,
        pad_length: 0,
        context_id: 0,
        token: token.to_vec(),
    }
}

fn accept_ndr64() -> Vec<ContextResult> {
    vec![
        ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
        ContextResult::accepted(NDR64),
        ContextResult::negotiate_ack(BindTimeFeatures::all()),
    ]
}

#[test]
fn three_leg_authentication_ends_with_auth3() {
    let mut binder =
        Binder::with_security(BindConfig::new(vec![IFACE_A]), Box::new(MockProvider::three_leg())).unwrap();
    let bind = decode(&binder.start().unwrap());
    assert!(bind.flags.contains(PfcFlags::SUPPORT_HEADER_SIGN));
    let verifier = bind.auth.unwrap();
    assert_eq!(verifier.auth_type, AuthType::WINNT);
    assert_eq!(verifier.auth_level, AuthLevel::PKT_PRIVACY);
    assert_eq!(verifier.token, b"NEGOTIATE");

    let ack = Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64())))
        .with_flags(PfcFlags::SINGLE_FRAG | PfcFlags::SUPPORT_HEADER_SIGN)
        .with_auth(auth(AuthType::WINNT, b"CHALLENGE"));
    let BindStep::Done {
        auth3: Some(auth3),
        association,
    } = binder.step(&server_pdu(ack)).unwrap()
    else {
        panic!()
    };
    let auth3 = decode(&auth3);
    assert_eq!(auth3.call_id, 1);
    assert_eq!(auth3.body, PduBody::Auth3);
    assert_eq!(auth3.auth.unwrap().token, b"AUTHENTICATE");
    assert!(association.is_header_signed());
    assert_eq!(association.auth_level(), AuthLevel::PKT_PRIVACY);
}

#[test]
fn auth3_precedes_the_alter_context_of_another_interface() {
    let config = BindConfig::new(vec![IFACE_A, IFACE_B]);
    let mut binder = Binder::with_security(config, Box::new(MockProvider::three_leg())).unwrap();
    binder.start().unwrap();
    let ack = Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64()))).with_auth(auth(AuthType::WINNT, b"CHALLENGE"));
    let BindStep::Send(pdus) = binder.step(&server_pdu(ack)).unwrap() else {
        panic!()
    };
    assert_eq!(pdus.len(), 2);
    assert_eq!(decode(&pdus[0]).body, PduBody::Auth3);
    let alter = decode(&pdus[1]);
    // Interfaces are added without authentication: the association's security context covers them.
    assert!(alter.auth.is_none());
    assert_eq!(contexts_of(&alter)[0].1, IFACE_B);
    let response = bind_ack(vec![
        ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
        ContextResult::accepted(NDR64),
    ]);
    let BindStep::Done {
        auth3: None,
        association,
    } = binder
        .step(&server_pdu(Pdu::new(1, PduBody::AlterContextResponse(response))))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(association.context(&IFACE_B).unwrap().context_id, 4);
    assert_eq!(association.auth_level(), AuthLevel::PKT_PRIVACY);
}

#[test]
fn four_leg_authentication_uses_alter_context() {
    let config = BindConfig {
        header_signing: false,
        ..BindConfig::new(vec![IFACE_A])
    };
    let mut binder = Binder::with_security(config, Box::new(MockProvider::four_leg())).unwrap();
    let bind = decode(&binder.start().unwrap());
    assert!(!bind.flags.contains(PfcFlags::SUPPORT_HEADER_SIGN));
    assert_eq!(bind.auth.unwrap().token, b"AP-REQ");

    let ack =
        Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64()))).with_auth(auth(AuthType::GSS_NEGOTIATE, b"AP-REP"));
    let BindStep::Send(mut pdus) = binder.step(&server_pdu(ack)).unwrap() else {
        panic!()
    };
    assert_eq!(pdus.len(), 1);
    let alter = decode(&pdus.remove(0));
    let PduBody::AlterContext(body) = &alter.body else {
        panic!()
    };
    // Only the accepted context is presented again.
    assert_eq!(body.contexts.len(), 1);
    assert_eq!(body.contexts[0].context_id, 1);
    assert_eq!(body.contexts[0].transfer_syntaxes, vec![NDR64]);
    assert_eq!(body.assoc_group_id, 0x1AD0);
    assert_eq!(alter.auth.unwrap().token, b"MIC");

    let response = bind_ack(vec![ContextResult::accepted(NDR64)]);
    let response =
        Pdu::new(1, PduBody::AlterContextResponse(response)).with_auth(auth(AuthType::GSS_NEGOTIATE, b"MIC-REPLY"));
    let BindStep::Done {
        auth3: None,
        association,
    } = binder.step(&server_pdu(response)).unwrap()
    else {
        panic!()
    };
    // The bind_ack's choices stand.
    assert_eq!(association.context(&IFACE_A).unwrap().context_id, 1);
    assert!(!association.is_header_signed());
}

#[test]
fn unauthenticated_requests_are_fragmented() {
    let config = BindConfig {
        max_xmit_frag: 1432,
        ..BindConfig::new(vec![IFACE_A])
    };
    let mut association = bind_windows_like(config);
    assert_eq!(association.max_xmit_frag(), 1432);
    let stub: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    let call = association.request(1, 7, None, &stub).unwrap();
    assert_eq!(call.call_id, 2);
    assert_eq!(call.fragments.len(), 4);
    let mut reassembled = Vec::new();
    for (index, fragment) in call.fragments.iter().enumerate() {
        assert!(fragment.len() <= 1432);
        let pdu = decode(fragment);
        assert_eq!(pdu.call_id, 2);
        assert_eq!(pdu.is_first_frag(), index == 0);
        assert_eq!(pdu.is_last_frag(), index == 3);
        let PduBody::Request(request) = &pdu.body else { panic!() };
        assert_eq!(request.opnum, 7);
        assert_eq!(request.context_id, 1);
        assert_eq!(request.alloc_hint as usize, stub.len() - reassembled.len());
        reassembled.extend_from_slice(&request.stub_data);
    }
    assert_eq!(reassembled, stub);

    // Call IDs increase; an object UUID sets the flag.
    let object = Uuid::new(1, 2, 3, [4; 8]);
    let call = association.request(1, 0, Some(object), &[]).unwrap();
    assert_eq!(call.call_id, 3);
    let pdu = decode(&call.fragments[0]);
    assert!(
        pdu.flags
            .contains(PfcFlags::OBJECT_UUID | PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG)
    );
    assert!(matches!(
        association.request(9, 0, None, &[]),
        Err(ConnectorError::Protocol(_))
    ));
}

#[test]
fn responses_are_reassembled() {
    let mut association = bind_windows_like(BindConfig::new(vec![IFACE_A]));
    let call = association.request(1, 0, None, b"in").unwrap();
    let fragment = |flags, stub: &[u8]| {
        server_pdu(
            Pdu::new(
                call.call_id,
                PduBody::Response(Response {
                    alloc_hint: 0,
                    context_id: 1,
                    cancel_count: 0,
                    stub_data: stub.to_vec(),
                }),
            )
            .with_flags(flags),
        )
    };
    // A middle fragment before the first.
    assert!(association.receive(&fragment(PfcFlags::empty(), b"x")).is_err());
    assert_eq!(
        association.receive(&fragment(PfcFlags::FIRST_FRAG, b"hello ")).unwrap(),
        Received::Fragment { call_id: call.call_id }
    );
    assert_eq!(
        association
            .receive(&fragment(PfcFlags::empty(), b"fragmented "))
            .unwrap(),
        Received::Fragment { call_id: call.call_id }
    );
    assert_eq!(
        association.receive(&fragment(PfcFlags::LAST_FRAG, b"world")).unwrap(),
        Received::Response {
            call_id: call.call_id,
            context_id: 1,
            stub_data: b"hello fragmented world".to_vec(),
        }
    );
    assert_eq!(association.outstanding_calls(), 0);
    // The call is over.
    assert!(association.receive(&fragment(PfcFlags::SINGLE_FRAG, b"again")).is_err());

    let call = association.request(1, 0, None, b"in").unwrap();
    let fault = Fault {
        status: ironmsrpc_pdu::status::NCA_S_OP_RNG_ERROR,
        ..Fault::default()
    };
    assert_eq!(
        association
            .receive(&server_pdu(Pdu::new(call.call_id, PduBody::Fault(fault))))
            .unwrap(),
        Received::Fault {
            call_id: call.call_id,
            status: ironmsrpc_pdu::status::NCA_S_OP_RNG_ERROR,
        }
    );
    assert_eq!(association.outstanding_calls(), 0);
    assert_eq!(
        association
            .receive(&server_pdu(Pdu::new(0, PduBody::Shutdown)))
            .unwrap(),
        Received::Shutdown
    );
}

/// Binds with the three-leg mock and returns the association with the server's half of the security context.
fn bind_protected(level: AuthLevel, header_signing: bool, max_xmit_frag: u16) -> (Association, Security) {
    let config = BindConfig {
        max_xmit_frag,
        header_signing,
        ..BindConfig::new(vec![IFACE_A]).with_auth_level(level)
    };
    let mut binder = Binder::with_security(config, Box::new(MockProvider::three_leg())).unwrap();
    binder.start().unwrap();
    let mut flags = PfcFlags::SINGLE_FRAG;
    flags.set(PfcFlags::SUPPORT_HEADER_SIGN, header_signing);
    let ack = Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64())))
        .with_flags(flags)
        .with_auth(auth(AuthType::WINNT, b"CHALLENGE"));
    let BindStep::Done { association, .. } = binder.step(&server_pdu(ack)).unwrap() else {
        panic!()
    };
    let server = Security {
        provider: Box::new(MockProvider::three_leg()),
        level,
        sign_header: header_signing,
        offered_header_sign: header_signing,
        verification_trailer: true,
        token_size: TOKEN_SIZE,
    };
    (*association, server)
}

/// Unprotects a request as the server would and returns its PDU.
fn server_receive(server: &mut Security, mut fragment: Vec<u8>) -> Pdu {
    protect(server, &mut fragment, 24, false).unwrap();
    decode(&fragment)
}

fn server_response(server: &mut Security, call_id: u32, flags: PfcFlags, stub: &[u8]) -> Vec<u8> {
    let pad_length = AuthVerifier::pad_length_for(stub.len());
    let mut stub_data = stub.to_vec();
    stub_data.resize(stub.len() + usize::from(pad_length), 0);
    let pdu = Pdu::new(
        call_id,
        PduBody::Response(Response {
            alloc_hint: 0,
            context_id: 1,
            cancel_count: 0,
            stub_data,
        }),
    )
    .with_flags(flags)
    .with_auth(AuthVerifier {
        auth_type: AuthType::WINNT,
        auth_level: server.level,
        pad_length,
        context_id: 0,
        token: vec![0; TOKEN_SIZE],
    });
    let mut bytes = server_pdu(pdu);
    protect(server, &mut bytes, 24, true).unwrap();
    bytes
}

#[test]
fn sealed_calls_round_trip() {
    for header_signing in [true, false] {
        let (mut association, mut server) = bind_protected(AuthLevel::PKT_PRIVACY, header_signing, 1432);
        let stub: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
        let call = association.request(1, 3, None, &stub).unwrap();
        assert_eq!(call.fragments.len(), 3);
        let mut received = Vec::new();
        for fragment in &call.fragments {
            assert!(fragment.len() <= 1432);
            // Sealed on the wire.
            let PduBody::Request(on_wire) = decode(fragment).body else {
                panic!()
            };
            assert_ne!(&on_wire.stub_data[..16], &stub[received.len()..][..16]);
            let pdu = server_receive(&mut server, fragment.clone());
            let auth = pdu.auth.as_ref().unwrap();
            assert_eq!(auth.auth_level, AuthLevel::PKT_PRIVACY);
            if !pdu.is_last_frag() {
                assert_eq!(auth.pad_length, 0);
            }
            received.extend_from_slice(pdu.stub_data().unwrap());
        }
        // The stub, then the verification trailer of the first request.
        assert_eq!(&received[..stub.len()], &stub[..]);
        let (offset, trailer) = VerificationTrailer::find(&received).unwrap();
        assert_eq!(offset, stub.len());
        assert_eq!(trailer.bitmask.is_some(), header_signing);
        assert_eq!(trailer.pcontext, Some((IFACE_A, NDR64)));
        assert_eq!(trailer.header2.is_some(), !header_signing);

        let first = server_response(&mut server, call.call_id, PfcFlags::FIRST_FRAG, b"0123456789abcdefXYZ");
        assert!(matches!(
            association.receive(&first).unwrap(),
            Received::Fragment { .. }
        ));
        let last = server_response(&mut server, call.call_id, PfcFlags::LAST_FRAG, b"tail");
        let Received::Response { stub_data, .. } = association.receive(&last).unwrap() else {
            panic!()
        };
        assert_eq!(stub_data, b"0123456789abcdefXYZtail");
    }
}

/// The requests of a protected association and their verification trailers.
fn trailers(level: AuthLevel, header_signing: bool, stubs: &[usize]) -> Vec<Option<VerificationTrailer>> {
    let (mut association, mut server) = bind_protected(level, header_signing, 1432);
    stubs
        .iter()
        .map(|&len| {
            let stub: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let call = association.request(1, 5, None, &stub).unwrap();
            let mut received = Vec::new();
            let mut last = Vec::new();
            let count = call.fragments.len();
            for (index, fragment) in call.fragments.into_iter().enumerate() {
                let pdu = if level >= AuthLevel::PKT_INTEGRITY {
                    server_receive(&mut server, fragment)
                } else {
                    decode(&fragment)
                };
                let data = pdu.stub_data().unwrap();
                if index + 1 < count {
                    // Not padded: a multiple of the alignment, and no part of the trailer.
                    assert_eq!(data.len() % 16, 0);
                    assert!(VerificationTrailer::find(data).is_none());
                }
                received.extend_from_slice(data);
                last = data.to_vec();
            }
            assert_eq!(&received[..len], &stub[..]);
            let found = VerificationTrailer::find(&received);
            match &found {
                Some((offset, trailer)) => {
                    assert!(*offset >= len && *offset < len + 4);
                    // Whole in the last fragment.
                    assert!(last.windows(8).any(|w| w == verification::SIGNATURE));
                    if let Some(header) = trailer.header2 {
                        assert_eq!(header.call_id, call.call_id);
                        assert_eq!((header.context_id, header.opnum), (1, 5));
                        assert_eq!(header.data_representation, [0x10, 0, 0, 0]);
                    }
                }
                None => assert_eq!(received.len(), len),
            }
            found.map(|(_, trailer)| trailer)
        })
        .collect()
}

#[test]
fn verification_trailers() {
    let pcontext = Some((IFACE_A, NDR64));
    // With header signing: the bitmask and the context on the first request, nothing after.
    let signed = trailers(AuthLevel::PKT_PRIVACY, true, &[10, 10]);
    assert_eq!(
        signed[0],
        Some(VerificationTrailer {
            bitmask: Some(verification::CLIENT_SUPPORT_HEADER_SIGNING),
            pcontext,
            ..VerificationTrailer::default()
        })
    );
    assert_eq!(signed[1], None);

    // Without header signing: the header on every request, no bitmask.
    let unsigned = trailers(AuthLevel::PKT_INTEGRITY, false, &[10, 0]);
    let first = unsigned[0].as_ref().unwrap();
    assert_eq!((first.bitmask, first.pcontext), (None, pcontext));
    assert!(first.header2.is_some());
    let second = unsigned[1].as_ref().unwrap();
    assert_eq!(second.pcontext, None);
    assert!(second.header2.is_some());

    // Fragmented: a trailer that would straddle two fragments goes whole into the last one, the fragment before
    // it shorter. 2740 bytes of stub, 1376 per fragment: the trailer would start 12 bytes before the third.
    let fragmented = trailers(AuthLevel::PKT_PRIVACY, true, &[2740, 2750, 5000]);
    assert!(fragmented[0].is_some());

    // Nothing below packet integrity, which would not protect it.
    assert_eq!(trailers(AuthLevel::CONNECT, true, &[10]), [None]);
}

#[test]
fn verification_trailer_disabled() {
    let config = BindConfig {
        verification_trailer: false,
        ..BindConfig::new(vec![IFACE_A]).with_auth_level(AuthLevel::PKT_PRIVACY)
    };
    let mut binder = Binder::with_security(config, Box::new(MockProvider::three_leg())).unwrap();
    binder.start().unwrap();
    let ack = Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64())))
        .with_flags(PfcFlags::SINGLE_FRAG | PfcFlags::SUPPORT_HEADER_SIGN)
        .with_auth(auth(AuthType::WINNT, b"CHALLENGE"));
    let BindStep::Done { mut association, .. } = binder.step(&server_pdu(ack)).unwrap() else {
        panic!()
    };
    let mut server = Security {
        provider: Box::new(MockProvider::three_leg()),
        level: AuthLevel::PKT_PRIVACY,
        sign_header: true,
        offered_header_sign: true,
        verification_trailer: false,
        token_size: TOKEN_SIZE,
    };
    let call = association.request(1, 3, None, b"0123456789").unwrap();
    let pdu = server_receive(&mut server, call.fragments[0].clone());
    assert_eq!(pdu.stub_data().unwrap(), b"0123456789");
}

#[test]
fn protected_responses_are_checked() {
    let (mut association, mut server) = bind_protected(AuthLevel::PKT_INTEGRITY, true, 5840);
    let call = association.request(1, 3, None, b"request").unwrap();
    let pdu = server_receive(&mut server, call.fragments[0].clone());
    // Signed, not sealed.
    let PduBody::Request(request) = pdu.body else { panic!() };
    assert_eq!(&request.stub_data[..7], b"request");

    // A tampered response.
    let mut response = server_response(&mut server, call.call_id, PfcFlags::SINGLE_FRAG, b"response");
    response[24] ^= 1;
    assert!(association.receive(&response).is_err());

    // An unprotected response: a downgrade.
    let call = association.request(1, 3, None, b"request").unwrap();
    let plain = Pdu::new(
        call.call_id,
        PduBody::Response(Response {
            context_id: 1,
            stub_data: b"response".to_vec(),
            ..Response::default()
        }),
    );
    assert!(matches!(
        association.receive(&server_pdu(plain)),
        Err(ConnectorError::Protocol(_))
    ));
}

#[test]
fn alter_context_adds_interfaces() {
    let mut association = bind_windows_like(BindConfig::new(vec![IFACE_A]));
    let alter = decode(&association.alter_context(IFACE_B, true).unwrap());
    assert_eq!(alter.call_id, 2);
    let PduBody::AlterContext(body) = &alter.body else {
        panic!()
    };
    // The bind used context IDs 0 to 2.
    let ids: Vec<_> = body.contexts.iter().map(|c| c.context_id).collect();
    assert_eq!(ids, vec![3, 4]);
    assert!(association.alter_context(IFACE_B, true).is_err());

    let response = bind_ack(vec![
        ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
        ContextResult::accepted(NDR64),
    ]);
    let received = association
        .receive(&server_pdu(Pdu::new(2, PduBody::AlterContextResponse(response))))
        .unwrap();
    let Received::ContextsAltered(added) = received else {
        panic!()
    };
    assert_eq!(added.len(), 1);
    assert_eq!(association.context(&IFACE_B).unwrap().context_id, 4);
    assert_eq!(association.contexts().len(), 2);

    // The next call ID follows the alter_context's.
    assert_eq!(association.request(4, 0, None, &[]).unwrap().call_id, 3);
}

#[test]
fn tower_round_trip() {
    let drsuapi = SyntaxId::new(
        Uuid::new(
            0xE351_4235,
            0x4B06,
            0x11D1,
            [0xAB, 0x04, 0x00, 0xC0, 0x4F, 0xC2, 0xDC, 0xD2],
        ),
        4,
        0,
    );
    let tower = Tower::ncacn_ip_tcp(drsuapi);
    let bytes = tower.to_bytes();
    assert_eq!(bytes.len(), 75);
    assert_eq!(&bytes[..5], &[5, 0, 19, 0, 0x0D]);
    assert_eq!(Tower::from_bytes(&bytes).unwrap(), tower);
    assert_eq!(tower.interface(), Some(drsuapi));
    assert_eq!(tower.tcp_port(), Some(0));
    assert!(Tower::from_bytes(&bytes[..40]).is_err());

    let mut np = Tower::ncacn_np(drsuapi);
    np.floors[3].rhs = b"\\PIPE\\lsass\0".to_vec();
    np.floors[4].rhs = b"\\\\DC\0".to_vec();
    let np = Tower::from_bytes(&np.to_bytes()).unwrap();
    assert_eq!(np.pipe_name().as_deref(), Some("\\PIPE\\lsass"));
    assert_eq!(np.netbios_name().as_deref(), Some("\\\\DC"));
}

#[test]
fn ept_map_request_ndr20() {
    let stub = EptMapRequest::tcp(epm::EPM).to_stub(NdrSyntax::Ndr20).unwrap();
    assert_eq!(stub.len(), 132);
    // Object: a full pointer to the nil UUID.
    assert_eq!(&stub[..4], &0x0002_0000u32.to_le_bytes());
    assert_eq!(&stub[4..20], &[0; 16]);
    // Map tower: referent, conformance, length, octets, then padding.
    assert_eq!(&stub[20..24], &0x0002_0004u32.to_le_bytes());
    assert_eq!(&stub[24..28], &75u32.to_le_bytes());
    assert_eq!(&stub[28..32], &75u32.to_le_bytes());
    assert_eq!(
        Tower::from_bytes(&stub[32..107]).unwrap(),
        Tower::ncacn_ip_tcp(epm::EPM)
    );
    // Context handle, max_towers.
    assert_eq!(&stub[108..128], &[0; 20]);
    assert_eq!(&stub[128..], &4u32.to_le_bytes());
}

#[test]
fn ept_map_response() {
    use ironmsrpc_ndr::{ConformantVaryingArray, Full, NdrEncoder};

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut tower = Tower::ncacn_ip_tcp(epm::EPM);
        tower.floors[3].rhs = 49_667u16.to_be_bytes().to_vec();
        tower.floors[4].rhs = vec![192, 0, 2, 3];
        let handle = ContextHandle {
            attributes: 0,
            uuid: Uuid::new(9, 8, 7, [6; 8]),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&handle).unwrap();
        e.write_value(&1u32).unwrap();
        let mut towers = ConformantVaryingArray::new(vec![Full::new(Some(epm::TwrT::from(&tower)))]);
        towers.max_count = 4;
        e.write_value(&towers).unwrap();
        e.write_value(&0u32).unwrap();
        let response = EptMapResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.entry_handle, handle);
        assert_eq!(response.status, 0);
        assert_eq!(response.towers.len(), 1);
        assert_eq!(response.towers[0].tcp_port(), Some(49_667));
        assert_eq!(response.towers[0].ipv4(), Some(std::net::Ipv4Addr::new(192, 0, 2, 3)));
    }
}

#[test]
fn abandoned_calls() {
    // Sealed, with KEEP_CONNECTION_ON_ORPHAN negotiated: an orphaned PDU, and the late answer is discarded while
    // the next one goes through (unsealed in order).
    let (mut association, mut server) = bind_protected(AuthLevel::PKT_PRIVACY, true, 5840);
    assert!(
        association
            .bind_time_features()
            .contains(BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN)
    );
    let first = association.request(1, 3, None, b"first").unwrap();
    let second = association.request(1, 3, None, b"second").unwrap();
    for fragment in first.fragments.iter().chain(&second.fragments) {
        server_receive(&mut server, fragment.clone());
    }
    let orphaned = decode(&association.orphan(first.call_id).unwrap());
    assert_eq!(orphaned.call_id, first.call_id);
    assert_eq!(orphaned.body, PduBody::Orphaned);
    assert!(orphaned.auth.is_none());
    assert_eq!(association.outstanding_calls(), 1);
    // Abandoning it again, or an unknown call, does nothing.
    assert_eq!(association.orphan(first.call_id), None);
    assert_eq!(association.orphan(999), None);

    let late = server_response(&mut server, first.call_id, PfcFlags::FIRST_FRAG, b"late, first part");
    assert_eq!(
        association.receive(&late).unwrap(),
        Received::Fragment { call_id: first.call_id }
    );
    let late = server_response(&mut server, first.call_id, PfcFlags::LAST_FRAG, b"late, end");
    assert!(matches!(association.receive(&late).unwrap(), Received::Fragment { .. }));
    let answer = server_response(&mut server, second.call_id, PfcFlags::SINGLE_FRAG, b"answer");
    assert_eq!(
        association.receive(&answer).unwrap(),
        Received::Response {
            call_id: second.call_id,
            context_id: 1,
            stub_data: b"answer".to_vec()
        }
    );
    // A fault for an abandoned call is discarded too.
    let third = association.request(1, 3, None, b"third").unwrap();
    association.orphan(third.call_id).unwrap();
    let fault = Pdu::new(
        third.call_id,
        PduBody::Fault(Fault {
            context_id: 1,
            status: 5,
            ..Fault::default()
        }),
    )
    .with_flags(PfcFlags::SINGLE_FRAG);
    assert!(matches!(
        association.receive(&server_pdu(fault)).unwrap(),
        Received::Fragment { .. }
    ));
    assert_eq!(association.outstanding_calls(), 0);

    // Without the feature, no orphaned PDU: the server answers, and the answer is discarded.
    let config = BindConfig {
        bind_time_features: BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING,
        ..BindConfig::new(vec![IFACE_A])
    };
    let mut association = bind_windows_like(config);
    let call = association.request(1, 3, None, b"x").unwrap();
    assert_eq!(association.orphan(call.call_id), None);
    let late = Pdu::new(
        call.call_id,
        PduBody::Response(Response {
            context_id: 1,
            stub_data: b"late".to_vec(),
            ..Response::default()
        }),
    )
    .with_flags(PfcFlags::SINGLE_FRAG);
    assert!(matches!(
        association.receive(&server_pdu(late)).unwrap(),
        Received::Fragment { .. }
    ));
}

/// The length of a KDC's reply comes before anything is authenticated: 4 GiB used to be allocated for it.
/// On TCP, as `KdcClient` opens its connections itself.
#[test]
fn a_kdc_reply_has_a_limit() {
    use std::io::{Read as _, Write as _};

    use crate::sspi::network_client::NetworkClient as _;
    use crate::sspi::{NetworkProtocol, NetworkRequest};

    let kdc = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = kdc.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = kdc.accept().unwrap();
        stream.read_exact(&mut [0; 5]).unwrap();
        stream.write_all(&u32::MAX.to_be_bytes()).unwrap();
    });
    let request = NetworkRequest {
        protocol: NetworkProtocol::Tcp,
        url: format!("tcp://127.0.0.1:{port}").parse().unwrap(),
        data: vec![0, 0, 0, 1, 0],
    };
    let error = crate::KdcClient.send(&request).unwrap_err();
    assert!(error.to_string().contains("too long"), "{error}");
    server.join().unwrap();
}

/// A name with an address that does not answer before the one that does: only the first was tried. And UDP to an IPv6
/// address, sent from an IPv4 socket, never left.
#[test]
fn the_kdc_is_reached_at_any_of_its_addresses() {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, ToSocketAddrs as _, UdpSocket};

    use crate::sspi::network_client::NetworkClient as _;
    use crate::sspi::{NetworkProtocol, NetworkRequest};

    let request = |protocol, url: String| NetworkRequest {
        protocol,
        url: url.parse().unwrap(),
        data: vec![0, 0, 0, 1, 7],
    };

    // Listening at the last address of `localhost` alone, where it has two (::1 and 127.0.0.1).
    let last = ("localhost", 0).to_socket_addrs().unwrap().last().unwrap();
    let kdc = TcpListener::bind(last).unwrap();
    let port = kdc.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut stream, _) = kdc.accept().unwrap();
        stream.read_exact(&mut [0; 5]).unwrap();
        stream.write_all(&[0, 0, 0, 2, 8, 9]).unwrap();
    });
    let reply = crate::KdcClient.send(&request(NetworkProtocol::Tcp, format!("tcp://localhost:{port}")));
    assert_eq!(reply.unwrap(), [0, 0, 0, 2, 8, 9]);

    let Ok(kdc) = UdpSocket::bind("[::1]:0") else {
        return; // No IPv6 here.
    };
    let port = kdc.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (_, client) = kdc.recv_from(&mut [0; 16]).unwrap();
        kdc.send_to(&[8, 9], client).unwrap();
    });
    let reply = crate::KdcClient.send(&request(NetworkProtocol::Udp, format!("udp://[::1]:{port}")));
    assert_eq!(reply.unwrap(), [0, 0, 0, 2, 8, 9]);
}

/// The server ends the exchange while the client's side still waits, as SPNEGO does for the MIC of the mechanisms:
/// the bind went on without that check.
#[test]
fn an_authentication_cut_short_is_refused() {
    let mut binder = Binder::with_security(BindConfig::new(vec![IFACE_A]), Box::new(MockProvider::four_leg())).unwrap();
    binder.start().unwrap();
    let ack =
        Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64()))).with_auth(auth(AuthType::GSS_NEGOTIATE, b"AP-REP"));
    assert!(matches!(binder.step(&server_pdu(ack)).unwrap(), BindStep::Send(_)));
    let response = bind_ack(vec![ContextResult::accepted(NDR64)]);
    let response = Pdu::new(1, PduBody::AlterContextResponse(response));
    assert!(binder.step(&server_pdu(response)).is_err());
}

/// A token that comes after the last leg goes to no provider: it is an error of the server.
#[test]
fn an_authentication_that_goes_on_is_refused() {
    let provider = MockProvider::new(
        AuthType::GSS_NEGOTIATE,
        vec![(b"", b"AP-REQ", false), (b"AP-REP", b"MIC", true)],
    );
    let mut binder = Binder::with_security(BindConfig::new(vec![IFACE_A]), Box::new(provider)).unwrap();
    binder.start().unwrap();
    let ack =
        Pdu::new(1, PduBody::BindAck(bind_ack(accept_ndr64()))).with_auth(auth(AuthType::GSS_NEGOTIATE, b"AP-REP"));
    assert!(matches!(binder.step(&server_pdu(ack)).unwrap(), BindStep::Send(_)));
    let response = bind_ack(vec![ContextResult::accepted(NDR64)]);
    let response =
        Pdu::new(1, PduBody::AlterContextResponse(response)).with_auth(auth(AuthType::GSS_NEGOTIATE, b"MORE"));
    let refused = binder.step(&server_pdu(response)).unwrap_err().to_string();
    assert!(refused.contains("after its end"), "{refused}");
}
