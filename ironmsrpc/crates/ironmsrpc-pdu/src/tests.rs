use ironmsrpc_core::{ReadCursor, decode_exact, encode_vec};

use crate::{
    AuthLevel, AuthType, AuthVerifier, Bind, BindAck, BindNak, BindTimeFeatures, ContextElement, ContextResult, Decode,
    Fault, NDR20, NDR64, PacketType, Pdu, PduBody, PfcFlags, ProviderReason, RejectReason, Request, Response, SyntaxId,
    Uuid, Version, frame_len, status,
};

/// The endpoint mapper interface, `e1af8308-5d1f-11c9-91a4-08002b14a0fa` version 3.0.
const EPM: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xE1AF_8308,
        0x5D1F,
        0x11C9,
        [0x91, 0xA4, 0x08, 0x00, 0x2B, 0x14, 0xA0, 0xFA],
    ),
    3,
    0,
);

fn round_trip(pdu: &Pdu) -> Vec<u8> {
    let bytes = encode_vec(pdu).expect("encode");
    assert_eq!(frame_len(&bytes), Ok(Some(bytes.len())));
    let decoded: Pdu = decode_exact(&bytes).expect("decode");
    assert_eq!(&decoded, pdu);
    bytes
}

#[test]
fn bind_known_vector() {
    let pdu = Pdu::new(
        1,
        PduBody::Bind(Bind {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0,
            contexts: vec![ContextElement::new(0, EPM, vec![NDR20])],
        }),
    );
    #[rustfmt::skip]
    let expected = [
        0x05, 0x00, 0x0B, 0x03, 0x10, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0xB8, 0x10, 0xB8, 0x10, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, // n_context_elem
        0x00, 0x00, 0x01, 0x00, // p_cont_id, n_transfer_syn
        0x08, 0x83, 0xAF, 0xE1, 0x1F, 0x5D, 0xC9, 0x11, 0x91, 0xA4, 0x08, 0x00, 0x2B, 0x14, 0xA0, 0xFA,
        0x03, 0x00, 0x00, 0x00,
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
        0x02, 0x00, 0x00, 0x00,
    ];
    assert_eq!(round_trip(&pdu), expected);
}

#[test]
fn bind_ack_known_vector() {
    let pdu = Pdu::new(
        1,
        PduBody::BindAck(BindAck {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0x0000_53F0,
            secondary_address: "135".to_owned(),
            results: vec![ContextResult::accepted(NDR20)],
        }),
    );
    #[rustfmt::skip]
    let expected = [
        0x05, 0x00, 0x0C, 0x03, 0x10, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0xB8, 0x10, 0xB8, 0x10, 0xF0, 0x53, 0x00, 0x00,
        0x04, 0x00, b'1', b'3', b'5', 0x00, // sec_addr
        0x00, 0x00, // padding to 4
        0x01, 0x00, 0x00, 0x00, // n_results
        0x00, 0x00, 0x00, 0x00, // acceptance
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
        0x02, 0x00, 0x00, 0x00,
    ];
    assert_eq!(round_trip(&pdu), expected);

    // An alter_context_resp has an empty secondary address.
    let pdu = Pdu::new(
        2,
        PduBody::AlterContextResponse(BindAck {
            results: vec![ContextResult::rejected(ProviderReason::ABSTRACT_SYNTAX_NOT_SUPPORTED)],
            ..BindAck::default()
        }),
    );
    let bytes = round_trip(&pdu);
    assert_eq!(&bytes[24..32], &[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(bytes.len(), 32 + 24);
}

#[test]
fn bind_time_feature_negotiation() {
    let offered = BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING | BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN;
    let bind = Bind {
        contexts: vec![
            ContextElement::new(0, EPM, vec![NDR20]),
            ContextElement::new(1, EPM, vec![NDR64]),
            ContextElement::bind_time_feature_negotiation(2, EPM, offered),
        ],
        ..Bind::default()
    };
    assert_eq!(bind.bind_time_features(), Some(offered));
    let syntax = SyntaxId::bind_time_feature_negotiation(offered);
    assert_eq!(syntax.uuid.to_string(), "6cb71c2c-9812-4540-0300-000000000000");
    let bytes = round_trip(&Pdu::new(1, PduBody::Bind(bind)));
    // The last transfer syntax.
    assert_eq!(
        &bytes[bytes.len() - 20..],
        &[
            0x2C, 0x1C, 0xB7, 0x6C, 0x12, 0x98, 0x40, 0x45, 0x03, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0
        ]
    );
    assert_eq!(NDR64.ndr_syntax(), Some(ironmsrpc_ndr::NdrSyntax::Ndr64));
    assert_eq!(syntax.ndr_syntax(), None);
    assert_eq!(NDR20.bind_time_features(), None);

    let ack = BindAck {
        secondary_address: "49671".to_owned(),
        results: vec![
            ContextResult::accepted(NDR20),
            ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
            ContextResult::negotiate_ack(BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN),
        ],
        ..BindAck::default()
    };
    assert_eq!(
        ack.bind_time_features(),
        Some(BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN)
    );
    assert!(ack.results[0].is_accepted());
    let bytes = round_trip(&Pdu::new(1, PduBody::BindAck(ack)));
    // result negotiate_ack (3), reason = the response bitmask, nil transfer syntax.
    assert_eq!(&bytes[bytes.len() - 24..bytes.len() - 20], &[3, 0, 2, 0]);
    assert!(bytes[bytes.len() - 20..].iter().all(|&b| b == 0));
}

#[test]
fn bind_nak() {
    let nak = BindNak {
        reject_reason: RejectReason::PROTOCOL_VERSION_NOT_SUPPORTED,
        versions: vec![Version { major: 5, minor: 0 }],
        extended_error: None,
    };
    let bytes = round_trip(&Pdu::new(1, PduBody::BindNak(nak.clone())));
    assert_eq!(&bytes[16..], &[4, 0, 1, 5, 0]);

    let with_error = BindNak {
        extended_error: Some(vec![1, 2, 3, 4]),
        ..nak
    };
    let bytes = round_trip(&Pdu::new(1, PduBody::BindNak(with_error)));
    assert_eq!(&bytes[21..24], &[0, 0, 0]);
    assert_eq!(&bytes[24..28], &[0x20, 0x03, 0x74, 0x90]);

    // The signature right after the versions, without padding.
    let mut bytes = vec![0x05, 0x00, 0x0D, 0x03, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0];
    bytes.extend_from_slice(&crate::EXTENDED_ERROR_SIGNATURE.to_le_bytes());
    bytes.push(9);
    bytes[8] = u8::try_from(bytes.len()).unwrap();
    let Pdu {
        body: PduBody::BindNak(nak),
        ..
    } = decode_exact(&bytes).unwrap()
    else {
        panic!("not a bind_nak")
    };
    assert_eq!(nak.reject_reason, RejectReason::LOCAL_LIMIT_EXCEEDED);
    assert_eq!(nak.extended_error, Some(vec![9]));

    // A bind_nak that ends after the reason.
    let bytes = [0x05, 0x00, 0x0D, 0x03, 0x10, 0, 0, 0, 18, 0, 0, 0, 1, 0, 0, 0, 0, 0];
    let pdu: Pdu = decode_exact(&bytes).unwrap();
    assert_eq!(pdu.body, PduBody::BindNak(BindNak::default()));
}

#[test]
fn request_and_response() {
    let request = Pdu::new(
        7,
        PduBody::Request(Request {
            alloc_hint: 3,
            context_id: 1,
            opnum: 3,
            object: None,
            stub_data: vec![1, 2, 3],
        }),
    );
    assert_eq!(
        round_trip(&request),
        [
            5, 0, 0, 3, 0x10, 0, 0, 0, 27, 0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0, 1, 0, 3, 0, 1, 2, 3
        ]
    );

    // An object UUID sets PFC_OBJECT_UUID.
    let ipid = Uuid::new(1, 2, 3, [4; 8]);
    let with_object = Pdu::new(
        8,
        PduBody::Request(Request {
            object: Some(ipid),
            stub_data: vec![9],
            ..Request::default()
        }),
    );
    let bytes = encode_vec(&with_object).unwrap();
    assert_eq!(bytes[3], 0x83);
    assert_eq!(&bytes[24..40], &ipid.to_le_bytes());
    let decoded: Pdu = decode_exact(&bytes).unwrap();
    assert_eq!(decoded.flags, PfcFlags::SINGLE_FRAG | PfcFlags::OBJECT_UUID);
    assert_eq!(decoded.body, with_object.body);

    let response = Pdu::new(
        7,
        PduBody::Response(Response {
            alloc_hint: 4,
            context_id: 1,
            cancel_count: 0,
            stub_data: vec![0, 0, 0, 0],
        }),
    )
    .with_flags(PfcFlags::LAST_FRAG);
    let bytes = round_trip(&response);
    assert_eq!(&bytes[..4], &[5, 0, 2, 2]);
    assert!(!response.is_first_frag());
    assert!(response.is_last_frag());
    assert_eq!(response.stub_data(), Some(&[0, 0, 0, 0][..]));
}

#[test]
fn authenticated_request() {
    // NTLM packet integrity: 5 bytes of stub data, 11 bytes of padding, a 16-byte signature.
    let stub = [1, 2, 3, 4, 5];
    let pad_length = AuthVerifier::pad_length_for(stub.len());
    assert_eq!(pad_length, 11);
    let mut stub_data = stub.to_vec();
    stub_data.resize(16, 0);
    let pdu = Pdu::new(
        2,
        PduBody::Request(Request {
            alloc_hint: 5,
            context_id: 0,
            opnum: 1,
            object: None,
            stub_data,
        }),
    )
    .with_auth(AuthVerifier {
        auth_type: AuthType::WINNT,
        auth_level: AuthLevel::PKT_INTEGRITY,
        pad_length,
        context_id: 0,
        token: vec![0xAA; 16],
    });
    let bytes = round_trip(&pdu);
    assert_eq!(bytes.len(), 24 + 16 + 8 + 16);
    assert_eq!(&bytes[10..12], &[16, 0]); // auth_length
    let offset = Pdu::sec_trailer_offset(bytes.len(), 16).unwrap();
    assert_eq!(offset, 40);
    // The sec_trailer is 16-byte aligned from the start of the stub data.
    assert_eq!((offset - 24) % 16, 0);
    assert_eq!(&bytes[offset..offset + 8], &[0x0A, 0x05, 11, 0, 0, 0, 0, 0]);
    assert_eq!(pdu.stub_data(), Some(&stub[..]));

    // The padding is part of the stub data of a request.
    let mut bad = pdu;
    bad.body = PduBody::Request(Request::default());
    assert!(encode_vec(&bad).is_err());
}

#[test]
fn authenticated_bind_and_auth3() {
    let negotiate = vec![b'N', b'T', b'L', b'M', b'S', b'S', b'P', 0, 1, 0, 0, 0];
    let bind = Pdu::new(
        1,
        PduBody::Bind(Bind {
            contexts: vec![ContextElement::new(0, EPM, vec![NDR20])],
            ..Bind::default()
        }),
    )
    .with_flags(PfcFlags::SINGLE_FRAG | PfcFlags::SUPPORT_HEADER_SIGN | PfcFlags::CONC_MPX)
    .with_auth(AuthVerifier {
        auth_type: AuthType::WINNT,
        auth_level: AuthLevel::PKT_PRIVACY,
        pad_length: 0,
        context_id: 0,
        token: negotiate.clone(),
    });
    let bytes = round_trip(&bind);
    assert_eq!(bytes[3], 0x17);
    assert_eq!(&bytes[72..80], &[0x0A, 0x06, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&bytes[80..], negotiate.as_slice());

    // A padded bind: the padding is written as zeros and skipped.
    let mut padded = bind;
    padded.auth.as_mut().unwrap().pad_length = 8;
    let bytes = round_trip(&padded);
    assert_eq!(&bytes[72..80], &[0; 8]);

    let auth3 = Pdu::new(3, PduBody::Auth3).with_auth(AuthVerifier {
        auth_type: AuthType::WINNT,
        auth_level: AuthLevel::PKT_PRIVACY,
        pad_length: 0,
        context_id: 0,
        token: vec![0x55; 4],
    });
    assert_eq!(
        round_trip(&auth3),
        [
            5, 0, 0x10, 3, 0x10, 0, 0, 0, 32, 0, 4, 0, 3, 0, 0, 0, // header
            0, 0, 0, 0, // pad
            0x0A, 0x06, 0, 0, 0, 0, 0, 0, // sec_trailer
            0x55, 0x55, 0x55, 0x55,
        ]
    );
}

#[test]
fn fault() {
    let pdu = Pdu::new(
        2,
        PduBody::Fault(Fault {
            alloc_hint: 32,
            context_id: 0,
            cancel_count: 0,
            extended_error: false,
            status: status::NCA_S_OP_RNG_ERROR,
            stub_data: Vec::new(),
        }),
    )
    .with_flags(PfcFlags::SINGLE_FRAG | PfcFlags::DID_NOT_EXECUTE);
    assert_eq!(
        round_trip(&pdu),
        [
            5, 0, 3, 0x23, 0x10, 0, 0, 0, 32, 0, 0, 0, 2, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0x1C, 0, 0, 0, 0
        ]
    );
    assert_eq!(status::name(status::NCA_S_OP_RNG_ERROR), Some("nca_s_op_rng_error"));
    assert_eq!(status::name(0x1234), None);

    let with_error = Pdu::new(
        2,
        PduBody::Fault(Fault {
            extended_error: true,
            status: status::ERROR_ACCESS_DENIED,
            stub_data: vec![1, 2, 3],
            ..Fault::default()
        }),
    );
    let bytes = round_trip(&with_error);
    assert_eq!(bytes[23], 1);
}

#[test]
fn bodiless_pdus() {
    for body in [PduBody::Shutdown, PduBody::CoCancel, PduBody::Orphaned] {
        let packet_type = body.packet_type();
        let bytes = round_trip(&Pdu::new(4, body));
        assert_eq!(bytes.len(), 16);
        assert_eq!(PacketType::from_u8(bytes[2]), Some(packet_type));
    }
}

#[test]
fn stream_of_pdus() {
    let first = encode_vec(&Pdu::new(1, PduBody::Shutdown)).unwrap();
    let second = encode_vec(&Pdu::new(2, PduBody::Response(Response::default()))).unwrap();
    let stream = [first, second].concat();
    let mut cursor = ReadCursor::new(&stream);
    assert_eq!(Pdu::decode(&mut cursor).unwrap().call_id, 1);
    assert_eq!(Pdu::decode(&mut cursor).unwrap().call_id, 2);
    assert!(cursor.is_empty());
}

#[test]
fn malformed_pdus() {
    let bytes = encode_vec(&Pdu::new(
        1,
        PduBody::Bind(Bind {
            contexts: vec![ContextElement::new(0, EPM, vec![NDR20, NDR64])],
            ..Bind::default()
        }),
    ))
    .unwrap();
    for len in 0..bytes.len() {
        let err = Pdu::decode(&mut ReadCursor::new(&bytes[..len])).unwrap_err();
        assert!(err.is_incomplete(), "{len}: {err}");
    }
    assert_eq!(frame_len(&bytes[..9]), Ok(None));
    assert_eq!(frame_len(b""), Ok(None));
    // Another protocol, known from its first byte.
    assert!(frame_len(b"R").is_err());
    assert!(frame_len(b"GET /index.html HTTP/1.1").is_err());
    let mut short = bytes.clone();
    short[8..10].copy_from_slice(&15u16.to_le_bytes());
    assert!(frame_len(&short).is_err());

    let mut big_endian = bytes.clone();
    big_endian[4] = 0x00;
    assert!(Pdu::decode(&mut ReadCursor::new(&big_endian)).is_err());

    let mut version = bytes.clone();
    version[0] = 4;
    assert!(Pdu::decode(&mut ReadCursor::new(&version)).is_err());

    let mut packet_type = bytes.clone();
    packet_type[2] = 1; // connectionless ping
    assert!(Pdu::decode(&mut ReadCursor::new(&packet_type)).is_err());

    let mut auth_length = bytes.clone();
    auth_length[10] = 0xFF;
    assert!(
        !Pdu::decode(&mut ReadCursor::new(&auth_length))
            .unwrap_err()
            .is_incomplete()
    );

    let mut frag_length = bytes.clone();
    frag_length[8] = 4;
    frag_length[9] = 0;
    assert!(Pdu::decode(&mut ReadCursor::new(&frag_length)).is_err());

    // A context count larger than the body.
    let mut contexts = bytes;
    contexts[24] = 200;
    assert!(Pdu::decode(&mut ReadCursor::new(&contexts)).is_err());
}

#[test]
fn syntax_versions() {
    let syntax = SyntaxId::new(Uuid::NIL, 3, 1);
    assert_eq!(syntax.version, 0x0001_0003);
    assert_eq!((syntax.major(), syntax.minor()), (3, 1));
    assert_eq!(SyntaxId::from(ironmsrpc_ndr::NdrSyntax::Ndr20), NDR20);
    assert_eq!(NDR64.version, 1);
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn windows_endpoint_mapper_bind() {
    // Captured from a Windows Server endpoint mapper: a bind offering NDR, NDR64 and bind time feature negotiation,
    // and its bind_ack, which rejects NDR, accepts NDR64 and acknowledges both features.
    let features = BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING | BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN;
    let bind = Pdu::new(
        2,
        PduBody::Bind(Bind {
            contexts: vec![
                ContextElement::new(0, EPM, vec![NDR20]),
                ContextElement::new(1, EPM, vec![NDR64]),
                ContextElement::bind_time_feature_negotiation(2, EPM, features),
            ],
            ..Bind::default()
        }),
    );
    let bind_bytes = hex(concat!(
        "05000b0310000000a000000002000000d016d01600000000030000000000010008",
        "83afe11f5dc91191a408002b14a0fa03000000045d888aeb1cc9119fe808002b10",
        "486002000000010001000883afe11f5dc91191a408002b14a0fa03000000330571",
        "71babe37498319b5dbef9ccc3601000000020001000883afe11f5dc91191a40800",
        "2b14a0fa030000002c1cb76c12984045030000000000000001000000",
    ));
    assert_eq!(round_trip(&bind), bind_bytes);

    let ack_bytes = hex(concat!(
        "05000c03100000006c00000002000000d016d016d01a0000040031333500000003",
        "000000020002000000000000000000000000000000000000000000000000003305",
        "7171babe37498319b5dbef9ccc3601000000030003000000000000000000000000",
        "000000000000000000",
    ));
    let ack: Pdu = decode_exact(&ack_bytes).unwrap();
    let PduBody::BindAck(body) = &ack.body else {
        panic!("not a bind_ack")
    };
    assert_eq!(body.assoc_group_id, 0x1AD0);
    assert_eq!(body.secondary_address, "135");
    assert_eq!(
        body.results,
        [
            ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED),
            ContextResult::accepted(NDR64),
            ContextResult::negotiate_ack(features),
        ]
    );
    assert_eq!(body.bind_time_features(), Some(features));
    assert_eq!(encode_vec(&ack).unwrap(), ack_bytes);
}

#[test]
fn rts_pdus() {
    use crate::rts::{self, FlowControlAck, RtsCommand, RtsPdu};

    let connection = Uuid::new(1, 2, 3, [4; 8]);
    let channel = Uuid::new(5, 6, 7, [8; 8]);
    // CONN/A1 is 76 bytes: the Content-Length of an OUT channel request ([MS-RPCH] 2.1.2.1.2).
    let a1 = RtsPdu::conn_a1(connection, channel, 0x1_0000).encode();
    assert_eq!(a1.len(), 76);
    assert_eq!(&a1[..4], &[5, 0, 20, 3]);
    assert_eq!(&a1[8..10], &76u16.to_le_bytes());
    assert_eq!(&a1[16..20], &[0, 0, 4, 0]);
    assert_eq!(&a1[20..28], &[6, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&a1[28..32], &[3, 0, 0, 0]);
    assert_eq!(&a1[32..48], &connection.to_le_bytes());
    assert_eq!(
        RtsPdu::decode(&a1).unwrap(),
        RtsPdu::conn_a1(connection, channel, 0x1_0000)
    );

    let b2 = RtsPdu::conn_b2(
        connection,
        channel,
        0x1_0000,
        120_000,
        connection,
        "192.0.2.1".parse().unwrap(),
    );
    let bytes = b2.encode();
    // Seven commands: 8 + 20 + 20 + 8 + 8 + 20 + 24.
    assert_eq!(bytes.len(), 20 + 108);
    assert_eq!(&bytes[16..18], &rts::flags::IN_CHANNEL.to_le_bytes());
    assert_eq!(RtsPdu::decode(&bytes).unwrap(), b2);

    let ack = RtsPdu::flow_control_ack_to(
        rts::destination::OUT_PROXY,
        FlowControlAck {
            bytes_received: 100,
            available_window: 200,
            channel_cookie: channel,
        },
    );
    let bytes = ack.encode();
    assert_eq!(bytes.len(), 20 + 8 + 28);
    let decoded = RtsPdu::decode(&bytes).unwrap();
    assert_eq!(decoded, ack);
    assert_eq!(
        decoded.find(|c| match c {
            RtsCommand::FlowControlAck(a) => Some(a.bytes_received),
            _ => None,
        }),
        Some(100)
    );
    let padded = RtsPdu::new(rts::flags::NONE, vec![RtsCommand::Padding(3), RtsCommand::Empty]);
    assert_eq!(RtsPdu::decode(&padded.encode()).unwrap(), padded);
    assert!(RtsPdu::decode(&bytes[..30]).is_err());
}

#[test]
fn recycling_pdus() {
    use crate::rts::{self, RtsPdu};

    let (connection, a, b) = (
        Uuid::new(1, 2, 3, [4; 8]),
        Uuid::new(5, 6, 7, [8; 8]),
        Uuid::new(9, 9, 9, [9; 8]),
    );
    // Sizes from [MS-RPCH] 2.2.4: the header (20 bytes) and the commands.
    let cases = [
        (
            RtsPdu::in_r1_a1(connection, a, b),
            rts::flags::RECYCLE_CHANNEL,
            20 + 8 + 3 * 20,
        ),
        (RtsPdu::in_r1_a4(1, 0x1_0000, 120_000), rts::flags::NONE, 20 + 4 * 8),
        (RtsPdu::in_r2_a4(), rts::flags::NONE, 20 + 8),
        (RtsPdu::in_r1_a5(b), rts::flags::NONE, 20 + 20),
        (RtsPdu::out_r1_a2(), rts::flags::RECYCLE_CHANNEL, 20 + 8),
        (
            RtsPdu::out_r1_a3(connection, a, b, 0x1_0000),
            rts::flags::RECYCLE_CHANNEL,
            20 + 8 + 3 * 20 + 8,
        ),
        (RtsPdu::out_r1_a6(1, 120_000), rts::flags::OUT_CHANNEL, 20 + 3 * 8),
        (RtsPdu::out_r1_a7(b), rts::flags::OUT_CHANNEL, 20 + 8 + 20),
        (RtsPdu::out_r1_a10(), rts::flags::NONE, 20 + 4),
        (RtsPdu::out_r2_a6(), rts::flags::NONE, 20 + 8 + 4),
        (RtsPdu::out_r2_a7(b), rts::flags::OUT_CHANNEL, 20 + 8 + 20 + 8),
        (RtsPdu::out_r2_b3(), rts::flags::EOF, 20 + 4),
        (RtsPdu::out_r2_c1(), rts::flags::PING, 20 + 4),
    ];
    for (pdu, flags, len) in cases {
        let bytes = pdu.encode();
        assert_eq!(bytes.len(), len, "{pdu:?}");
        assert_eq!(&bytes[16..18], &flags.to_le_bytes(), "{pdu:?}");
        assert_eq!(RtsPdu::decode(&bytes).unwrap(), pdu);
    }
    // OUT_R2/C1 fills the OUT channel request exactly as OUT_R1/A11 would.
    assert_eq!(RtsPdu::out_r2_c1().encode().len(), RtsPdu::out_r1_a10().encode().len());
}

mod verification_trailer {
    use crate::verification::{
        CLIENT_SUPPORT_HEADER_SIGNING, COMMAND_END, COMMAND_MUST_PROCESS, Header2, SIGNATURE, VerificationTrailer,
    };
    use crate::{NDR20, NDR64};

    use super::EPM;

    fn full() -> VerificationTrailer {
        VerificationTrailer {
            bitmask: Some(CLIENT_SUPPORT_HEADER_SIGNING),
            pcontext: Some((EPM, NDR64)),
            header2: Some(Header2 {
                packet_type: 0,
                data_representation: [0x10, 0, 0, 0],
                call_id: 7,
                context_id: 1,
                opnum: 3,
            }),
            unknown: Vec::new(),
        }
    }

    #[test]
    fn layout() {
        // Three stub bytes: one byte of padding, then the trailer at offset 4.
        let mut stub = vec![0xAA; 3];
        full().append_to(&mut stub);
        assert_eq!(&stub[..4], &[0xAA, 0xAA, 0xAA, 0]);
        assert_eq!(&stub[4..12], &SIGNATURE);
        // rpc_sec_vt_bitmask: command 1, length 4, bits 1.
        assert_eq!(&stub[12..20], &[1, 0, 4, 0, 1, 0, 0, 0]);
        // rpc_sec_vt_pcontext: command 2, length 0x28, the interface then the transfer syntax.
        assert_eq!(&stub[20..24], &[2, 0, 0x28, 0]);
        assert_eq!(&stub[24..28], &[0x08, 0x83, 0xAF, 0xE1]);
        assert_eq!(&stub[40..44], &[3, 0, 0, 0]);
        assert_eq!(&stub[44..48], &[0x33, 0x05, 0x71, 0x71]);
        // rpc_sec_vt_header2, the last command: command 3 | END, length 0x10.
        assert_eq!(&stub[64..68], &[3, 0x40, 0x10, 0]);
        assert_eq!(&stub[68..84], &[0, 0, 0, 0, 0x10, 0, 0, 0, 7, 0, 0, 0, 1, 0, 3, 0]);
        assert_eq!(stub.len(), 84);

        let (offset, trailer) = VerificationTrailer::find(&stub).unwrap();
        assert_eq!(offset, 4);
        assert_eq!(trailer, full());
    }

    #[test]
    fn single_command_and_absence() {
        let only = VerificationTrailer {
            pcontext: Some((EPM, NDR20)),
            ..VerificationTrailer::default()
        };
        let mut stub = vec![1, 2, 3, 4, 5, 6, 7, 8];
        only.append_to(&mut stub);
        assert_eq!(u16::from_le_bytes([stub[16], stub[17]]), 2 | COMMAND_END);
        assert_eq!(VerificationTrailer::find(&stub), Some((8, only.clone())));

        // No command, no trailer.
        let mut unchanged = vec![1, 2, 3];
        VerificationTrailer::default().append_to(&mut unchanged);
        assert_eq!(unchanged, [1, 2, 3]);
        assert_eq!(VerificationTrailer::find(&unchanged), None);
        assert_eq!(VerificationTrailer::find(&[0; 64]), None);

        // A signature whose commands do not end the stub is stub data.
        let mut early = Vec::new();
        only.append_to(&mut early);
        early.extend_from_slice(&[0; 8]);
        assert_eq!(VerificationTrailer::find(&early), None);
    }

    #[test]
    fn unknown_commands() {
        let mut stub = SIGNATURE.to_vec();
        // An unknown command 0x0010 with two bytes, then an unknown mandatory one ending the trailer.
        stub.extend_from_slice(&[0x10, 0, 2, 0, 0xFF, 0xFF]);
        stub.extend_from_slice(&(0x0011 | COMMAND_END | COMMAND_MUST_PROCESS).to_le_bytes());
        stub.extend_from_slice(&[0, 0]);
        let (_, trailer) = VerificationTrailer::find(&stub).unwrap();
        assert_eq!(trailer.unknown.len(), 2);
        assert!(trailer.has_unknown_mandatory_command());

        // A known command with the wrong length is invalid, as is a command twice.
        let mut bad = SIGNATURE.to_vec();
        bad.extend_from_slice(&(1 | COMMAND_END).to_le_bytes());
        bad.extend_from_slice(&[2, 0, 0, 0]);
        assert_eq!(VerificationTrailer::find(&bad), None);
        let mut twice = SIGNATURE.to_vec();
        twice.extend_from_slice(&[1, 0, 4, 0, 0, 0, 0, 0]);
        twice.extend_from_slice(&(1 | COMMAND_END).to_le_bytes());
        twice.extend_from_slice(&[4, 0, 0, 0, 0, 0]);
        assert_eq!(VerificationTrailer::find(&twice), None);
    }

    /// Signatures whose commands each run to the end of the stub, and fail there: the search took quadratic time,
    /// minutes for this one.
    #[test]
    fn the_search_for_a_trailer_is_bounded() {
        // An unknown command whose body is the next signature.
        let unit = [&SIGNATURE[..], &[5, 0, 8, 0]].concat();
        let stub = unit.repeat((1 << 20) / unit.len());
        let start = std::time::Instant::now();
        assert_eq!(VerificationTrailer::find(&stub), None);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }
}
