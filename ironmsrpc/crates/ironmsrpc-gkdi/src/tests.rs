//! The NDR64 request is the vector of the tests of sspi-rs (`dpapi-pdu`, `gkdi.rs`), whose client uses NDR64 only. The
//! other bytes are worked out from the IDL of [MS-GKDI] 6 and from what that client reads.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fmt::Debug;

use ironmsrpc_core::{DecodeResult, Uuid};
use ironmsrpc_ndr::NdrSyntax;

use crate::{GetKeyRequest, GetKeyResponse, ISDKEY, ISDKEY_ACTIONS, ISDKEY_READS, OPNUM_GET_KEY};

const ROOT_KEY: Uuid = Uuid::new(
    0x7329_4420,
    0x917F,
    0x416A,
    [0x9E, 0xC3, 0x86, 0x08, 0x2A, 0xFA, 0xFB, 0x9E],
);
const ROOT_KEY_BYTES: [u8; 16] = [
    0x20, 0x44, 0x29, 0x73, 0x7F, 0x91, 0x6A, 0x41, 0x9E, 0xC3, 0x86, 0x08, 0x2A, 0xFA, 0xFB, 0x9E,
];
/// L0, L1 and L2.
const INDICES: [u8; 12] = [0xFF, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 31, 0, 0, 0];
/// The start of an envelope of the tests of sspi-rs (its version, KDSK, flags and indices), and a byte.
const ENVELOPE: [u8; 25] = [
    1, 0, 0, 0, 75, 68, 83, 75, 2, 0, 0, 0, 105, 1, 0, 0, 17, 0, 0, 0, 8, 0, 0, 0, 0xAA,
];
/// `NTE_NO_KEY`.
const NO_KEY: u32 = 0x8009_000D;

/// Cut short, a stub is malformed; with a wrong byte, it is something else or malformed.
fn check_hostile<T: Debug>(decode: fn(NdrSyntax, &[u8]) -> DecodeResult<T>, syntax: NdrSyntax, stub: &[u8]) {
    for i in 0..stub.len() {
        assert!(decode(syntax, &stub[..i]).is_err(), "{i} bytes");
        for value in [0, 1, 0x7F, 0x80, 0xFF] {
            let mut changed = stub.to_vec();
            changed[i] = value;
            let _ = decode(syntax, &changed);
        }
    }
}

#[test]
fn interface() {
    // [MS-GKDI] 1.9.
    assert_eq!(ISDKEY.uuid.to_string(), "b9785960-524f-11df-8b6d-83dcded72085");
    assert_eq!(OPNUM_GET_KEY, 0);
    assert!(ISDKEY_READS.is_empty());
    assert_eq!(ISDKEY_ACTIONS, [0]);
}

#[test]
fn requests() {
    let request = GetKeyRequest {
        target_security_descriptor: vec![1, 2, 3, 4],
        root_key_id: Some(ROOT_KEY),
        l0: -1,
        l1: 1,
        l2: 31,
    };
    // The size, its maximum count, the descriptor, the referent of the GUID.
    #[rustfmt::skip]
    let start64: &[u8] = &[
        4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0,
    ];
    let ndr64 = [start64, &ROOT_KEY_BYTES, &INDICES].concat();
    let start20: &[u8] = &[4, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3, 4, 0, 0, 2, 0];
    let mut ndr20 = [start20, &ROOT_KEY_BYTES, &INDICES].concat();
    for (syntax, stub) in [(NdrSyntax::Ndr64, &ndr64), (NdrSyntax::Ndr20, &ndr20)] {
        assert_eq!(request.encode(syntax).unwrap(), *stub);
        assert_eq!(GetKeyRequest::decode(syntax, stub).unwrap(), request);
        check_hostile(GetKeyRequest::decode, syntax, stub);
    }

    // The latest key of whichever root key: a null pointer, and -1 three times.
    let latest = GetKeyRequest {
        target_security_descriptor: vec![9],
        ..GetKeyRequest::default()
    };
    let start: &[u8] = &[1, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(latest.encode(NdrSyntax::Ndr20).unwrap(), [start, &[0xFF; 12]].concat());

    // A size that is not that of the descriptor.
    ndr20[0] = 3;
    assert!(GetKeyRequest::decode(NdrSyntax::Ndr20, &ndr20).is_err());
}

#[test]
fn responses() {
    let response = GetKeyResponse {
        envelope: Some(ENVELOPE.to_vec()),
        status: 0,
    };
    // As the client of sspi-rs reads it: the size, padding, a referent, a count, the envelope and the HRESULT.
    #[rustfmt::skip]
    let start64: &[u8] = &[
        25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 25, 0, 0, 0, 0, 0, 0, 0,
    ];
    let ndr64 = [start64, &ENVELOPE, &[0; 7]].concat();
    let start20: &[u8] = &[25, 0, 0, 0, 0, 0, 2, 0, 25, 0, 0, 0];
    let mut ndr20 = [start20, &ENVELOPE, &[0; 7]].concat();
    for (syntax, stub) in [(NdrSyntax::Ndr64, &ndr64), (NdrSyntax::Ndr20, &ndr20)] {
        assert_eq!(response.encode(syntax).unwrap(), *stub);
        assert_eq!(GetKeyResponse::decode(syntax, stub).unwrap(), response);
        check_hostile(GetKeyResponse::decode, syntax, stub);
    }

    // A failure has no envelope.
    let failure = GetKeyResponse {
        envelope: None,
        status: NO_KEY,
    };
    let mut stub = failure.encode(NdrSyntax::Ndr20).unwrap();
    assert_eq!(stub, [0, 0, 0, 0, 0, 0, 0, 0, 0x0D, 0, 9, 0x80]);
    assert_eq!(GetKeyResponse::decode(NdrSyntax::Ndr20, &stub).unwrap(), failure);

    // A size without an envelope, and an envelope of another size.
    stub[0] = 1;
    assert!(GetKeyResponse::decode(NdrSyntax::Ndr20, &stub).is_err());
    ndr20[0] -= 1;
    assert!(GetKeyResponse::decode(NdrSyntax::Ndr20, &ndr20).is_err());

    // The keys do not go to logs.
    assert_eq!(
        format!("{response:?}"),
        "GetKeyResponse { envelope_len: Some(25), status: 0x00000000 }"
    );
}
