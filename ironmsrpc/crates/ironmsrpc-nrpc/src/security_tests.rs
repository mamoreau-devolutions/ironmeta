//! The secure channel and the security provider with the values of [MS-NRPC] 4.2, 4.3 and 3.3.4.1.1.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_connector::ProtectedPdu;
use ironmsrpc_ndr::{NdrEnum, NdrSyntax, WideString};
use ironmsrpc_samr::password_hash;

use crate::secure_channel::{Authenticator, Cfb8, Chain, Key, challenge, credential, is_weak, session_key};
use crate::security::{negotiate_message, read_negotiate_message};
use crate::{Authenticate3, CountedBytes, LogonLevel, NetlogonSecurity, NetworkInfo};

const PASSWORD: &str = concat!(
    "./,nL>OLZ6st^XKeM%.I-tE`WVjC[06?]:Qv_TnUo::Bw,g`v#JM6MqSPuU(nq4>yj[d\\+VpR_yxuc!g",
    "0T65vzWAB_B\"i<<S+4'^:!,;%Gs-(\": m>!CLfnN"
);
const MESSAGE: &str = "
    30 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 30 00 00 00 00 00 00 00 5c 00 5c 00 57 00 49 00
    4e 00 2d 00 45 00 55 00 34 00 55 00 47 00 38 00 37 00 48 00 32 00 49 00 56 00 2e 00 32 00 33 00
    30 00 36 00 66 00 65 00 76 00 32 00 2e 00 6e 00 74 00 74 00 65 00 73 00 74 00 2e 00 6d 00 69 00
    63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 2e 00 63 00 6f 00 6d 00 00 00 00 00 02 00 00 00 00 00
    10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00 57 00 49 00 4e 00 2d 00
    44 00 31 00 49 00 54 00 42 00 46 00 4d 00 34 00 41 00 38 00 55 00 00 00 85 bb 15 11 fd 09 78 6d
    3b 61 b0 64 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
";
const SEALED: &str = "
    c9 30 c9 a0 79 d9 5c 78 be a6 a3 15 09 08 c1 1f 4b 68 e4 12 19 bc b9 16 80 ea d2 87 da 21 1e ec
    66 bc 27 df 2b c9 a0 f4 ec f2 5c 88 62 4e 49 3c 59 cd ec 6b c7 b0 8b ed 84 b9 7c 33 13 8a e3 c8
    37 7c b3 27 f3 ea 60 76 da 91 c5 d2 3d bf 1b 2f 40 66 a4 55 33 27 16 b7 b6 4f 2e c9 a9 44 70 2d
    20 a8 50 35 de 3b 23 1a 52 16 b7 a6 c9 10 2b d1 7c 7d 6a b1 b3 79 44 5e b5 a5 27 6e 36 0d 3b ce
    f9 3b 53 59 d3 6b 00 06 b0 c1 0b c2 fe c7 37 77 81 6a 38 3a 46 14 49 4b 7b 18 bc 34 cd 54 47 68
    1e b4 8f 81 32 a0 a0 8a 50 d7 52 82 6c ff 06 8c 76 95 9d 49 76 75 57 e5 03 d5 09 fa 3c 18 b0 86
    0a 22 a7 e2 ba e5 0e 81 2c 5d 71 c3 1f 9f 1d fd 14 33 33 b3 04 3f 6b f9 06 e5 d9 12 07 f1 d9 88
";
const HEADER: &str = "05 00 00 03 10 00 00 00 38 01 38 00 0c 00 00 00 d4 00 00 00 01 00 15 00";
const TRAILER: &str = "44 06 0c 00 03 00 00 00";
/// What the signature starts with, and ends with.
const START: &str = "13 00 1a 00 ff ff 00 00";
const END: &str = "63 2d 1f 54 7d 2c f6 ff";

fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

/// The parts of a PDU, which it borrows.
struct Parts {
    header: Vec<u8>,
    body: Vec<u8>,
    trailer: Vec<u8>,
    token: Vec<u8>,
}

impl Parts {
    fn new() -> Self {
        Self {
            header: hex(HEADER),
            body: hex(MESSAGE),
            trailer: hex(TRAILER),
            token: vec![0xEE; 56],
        }
    }

    fn pdu(&mut self, sign_header: bool) -> ProtectedPdu<'_> {
        ProtectedPdu {
            header: &mut self.header,
            body: &mut self.body,
            trailer: &mut self.trailer,
            token: &mut self.token,
            sign_header,
            seal: true,
        }
    }
}

fn sides() -> (NetlogonSecurity, NetlogonSecurity) {
    let key = || Key::new(password_hash("test"));
    (NetlogonSecurity::new(key(), true), NetlogonSecurity::new(key(), false))
}

#[test]
fn values_of_the_session_key() {
    let hash = password_hash(PASSWORD);
    assert_eq!(hash.to_vec(), hex("31 a5 90 17 0a 35 1f d5 11 48 b2 a1 0a f2 c3 05"));
    let (client, server) = (array("3a 03 90 a4 6d 0c 3d 4f"), array("0c 4c 13 d1 60 41 c8 60"));
    // The key in 4.2 is the one of MD5, which is not here. This one was computed with another library.
    let key = session_key(&Key::new(hash), &client, &server);
    assert_eq!(
        key.as_bytes().to_vec(),
        hex("fd c7 81 5f db db b1 a6 a0 8d 0f da 74 9e db 18")
    );
    assert_eq!(format!("{key:?}"), "Key { .. }");
}

#[test]
fn values_of_the_signature() {
    for (sign_header, sequence_and_checksum) in [
        (false, "b3 7c 1f 0e c8 64 68 f0 86 76 1f 2f 86 f4 f4 c1"),
        (true, "5d 69 95 0d fd e4 5a e9 f0 92 ae 5c 3c 55 aa cd"),
    ] {
        let (mut client, mut server) = sides();
        let mut parts = Parts::new();
        client
            .seal_with(parts.pdu(sign_header), array("71 7f 50 76 c5 90 2b cd"))
            .unwrap();
        assert_eq!(parts.body, hex(SEALED));
        let expected = [START, sequence_and_checksum, END].map(hex).concat();
        assert_eq!(parts.token[..32], expected);
        assert_eq!(parts.token[32..], [0; 24]);
        server.unseal(parts.pdu(sign_header)).unwrap();
        assert_eq!(parts.body, hex(MESSAGE));
    }
}

/// Each side has one sequence number, for what it sends and what it receives (3.3.4.2.1 to 3.3.4.2.4).
#[test]
fn sequence_numbers() {
    let (mut client, mut server) = sides();
    for number in 0..6 {
        let from_client = number % 2 == 0;
        let (sender, receiver) = if from_client {
            (&mut client, &mut server)
        } else {
            (&mut server, &mut client)
        };
        let mut parts = Parts::new();
        sender.seal(parts.pdu(true)).unwrap().unwrap();
        let mut sequence: [u8; 8] = parts.token[8..16].try_into().unwrap();
        let checksum = parts.token[16..24].try_into().unwrap();
        Cfb8::twice(&password_hash("test"), checksum).decrypt(&mut sequence);
        assert_eq!(sequence, [0, 0, 0, number, if from_client { 0x80 } else { 0 }, 0, 0, 0]);
        receiver.unseal(parts.pdu(true)).unwrap();
    }
}

/// A changed, repeated or reflected message, one of another key, and the forms without AES or sealing.
#[test]
fn messages_that_are_refused() {
    let sealed = || {
        let (mut client, server) = sides();
        let mut parts = Parts::new();
        client.seal(parts.pdu(true)).unwrap().unwrap();
        (client, server, parts)
    };
    type Change = fn(&mut Parts);
    let changes: [Change; 9] = [
        |p| p.header[12] ^= 1,
        |p| p.body[100] ^= 1,
        |p| p.trailer[2] ^= 1,
        |p| p.token[0] = 0x77,
        |p| p.token[2] = 0x7A,
        |p| p.token[2..4].fill(0xFF),
        |p| p.token[9] ^= 1,
        |p| p.token[17] ^= 1,
        |p| p.token.truncate(31),
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let (_, mut server, mut parts) = sealed();
        change(&mut parts);
        assert!(server.unseal(parts.pdu(true)).is_err(), "{i}");
    }
    let (mut client, mut server, mut parts) = sealed();
    let (body, token) = (parts.body.clone(), parts.token.clone());
    server.unseal(parts.pdu(true)).unwrap();
    (parts.body, parts.token) = (body, token);
    let again = (parts.body.clone(), parts.token.clone());
    assert_eq!(server.unseal(parts.pdu(true)), Err("a message out of sequence"));
    (parts.body, parts.token) = again;
    assert_eq!(client.unseal(parts.pdu(true)), Err("a message out of sequence"));

    let mut pdu = parts.pdu(true);
    pdu.seal = false;
    assert!(client.seal(pdu).unwrap().is_err());
    let mut pdu = parts.pdu(true);
    pdu.seal = false;
    assert!(server.unseal(pdu).is_err());
}

#[test]
fn authenticators() {
    let key = || Key::new(password_hash("test"));
    let start = credential(&key(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    // Near the end of the first 4 bytes, which do not carry into the others.
    let start = [0xFF, 0xFF, 0xFF, 0xFF, start[4], start[5], start[6], start[7]];
    let (mut client, mut server) = (Chain::new(key(), start), Chain::new(key(), start));
    let time = 0x6000_0000_u32;
    let first = client.authenticator(time);
    let sum = (time - 1).to_le_bytes();
    let stored = [sum[0], sum[1], sum[2], sum[3], start[4], start[5], start[6], start[7]];
    assert_eq!(first.credential, credential(&key(), &stored));
    let answer = server.accept(&first).unwrap();
    assert!(client.check_answer(&answer));
    // A repeated one, and one of someone who does not have the key, change nothing.
    assert_eq!(server.accept(&first), None);
    let zeros = Authenticator::default();
    assert_eq!(server.accept(&zeros), None);
    let second = client.authenticator(time + 1);
    let answer = server.accept(&second).unwrap();
    assert!(client.check_answer(&answer));
    client.authenticator(time + 2);
    assert!(!client.check_answer(&answer));
}

#[test]
fn weak_challenges() {
    assert!(is_weak(&[0; 8]));
    assert!(is_weak(&[7, 7, 7, 7, 7, 1, 2, 3]));
    assert!(!is_weak(&[0, 0, 0, 0, 1, 0, 0, 0]));
    assert!(!is_weak(&challenge().unwrap()));
    // Why: one key of 256 or so gives zeros for zeros.
    let zeros = (0..2000_u32).filter(|&n| {
        let mut key = [0; 16];
        key[..4].copy_from_slice(&n.to_le_bytes());
        credential(&Key::new(key), &[0; 8]) == [0; 8]
    });
    assert!(zeros.count() > 0);
}

#[test]
fn first_tokens() {
    let token = negotiate_message("NTDEV", Some("ntdev.corp.microsoft.com"), "NASKO").unwrap();
    let expected = hex("00 00 00 00 17 00 00 00 4E 54 44 45 56 00 4E 41
        53 4B 4F 00 05 6E 74 64 65 76 04 63 6F 72 70 09
        6D 69 63 72 6F 73 6F 66 74 03 63 6F 6D 00 05 4E
        41 53 4B 4F 00");
    assert_eq!(token, expected);
    assert_eq!(read_negotiate_message(&token).as_deref(), Some("NASKO"));
    let without_dns = negotiate_message("NTDEV", None, "nasko").unwrap();
    assert_eq!(read_negotiate_message(&without_dns).as_deref(), Some("NASKO"));
    for length in 0..token.len() {
        assert_eq!(read_negotiate_message(&token[..length]), None, "{length}");
    }
    // An answer, and no domain or no computer.
    for (at, value) in [(0, 1), (4, 0x12), (4, 5)] {
        let mut other = token.clone();
        other[at] = value;
        assert_eq!(read_negotiate_message(&other), None, "{at} {value}");
    }
    assert_eq!(negotiate_message("", None, "NASKO"), None);
    assert_eq!(negotiate_message("NTDEV", None, "A name\0"), None);
    assert_eq!(negotiate_message("NTDEV", Some("corp..com"), "NASKO"), None);
}

/// A password can be guessed from the responses of a login, offline.
#[test]
fn responses_are_not_shown() {
    let bytes = || CountedBytes::new(vec![0xAB; 30]).unwrap();
    let info = NetworkInfo {
        nt_response: bytes(),
        lm_response: bytes(),
        ..NetworkInfo::default()
    };
    let shown = format!("{:?}", LogonLevel::Network(Some(info)));
    assert!(!shown.contains("171"), "{shown}");
    assert!(shown.contains("length: 30"), "{shown}");
}

/// The strings are parameters of their own, each with its sizes.
#[test]
fn bytes_of_a_request() {
    let request = Authenticate3 {
        primary_name: None,
        account_name: WideString::from("A$"),
        channel_type: NdrEnum(2),
        computer_name: WideString::from("A"),
        client_credential: [1, 2, 3, 4, 5, 6, 7, 8],
        negotiate_flags: 0x0A0B_0C0D,
    };
    let expected = "00 00 00 00
        03 00 00 00 00 00 00 00 03 00 00 00 41 00 24 00 00 00 02 00
        02 00 00 00 00 00 00 00 02 00 00 00 41 00 00 00
        01 02 03 04 05 06 07 08 0d 0c 0b 0a";
    assert_eq!(request.encode(NdrSyntax::Ndr20).unwrap(), hex(expected));
}
