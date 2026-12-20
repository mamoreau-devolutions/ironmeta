//! Live test against a real SSH server: a whole `curve25519-sha256` key exchange, up to the check of the
//! server's signature of the exchange hash, once per host key algorithm the server offers.
//!
//! Skipped unless `IRONSSH_TEST_SERVER` is set (`host` or `host:port`, port 22 by default). It needs no
//! credentials: it disconnects after the key exchange.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use ironssh_crypto::host_key::HOST_KEY_ALGORITHMS;
use ironssh_crypto::kex::CURVE25519_SHA256;
use ironssh_crypto::{Curve25519, KeySizes, SessionKeys, Transcript};
use ironssh_pdu::{
    DecodeResult, Framing, Identification, KexEcdhReply, KexInit, Message, NameList, VersionLine, WriteBuf,
    decode_packet, encode_packet, encode_vec, read_version_line,
};

fn server() -> Option<String> {
    let server = std::env::var("IRONSSH_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    Some(if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    })
}

struct Connection {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Connection {
    fn read_until<T>(&mut self, mut parse: impl FnMut(&[u8]) -> DecodeResult<(T, usize)>) -> T {
        loop {
            match parse(&self.buf) {
                Ok((value, consumed)) => {
                    self.buf.drain(..consumed);
                    return value;
                }
                Err(e) if e.is_incomplete() => {
                    let mut chunk = [0u8; 4096];
                    let n = self.stream.read(&mut chunk).expect("read");
                    assert!(n > 0, "connection closed: {e}");
                    self.buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    fn read_payload(&mut self) -> Vec<u8> {
        self.read_until(|b| decode_packet(b, &Framing::INITIAL).map(|(packet, n)| (packet.payload.to_vec(), n)))
    }

    fn send_payload(&mut self, payload: &[u8]) {
        let framing = Framing::INITIAL;
        // The padding should be random; zeros are enough for a test without encryption.
        let padding = vec![0; framing.padding_len(payload.len())];
        let mut dst = WriteBuf::new();
        encode_packet(&mut dst, &framing, payload, &padding).expect("live key exchange");
        self.stream.write_all(dst.as_slice()).expect("live key exchange");
    }
}

/// Runs a key exchange with `host_key_algorithm` and returns the server's host key type.
fn key_exchange(server: &str, host_key_algorithm: &str) -> Option<&'static str> {
    let stream = TcpStream::connect(server).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("live key exchange");
    let mut conn = Connection {
        stream,
        buf: Vec::new(),
    };

    let ours = Identification::new("IronSSH_test");
    conn.stream
        .write_all(&encode_vec(&ours).expect("live key exchange"))
        .expect("live key exchange");
    let server_line = loop {
        let line = conn.read_until(|b| {
            read_version_line(b).map(|(line, n)| match line {
                VersionLine::Identification(ident) => (Some(ident.to_line()), n),
                VersionLine::Other(_) => (None, n),
            })
        });
        if let Some(line) = line {
            break line;
        }
    };

    let server_kexinit_payload = conn.read_payload();
    let Message::KexInit(server_kexinit) = Message::decode_payload(&server_kexinit_payload).expect("live key exchange")
    else {
        panic!("expected KEXINIT");
    };
    if !server_kexinit.server_host_key_algorithms.contains(host_key_algorithm) {
        return None;
    }
    assert!(server_kexinit.kex_algorithms.contains(CURVE25519_SHA256));

    // Offer only what is being tested; take the server's own cipher and MAC lists so they always match.
    let client_kexinit = KexInit {
        cookie: [0x42; 16],
        kex_algorithms: NameList::from([CURVE25519_SHA256]),
        server_host_key_algorithms: NameList::from([host_key_algorithm]),
        first_kex_packet_follows: false,
        reserved: 0,
        ..server_kexinit
    };
    let client_kexinit_payload = encode_vec(&client_kexinit).expect("live key exchange");
    conn.send_payload(&client_kexinit_payload);

    let kex = Curve25519::generate().expect("live key exchange");
    conn.send_payload(&encode_vec(&kex.init_message()).expect("live key exchange"));

    let Message::KexMethod(raw) = Message::decode_payload(&conn.read_payload()).expect("live key exchange") else {
        panic!("expected SSH_MSG_KEX_ECDH_REPLY");
    };
    let reply: KexEcdhReply = raw.decode_as().expect("live key exchange");

    let client_line = ours.to_line();
    let transcript = Transcript {
        client_identification: client_line.as_bytes(),
        server_identification: server_line.as_bytes(),
        client_kexinit: &client_kexinit_payload,
        server_kexinit: &server_kexinit_payload,
    };
    let (host_key, output) = kex
        .client_finish(&transcript, &reply, host_key_algorithm)
        .unwrap_or_else(|e| panic!("{host_key_algorithm}: {e}"));

    // The server follows with NEWKEYS.
    assert_eq!(
        Message::decode_payload(&conn.read_payload()).expect("live key exchange"),
        Message::NewKeys
    );

    let sizes = KeySizes {
        iv_len: 12,
        key_len: 32,
        mac_key_len: 0,
    };
    let keys = SessionKeys::derive(&output, &output.exchange_hash, sizes, sizes);
    assert_eq!(keys.client_to_server.encryption_key.len(), 32);
    Some(host_key.key_type())
}

#[test]
fn curve25519_key_exchange() {
    let Some(server) = server() else {
        return;
    };
    let mut tested = 0;
    for &algorithm in HOST_KEY_ALGORITHMS {
        if let Some(key_type) = key_exchange(&server, algorithm) {
            assert!(
                algorithm == key_type || key_type == "ssh-rsa",
                "{algorithm} with {key_type}"
            );
            tested += 1;
        }
    }
    assert!(tested > 0, "the server offers none of {HOST_KEY_ALGORITHMS:?}");
}
