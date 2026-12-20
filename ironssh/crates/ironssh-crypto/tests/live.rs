//! Live test against a real SSH server: a whole `curve25519-sha256` key exchange, up to the check of the
//! server's signature of the exchange hash, once per host key algorithm the server offers.
//!
//! Skipped unless `IRONSSH_TEST_SERVER` is set (`host` or `host:port`, port 22 by default). It needs no
//! credentials: it disconnects after the key exchange.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use ironssh_crypto::cipher::{CIPHERS, MACS};
use ironssh_crypto::host_key::HOST_KEY_ALGORITHMS;
use ironssh_crypto::kex::CURVE25519_SHA256;
use ironssh_crypto::{
    CipherAlgorithm, Curve25519, DirectionAlgorithms, MacAlgorithm, PacketOpener, PacketSealer, SessionKeys, Transcript,
};
use ironssh_pdu::{
    DecodeResult, Framing, Identification, KexEcdhReply, KexInit, Message, NameList, ServiceAccept, ServiceRequest,
    VersionLine, WriteBuf, decode_packet, encode_packet, encode_vec, read_version_line,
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

/// Runs a key exchange with `host_key_algorithm`, then a service request protected with `algorithms`, and
/// returns the server's host key type. `None` when the server does not offer the algorithms.
fn key_exchange(server: &str, host_key_algorithm: &str, algorithms: DirectionAlgorithms) -> Option<&'static str> {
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
    let cipher = algorithms.cipher.name();
    let mac = algorithms.mac.map(MacAlgorithm::name);
    if !server_kexinit.server_host_key_algorithms.contains(host_key_algorithm)
        || !server_kexinit.encryption_algorithms_client_to_server.contains(cipher)
        || mac.is_some_and(|mac| !server_kexinit.mac_algorithms_client_to_server.contains(mac))
    {
        return None;
    }
    assert!(server_kexinit.kex_algorithms.contains(CURVE25519_SHA256));

    // Offer only what is being tested.
    let macs = NameList::from_iter(mac.or(Some("hmac-sha2-256")));
    let client_kexinit = KexInit {
        cookie: [0x42; 16],
        kex_algorithms: NameList::from([CURVE25519_SHA256]),
        server_host_key_algorithms: NameList::from([host_key_algorithm]),
        encryption_algorithms_client_to_server: NameList::from([cipher]),
        encryption_algorithms_server_to_client: NameList::from([cipher]),
        mac_algorithms_client_to_server: macs.clone(),
        mac_algorithms_server_to_client: macs,
        compression_algorithms_client_to_server: NameList::from(["none"]),
        compression_algorithms_server_to_client: NameList::from(["none"]),
        languages_client_to_server: NameList::new(),
        languages_server_to_client: NameList::new(),
        first_kex_packet_follows: false,
        reserved: 0,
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

    conn.send_payload(&[21]);

    // Packets 0 to 2 of each side were KEXINIT, the ECDH message and NEWKEYS.
    let sizes = algorithms.key_sizes();
    let keys = SessionKeys::derive(&output, &output.exchange_hash, sizes, sizes);
    let mut sealer = PacketSealer::new(algorithms, &keys.client_to_server).expect("sealer");
    let mut opener = PacketOpener::new(algorithms, &keys.server_to_client).expect("opener");

    let request = encode_vec(&ServiceRequest {
        service_name: "ssh-userauth".to_owned(),
    })
    .expect("encode");
    let framing = sealer.framing();
    let padding = vec![0; framing.padding_len(request.len())];
    let mut dst = WriteBuf::new();
    encode_packet(&mut dst, &framing, &request, &padding).expect("encode packet");
    let mut packet = dst.into_inner();
    sealer.seal(3, &mut packet).expect("seal");
    conn.stream.write_all(&packet).expect("write");

    let framing = opener.framing();
    let wire_len = conn.read_until(|b| {
        let first: [u8; 4] = b
            .get(..4)
            .and_then(|f| f.try_into().ok())
            .ok_or_else(|| ironssh_pdu::DecodeError::not_enough_bytes("test", b.len(), 4))?;
        let len = framing.wire_len_for(opener.packet_length(3, first))?;
        if b.len() < len {
            return Err(ironssh_pdu::DecodeError::not_enough_bytes("test", b.len(), len));
        }
        Ok((len, 0))
    });
    let mut wire = conn.buf[..wire_len].to_vec();
    opener
        .open(3, &mut wire)
        .unwrap_or_else(|e| panic!("{cipher} {mac:?}: {e}"));
    let (packet, _) = decode_packet(&wire, &framing).expect("decode packet");
    assert_eq!(
        Message::decode_payload(packet.payload).expect("decode message"),
        Message::ServiceAccept(ServiceAccept {
            service_name: "ssh-userauth".to_owned(),
        })
    );
    Some(host_key.key_type())
}

#[test]
fn curve25519_key_exchange() {
    let Some(server) = server() else {
        return;
    };
    let chacha = DirectionAlgorithms {
        cipher: CipherAlgorithm::ChaCha20Poly1305,
        mac: None,
    };
    let mut tested = 0;
    for &algorithm in HOST_KEY_ALGORITHMS {
        if let Some(key_type) = key_exchange(&server, algorithm, chacha) {
            assert!(
                algorithm == key_type || key_type == "ssh-rsa",
                "{algorithm} with {key_type}"
            );
            tested += 1;
        }
    }
    assert!(tested > 0, "the server offers none of {HOST_KEY_ALGORITHMS:?}");
}

#[test]
fn packet_ciphers() {
    let Some(server) = server() else {
        return;
    };
    let mut tested = 0;
    for &cipher in CIPHERS {
        let cipher = CipherAlgorithm::from_name(cipher).expect("cipher");
        let macs: Vec<Option<MacAlgorithm>> = if cipher.is_aead() {
            vec![None]
        } else {
            MACS.iter().map(|m| MacAlgorithm::from_name(m)).collect()
        };
        for mac in macs {
            let algorithms = DirectionAlgorithms { cipher, mac };
            if key_exchange(&server, "ssh-ed25519", algorithms).is_some() {
                tested += 1;
            }
        }
    }
    assert!(tested > 0, "the server offers none of {CIPHERS:?}");
}
