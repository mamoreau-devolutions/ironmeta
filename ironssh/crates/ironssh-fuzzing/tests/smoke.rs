//! Runs every oracle on fixed seeds and on pseudo-random inputs, on the stable toolchain, so CI exercises
//! them without cargo-fuzz.

use ironssh_fuzzing::ORACLES;
use ironssh_pdu::{
    ChannelData, ChannelEof, ChannelOpen, ChannelRequest, ChannelRequestKind, ChannelType, ChannelWindowAdjust,
    Message, NameList, ServiceAccept, UserauthFailure, encode_vec,
};
use ironssh_sftp::extensions::ExtendedRequest;
use ironssh_sftp::{FileAttributes, NameEntry, OpenFlags, Request, Response};

/// A deterministic xorshift generator: the same inputs on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

/// Valid-looking inputs, so the oracles reach past the first checks.
fn seeds() -> Vec<Vec<u8>> {
    let kexinit = {
        let mut payload = vec![20u8];
        payload.extend_from_slice(&[7; 16]);
        for list in [
            "curve25519-sha256",
            "ssh-ed25519",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            "",
        ] {
            payload.extend_from_slice(&u32::try_from(list.len()).expect("seed").to_be_bytes());
            payload.extend_from_slice(list.as_bytes());
        }
        payload.extend_from_slice(&[0, 0, 0, 0, 0]);
        payload
    };
    let packet = {
        // packet_length, padding_length, payload, padding: 4 + 1 + len + pad aligned to 8.
        let padding = 8 - (5 + kexinit.len()) % 8 + 8;
        let mut packet = Vec::new();
        packet.extend_from_slice(&u32::try_from(1 + kexinit.len() + padding).expect("seed").to_be_bytes());
        packet.push(u8::try_from(padding).expect("seed"));
        packet.extend_from_slice(&kexinit);
        packet.extend_from_slice(&vec![0; padding]);
        packet
    };
    let messages: Vec<Message> = vec![
        ServiceAccept {
            service_name: "ssh-userauth".to_owned(),
        }
        .into(),
        UserauthFailure {
            authentications_that_can_continue: NameList::from(["publickey", "password"]),
            partial_success: false,
        }
        .into(),
        ChannelOpen {
            sender_channel: 0,
            initial_window_size: 2 << 20,
            maximum_packet_size: 32 << 10,
            channel_type: ChannelType::Session,
        }
        .into(),
        Message::ChannelRequest(ChannelRequest {
            recipient_channel: 0,
            want_reply: true,
            request: ChannelRequestKind::Exec {
                command: "whoami".to_owned(),
            },
        }),
        ChannelData {
            recipient_channel: 0,
            data: b"data".to_vec(),
        }
        .into(),
        ChannelWindowAdjust {
            recipient_channel: 0,
            bytes_to_add: 1 << 20,
        }
        .into(),
    ];
    let sftp = [
        Request::Open {
            path: "/a".to_owned(),
            flags: OpenFlags::READ,
            attrs: FileAttributes::default(),
        },
        Request::Read {
            handle: vec![1],
            offset: 0,
            len: 32 << 10,
        },
        ExtendedRequest::PosixRename {
            from: "/a".to_owned(),
            to: "/b".to_owned(),
        }
        .to_request()
        .expect("seed"),
    ]
    .into_iter()
    .map(|request| request.encode_packet(7).expect("seed")[4..].to_vec())
    .chain([Response::Name(vec![NameEntry {
        filename: "a".to_owned(),
        longname: "-rw-r--r-- a".to_owned(),
        attrs: FileAttributes::default(),
    }])
    .encode_packet(7)
    .expect("seed")[4..]
        .to_vec()]);
    let mut seeds: Vec<Vec<u8>> = messages
        .iter()
        .map(|message| {
            let bytes = encode_vec(message).expect("seed");
            // A seed that no longer decodes would only test the error paths.
            assert_eq!(&Message::decode_payload(&bytes).expect("seed decodes"), message);
            bytes
        })
        .chain(sftp)
        .collect();
    // For `client_session`: four payloads on channel 0, sized by the first four bytes (length - 1 each).
    let session: Vec<Vec<u8>> = [
        Message::ChannelData(ChannelData {
            recipient_channel: 0,
            data: b"hello".to_vec(),
        }),
        Message::ChannelWindowAdjust(ChannelWindowAdjust {
            recipient_channel: 0,
            bytes_to_add: 1000,
        }),
        Message::ChannelRequest(ChannelRequest {
            recipient_channel: 0,
            want_reply: false,
            request: ChannelRequestKind::ExitStatus { exit_status: 0 },
        }),
        Message::ChannelEof(ChannelEof { recipient_channel: 0 }),
    ]
    .iter()
    .map(|message| encode_vec(message).expect("seed"))
    .collect();
    let sizes: Vec<u8> = session
        .iter()
        .map(|payload| u8::try_from(payload.len() - 1).expect("short payload"))
        .collect();
    seeds.push([sizes, session.concat()].concat());
    // For `sftp_server`: requests, each after a length byte (open, write, read back, rename, stat).
    let handle = vec![0, 0, 0, 0];
    let requests = [
        Request::Open {
            path: "/f".to_owned(),
            flags: OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
            attrs: FileAttributes::default(),
        },
        Request::Write {
            handle: handle.clone(),
            offset: 0,
            data: b"data".to_vec(),
        },
        Request::Read {
            handle: handle.clone(),
            offset: 0,
            len: 100,
        },
        Request::Close { handle },
        ExtendedRequest::PosixRename {
            from: "/f".to_owned(),
            to: "/g".to_owned(),
        }
        .to_request()
        .expect("seed"),
        Request::Stat { path: "/g".to_owned() },
    ];
    seeds.push(
        requests
            .iter()
            .flat_map(|request| {
                let payload = request.encode_packet(9).expect("seed")[4..].to_vec();
                [vec![u8::try_from(payload.len()).expect("short request")], payload].concat()
            })
            .collect(),
    );
    seeds.extend([
        Vec::new(),
        kexinit,
        packet.clone(),
        [&[4u8, 4, 4, 4][..], &packet].concat(),
        b"|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==\n@cert-authority *.example ssh-ed25519 AAAA\n"
            .to_vec(),
        b"Host web-*\n  HostName %h.example\n  Ciphers -aes*\nHost *\n  Port 22\n  RekeyLimit 1G\n".to_vec(),
        // SFTP: an `SSH_FXP_OPEN` request and an `SSH_FXP_STATUS` response.
        vec![3, 0, 0, 0, 1, 0, 0, 0, 1, b'a', 0, 0, 0, 1, 0, 0, 0, 0],
        vec![101, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n".to_vec(),
    ]);
    // key_exchange: a valid mlkem768x25519 client init for the server (method 0, side 0), and a reply of the
    // right size for the client (side 1, 1120 bytes of public value before the signature).
    let exchange =
        ironssh_crypto::EcdhExchange::generate(ironssh_crypto::KexMethod::MlKem768X25519Sha256).expect("keys");
    seeds.push([&[0u8, 0, 0][..], exchange.public_key()].concat());
    let mut reply = vec![0u8, 1, 255];
    reply.extend((0..1200u32).map(|i| (i * 13 % 251) as u8));
    seeds.push(reply);
    // The same for sntrup761x25519-sha512 (method 3).
    let exchange =
        ironssh_crypto::EcdhExchange::generate(ironssh_crypto::KexMethod::Sntrup761X25519Sha512).expect("keys");
    seeds.push([&[3u8, 0, 0][..], exchange.public_key()].concat());
    let mut reply = vec![3u8, 1, 255];
    reply.extend((0..1200u32).map(|i| (i * 13 % 251) as u8));
    seeds.push(reply);
    // compression: a valid zlib stream of two payloads, cut at the payload boundary (16 * 2 + 1 bytes).
    let mut compressor = ironssh_connector::compression::Compressor::new();
    let first = compressor.compress(&[b'a'; 200]).expect("compress");
    let second = compressor.compress(b"hello hello hello").expect("compress");
    let size = u8::try_from((first.len() - 1) / 16).expect("small");
    let mut stream = vec![size; 4];
    stream.extend(first);
    stream.extend(second);
    seeds.push(stream);
    seeds
}

#[test]
fn oracles_hold_on_seeds_and_random_inputs() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let seeds = seeds();
    for (name, oracle) in ORACLES {
        for seed in &seeds {
            oracle(seed);
            // Each seed, mutated: a few bytes flipped and a random tail.
            for _ in 0..20 {
                let mut input = seed.clone();
                for _ in 0..3 {
                    if !input.is_empty() {
                        let at = usize::try_from(rng.next()).unwrap() % input.len();
                        input[at] ^= rng.next().to_le_bytes()[1];
                    }
                }
                let tail = usize::try_from(rng.next() % 64).unwrap();
                input.extend(rng.bytes(tail));
                oracle(&input);
            }
        }
        for _ in 0..200 {
            let len = usize::try_from(rng.next() % 512).unwrap();
            oracle(&rng.bytes(len));
        }
        let _ = name;
    }
}
