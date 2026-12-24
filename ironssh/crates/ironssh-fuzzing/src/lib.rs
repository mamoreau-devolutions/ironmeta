#![doc = include_str!("../README.md")]
#![expect(clippy::panic, reason = "fuzzing oracles report broken invariants by panicking")]

use ironssh_connector::{
    AuthMethodKind, ClientConnector, Config, Credentials, Event, HostKeyPolicy, KnownHosts, ServerConfig,
    ServerConnector, SshConfig, UserKey,
};
use ironssh_crypto::HostKey;
use ironssh_pdu::{Framing, Message, decode_packet, encode_vec};
use ironssh_sftp::extensions::{ExtendedRequest, Limits, StatVfs};
use ironssh_sftp::memory::MemoryFs;
use ironssh_sftp::scp::ScpMessage;
use ironssh_sftp::server::SftpServer;
use ironssh_sftp::{Hello, PacketReader, Request, Response, packet_type};

/// Decodes an SSH message; a decoded message must encode, and decode again to the same message.
pub fn message(data: &[u8]) {
    let Ok(message) = Message::decode_payload(data) else {
        return;
    };
    let _ = message.number();
    let bytes = encode_vec(&message).unwrap_or_else(|e| panic!("a decoded message does not encode: {e}\n{message:?}"));
    let again = Message::decode_payload(&bytes)
        .unwrap_or_else(|e| panic!("a re-encoded message does not decode: {e}\n{message:?}"));
    assert_eq!(again, message, "the message changed in a round trip");
}

/// Cuts a packet under each framing: the parts must lie within the input.
pub fn packet(data: &[u8]) {
    let framings = [
        Framing::INITIAL,
        Framing {
            block_size: 16,
            mac_len: 32,
            length_aligned: true,
        },
        Framing {
            block_size: 16,
            mac_len: 16,
            length_aligned: false,
        },
        Framing {
            block_size: 8,
            mac_len: 16,
            length_aligned: false,
        },
    ];
    for framing in &framings {
        if let Ok((packet, consumed)) = decode_packet(data, framing) {
            assert!(consumed <= data.len(), "consumed past the input");
            assert!(packet.payload.len() + packet.padding.len() + packet.mac.len() < consumed);
            assert_eq!(packet.mac.len(), framing.mac_len);
        }
    }
}

/// Parses a host key (or certificate) blob, and checks a signature with it: the second half of the input is
/// the signature blob.
pub fn host_key(data: &[u8]) {
    let (blob, signature) = data.split_at(data.len() / 2);
    if let Ok(key) = HostKey::parse(blob) {
        let _ = key.fingerprint_sha256();
        let _ = key
            .certificate()
            .map(|certificate| (certificate.principals().len(), certificate.is_valid_at(0)));
        for algorithm in [key.key_type(), "rsa-sha2-256", "ssh-ed25519-cert-v01@openssh.com"] {
            let _ = key.verify(algorithm, b"exchange hash", signature);
        }
    }
    let _ = HostKey::parse(data);
}

/// Parses an OpenSSH private key file and, on success, the rest of the text as its certificate line.
pub fn user_key(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (key_text, certificate) = text.split_once("\n\n").unwrap_or((&text, ""));
    if let Ok(key) = UserKey::parse(key_text, None) {
        let _ = key.with_certificate(certificate);
    }
}

/// Parses a `known_hosts` file and looks a few hosts up with keys taken from its own lines.
pub fn known_hosts(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (known, _) = KnownHosts::parse(&text);
    let keys: Vec<HostKey> = text
        .lines()
        .filter_map(|line| line.split_whitespace().find(|field| field.starts_with("AAAA")))
        .filter_map(ironssh_fuzzing_base64)
        .filter_map(|blob| HostKey::parse(&blob).ok())
        .take(4)
        .collect();
    for name in ["server.example", "[server.example]:2222", "10.0.0.1"] {
        let _ = known.key_types(name);
        let _ = known.has_cert_authority(name);
        for key in &keys {
            let _ = known.check_at(name, key, 1_700_000_000);
        }
    }
}

/// Parses an `ssh_config` file, resolves a few hosts and applies them to a configuration.
pub fn ssh_config(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (config, _) = SshConfig::parse(&text);
    for host in ["server.example", "web-1", "", "*"] {
        let resolved = config.resolve(host);
        let mut client_config = Config::new(Credentials::password("user", "password"), HostKeyPolicy::AcceptAny);
        let _ = resolved.apply(&mut client_config);
    }
}

/// Decodes SFTP requests and responses (round trip for each), extension replies, and feeds the packet reader
/// in pieces of sizes taken from the input.
pub fn sftp(data: &[u8]) {
    if let Ok((id, request)) = Request::decode_packet(data) {
        let bytes = request
            .encode_packet(id)
            .unwrap_or_else(|e| panic!("a decoded request does not encode: {e}\n{request:?}"));
        let (again_id, again) = Request::decode_packet(&bytes[4..])
            .unwrap_or_else(|e| panic!("a re-encoded request does not decode: {e}\n{request:?}"));
        assert_eq!((again_id, again), (id, request), "the request changed in a round trip");
    }
    if let Ok((id, response)) = Response::decode_packet(data) {
        let bytes = response
            .encode_packet(id)
            .unwrap_or_else(|e| panic!("a decoded response does not encode: {e}\n{response:?}"));
        let (again_id, again) = Response::decode_packet(&bytes[4..])
            .unwrap_or_else(|e| panic!("a re-encoded response does not decode: {e}\n{response:?}"));
        assert_eq!(
            (again_id, again),
            (id, response),
            "the response changed in a round trip"
        );
    }
    let _ = StatVfs::decode(data);
    let _ = Limits::decode(data);
    if let Some(message) = ScpMessage::decode(data) {
        let line = message
            .encode()
            .unwrap_or_else(|| panic!("{message:?} does not encode"));
        assert_eq!(ScpMessage::decode(&line[..line.len() - 1]), Some(message));
    }
    let mut reader = PacketReader::new();
    let mut rest = data;
    while let Some((&size, tail)) = rest.split_first() {
        let (piece, tail) = tail.split_at(usize::from(size).min(tail.len()));
        reader.push(piece);
        rest = tail;
        while let Ok(Some(_)) = reader.next_packet() {}
    }
}

/// Runs an SFTP server over an in-memory file system on what a hostile client sends: after `SSH_FXP_INIT`,
/// a sequence of packet payloads, each prefixed by a length byte. Every reply must decode; extended
/// requests that decode must encode back the same.
pub fn sftp_server(data: &[u8]) {
    let mut server = SftpServer::new(MemoryFs::new());
    let init = Hello {
        version: 3,
        extensions: Vec::new(),
    };
    let init = init
        .encode_packet(packet_type::INIT)
        .unwrap_or_else(|e| panic!("INIT does not encode: {e}"));
    server.receive(&init).unwrap_or_else(|e| panic!("INIT is refused: {e}"));
    let _ = server.poll_reply();
    let mut rest = data;
    while let Some((&size, tail)) = rest.split_first() {
        let (payload, tail) = tail.split_at(usize::from(size).min(tail.len()));
        rest = tail;
        if let Ok((_, Request::Extended { name, data })) = Request::decode_packet(payload)
            && let Ok(Some(extended)) = ExtendedRequest::from_request(&name, &data)
        {
            let again = extended
                .to_request()
                .unwrap_or_else(|e| panic!("a decoded extended request does not encode: {e}\n{extended:?}"));
            let Request::Extended { data: again, .. } = again else {
                panic!("an extended request encodes as another request");
            };
            assert_eq!(
                ExtendedRequest::from_request(&name, &again).ok().flatten().as_ref(),
                Some(&extended),
                "the extended request changed in a round trip"
            );
        }
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        if server.receive(&[&len.to_be_bytes()[..], payload].concat()).is_err() {
            return;
        }
        while let Some(reply) = server.poll_reply() {
            if let Err(e) = Response::decode_packet(reply.get(4..).unwrap_or_default()) {
                panic!("a reply does not decode: {e}\n{reply:?}");
            }
        }
    }
}

/// Feeds a client connector what a hostile server sends: an identification line, then the input in pieces
/// whose sizes come from the input's first bytes. Errors are expected; panics and hangs are not.
pub fn client(data: &[u8]) {
    let config = Config::new(Credentials::password("user", "password"), HostKeyPolicy::AcceptAny);
    let Ok(mut client) = ClientConnector::new(config) else {
        panic!("the default configuration is refused");
    };
    let _ = client.take_output();
    if client.receive(b"SSH-2.0-fuzz\r\n").is_err() {
        return;
    }
    let (sizes, mut rest) = data.split_at(data.len().min(4));
    for &size in sizes.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let (piece, tail) = rest.split_at((usize::from(size) + 1).min(rest.len()));
        rest = tail;
        if client.receive(piece).is_err() {
            break;
        }
        let _ = client.take_output();
        while client.poll_event().is_some() {}
    }
}

/// A throwaway Ed25519 host key for the server oracle, generated for it and used nowhere else.
const FUZZ_HOST_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBrfVGIzzkAJJvAOqU3op4BJcu+S+MkYCnZ2DnkwTgwsAAAAJhh3/UQYd/1
EAAAAAtzc2gtZWQyNTUxOQAAACBrfVGIzzkAJJvAOqU3op4BJcu+S+MkYCnZ2DnkwTgwsA
AAAEC7QVg3LMO0qaQ20EKnVByzjbRwJ10tdorF6STqHED0gGt9UYjPOQAkm8A6pTeingEl
y75L4yRgKdnYOeTBODCwAAAAD2lyb25zc2gtZnV6emluZwECAwQFBg==
-----END OPENSSH PRIVATE KEY-----
";

/// The in-process test server (`ServerConnector`) fed client bytes in pieces whose sizes the first bytes
/// choose, like [`client`]: it must fail cleanly, never panic.
pub fn server(data: &[u8]) {
    let Ok(host_key) = UserKey::from_openssh(FUZZ_HOST_KEY, None) else {
        panic!("the fuzzing host key does not parse");
    };
    let mut config = ServerConfig::new(host_key);
    config.passwords.push(("user".to_owned(), "password".to_owned()));
    let Ok(mut server) = ServerConnector::new(config) else {
        panic!("the server configuration is refused");
    };
    let _ = server.take_output();
    if server.receive(b"SSH-2.0-fuzz\r\n").is_err() {
        return;
    }
    let (sizes, mut rest) = data.split_at(data.len().min(4));
    for &size in sizes.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let (piece, tail) = rest.split_at((usize::from(size) + 1).min(rest.len()));
        rest = tail;
        if server.receive(piece).is_err() {
            break;
        }
        let _ = server.take_output();
        while server.poll_event().is_some() {}
    }
}

/// A client and the test server, logged in with a session channel running `cat`; `None` if that fails.
fn logged_in_pair() -> Option<(ClientConnector, ServerConnector)> {
    let host_key = UserKey::from_openssh(FUZZ_HOST_KEY, None).ok()?;
    let mut server_config = ServerConfig::new(host_key);
    server_config.passwords.push(("user".to_owned(), "password".to_owned()));
    let mut server = ServerConnector::new(server_config).ok()?;
    let mut config = Config::new(Credentials::password("user", "password"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).ok()?;
    let mut channel = None;
    for _ in 0..64 {
        let to_server = client.take_output();
        let to_client = server.take_output();
        server.receive(&to_server).ok()?;
        client.receive(&to_client).ok()?;
        while let Some(event) = client.poll_event() {
            if event == Event::Authenticated {
                channel = Some(client.open_session().ok()?);
            }
            if let (Event::ChannelOpened(id), Some(channel)) = (&event, channel)
                && *id == channel
            {
                client.exec(channel, "cat").ok()?;
            }
        }
        while server.poll_event().is_some() {}
        if to_server.is_empty() && to_client.is_empty() {
            return channel.map(|_| (client, server));
        }
    }
    None
}

/// A logged-in client (with an open session channel, number 0 on both sides) fed message payloads from the
/// server: each piece is one payload, its length chosen by the first bytes. Reaches what [`client`] cannot:
/// channel, global request and rekey handling after authentication. It must fail cleanly, never panic.
pub fn client_session(data: &[u8]) {
    let Some((mut client, mut server)) = logged_in_pair() else {
        panic!("the client does not log in to the test server");
    };
    let (sizes, mut rest) = data.split_at(data.len().min(4));
    for &size in sizes.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let (payload, tail) = rest.split_at((usize::from(size) + 1).min(rest.len()));
        rest = tail;
        if server.send_payload(payload).is_err() {
            break;
        }
        if client.receive(&server.take_output()).is_err() {
            break;
        }
        while client.poll_event().is_some() {}
        // The client's answers go back, so a rekey or a channel exchange it starts can go on.
        if server.receive(&client.take_output()).is_err() {
            break;
        }
        while server.poll_event().is_some() {}
    }
}

/// One key exchange with a hostile peer, for each method (the post-quantum hybrids included): the first
/// byte picks the method, the second the side. A real client and the test server exchange their `KEXINIT`s;
/// then the server gets the rest of the input as the client's `SSH_MSG_KEX_ECDH_INIT` public value, or the
/// client gets it as the server's `SSH_MSG_KEX_ECDH_REPLY` (public value, then signature, split by the third
/// byte), with the real host key. It must fail cleanly, never panic.
pub fn key_exchange(data: &[u8]) {
    let [method, side, split, rest @ ..] = data else {
        return;
    };
    let methods = ironssh_crypto::KexMethod::NAMES;
    let Some(&method) = methods.get(usize::from(*method) % methods.len()) else {
        return;
    };
    let Ok(host_key) = UserKey::from_openssh(FUZZ_HOST_KEY, None) else {
        panic!("the fuzzing host key does not parse");
    };
    let host_key_blob = host_key.public_key_blob().to_vec();
    let mut server_config = ServerConfig::new(host_key);
    server_config.algorithms.kex = vec![method.to_owned()];
    let Ok(mut server) = ServerConnector::new(server_config) else {
        panic!("the server configuration is refused");
    };
    let mut config = Config::new(Credentials::password("user", "password"), HostKeyPolicy::AcceptAny);
    config.algorithms.kex = vec![method.to_owned()];
    let Ok(mut client) = ClientConnector::new(config) else {
        panic!("the client configuration is refused");
    };
    // Identification lines and KEXINITs both ways; the client's own ECDH init goes nowhere.
    if server.receive(&client.take_output()).is_err() {
        return;
    }
    let to_client = server.take_output();
    if client.receive(&to_client).is_err() {
        return;
    }
    let _ = client.take_output();
    if side % 2 == 0 {
        let init = ironssh_pdu::KexEcdhInit {
            client_public_key: rest.to_vec(),
        };
        let Ok(payload) = encode_vec(&init) else {
            return;
        };
        let _ = server.receive(&plain_packet(&payload));
        while server.poll_event().is_some() {}
    } else {
        let (public, signature) = rest.split_at(usize::from(*split).min(rest.len()));
        let reply = ironssh_pdu::KexEcdhReply {
            host_key: host_key_blob,
            server_public_key: public.to_vec(),
            signature: signature.to_vec(),
        };
        let Ok(payload) = encode_vec(&reply) else {
            return;
        };
        let _ = client.receive(&plain_packet(&payload));
        while client.poll_event().is_some() {}
    }
}

/// A payload framed as a packet before the first `SSH_MSG_NEWKEYS` (no encryption, no MAC).
fn plain_packet(payload: &[u8]) -> Vec<u8> {
    let framing = Framing::INITIAL;
    let padding = vec![0u8; framing.padding_len(payload.len())];
    let mut dst = ironssh_pdu::WriteBuf::new();
    if ironssh_pdu::encode_packet(&mut dst, &framing, payload, &padding).is_err() {
        return Vec::new();
    }
    dst.into_inner()
}

/// The zlib streams of SSH compression: one decompressor fed the input in pieces (sizes from the first
/// bytes) as successive payloads, which may fail but must not panic or expand past the packet limit; and
/// the same pieces compressed and decompressed, which must come back unchanged.
pub fn compression(data: &[u8]) {
    use ironssh_connector::compression::{Compressor, Decompressor};

    let (sizes, rest) = data.split_at(data.len().min(4));
    let mut pieces = Vec::new();
    let mut remaining = rest;
    for &size in sizes.iter().cycle() {
        if remaining.is_empty() {
            break;
        }
        let (piece, tail) = remaining.split_at((usize::from(size) * 16 + 1).min(remaining.len()));
        pieces.push(piece);
        remaining = tail;
    }
    let mut hostile = Decompressor::new();
    for piece in &pieces {
        match hostile.decompress(piece) {
            Ok(payload) => assert!(
                payload.len() <= ironssh_pdu::packet::MAX_PACKET_LENGTH,
                "a payload of {} bytes",
                payload.len()
            ),
            Err(_) => break,
        }
    }
    let (mut compressor, mut decompressor) = (Compressor::new(), Decompressor::new());
    for piece in &pieces {
        let compressed = compressor
            .compress(piece)
            .unwrap_or_else(|e| panic!("compression failed: {e}"));
        let back = decompressor
            .decompress(&compressed)
            .unwrap_or_else(|e| panic!("our own compressed payload does not decompress: {e}"));
        assert_eq!(back.as_slice(), *piece, "a payload changed in a compression round trip");
    }
}

/// A small standard base64 decoder for the known_hosts oracle (no dependency for it).
fn ironssh_fuzzing_base64(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// An oracle: takes arbitrary bytes, panics on a broken invariant.
pub type Oracle = fn(&[u8]);

/// Every oracle, for the smoke test.
pub const ORACLES: &[(&str, Oracle)] = &[
    ("message", message),
    ("packet", packet),
    ("host_key", host_key),
    ("user_key", user_key),
    ("known_hosts", known_hosts),
    ("ssh_config", ssh_config),
    ("sftp", sftp),
    ("sftp_server", sftp_server),
    ("client", client),
    ("server", server),
    ("client_session", client_session),
    ("key_exchange", key_exchange),
    ("compression", compression),
];
