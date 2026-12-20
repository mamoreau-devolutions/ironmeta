//! Live test against a real SSH server: version exchange and the server's `KEXINIT`.
//!
//! Skipped unless `IRONSSH_TEST_SERVER` is set (`host` or `host:port`, port 22 by default). It needs no
//! credentials: it disconnects before the key exchange.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use ironssh_pdu::{
    Encode, Framing, Identification, Message, VersionLine, decode_packet, encode_vec, read_version_line,
};

fn server() -> Option<String> {
    let server = std::env::var("IRONSSH_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    Some(if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    })
}

/// Reads from `stream` into `buf` until `parse` stops returning an incomplete error.
fn read_until<T>(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    mut parse: impl FnMut(&[u8]) -> ironssh_pdu::DecodeResult<(T, usize)>,
) -> (T, usize) {
    loop {
        match parse(buf) {
            Ok(done) => return done,
            Err(e) if e.is_incomplete() => {
                let mut chunk = [0u8; 4096];
                let n = stream.read(&mut chunk).expect("read");
                assert!(n > 0, "connection closed: {e}");
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) => panic!("{e}"),
        }
    }
}

#[test]
fn version_exchange_and_kexinit() {
    let Some(server) = server() else {
        return;
    };
    let mut stream = TcpStream::connect(&server).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    let ours = Identification::new("IronSSH_test");
    stream.write_all(&encode_vec(&ours).unwrap()).unwrap();

    let mut buf = Vec::new();
    let (ident, raw_line) = loop {
        // Lines before the identification are skipped.
        let (ident, consumed) = read_until(&mut stream, &mut buf, |b| {
            read_version_line(b).map(|(line, n)| match line {
                VersionLine::Identification(ident) => (Some((ident, b[..n].to_vec())), n),
                VersionLine::Other(_) => (None, n),
            })
        });
        buf.drain(..consumed);
        if let Some(found) = ident {
            break found;
        }
    };
    assert!(ident.is_ssh2(), "{ident:?}");
    // The parsed fields give back the exact line the server sent (V_S of the exchange hash).
    let raw_line = raw_line.strip_suffix(b"\n").unwrap();
    let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
    assert_eq!(raw_line, ident.to_line().as_bytes());

    let (payload, _) = read_until(&mut stream, &mut buf, |b| {
        decode_packet(b, &Framing::INITIAL).map(|(packet, n)| (packet.payload.to_vec(), n))
    });
    let Message::KexInit(kexinit) = Message::decode_payload(&payload).expect("decode KEXINIT") else {
        panic!("expected KEXINIT as the server's first packet");
    };
    assert!(!kexinit.kex_algorithms.is_empty());
    assert!(!kexinit.server_host_key_algorithms.is_empty());
    assert!(!kexinit.encryption_algorithms_server_to_client.is_empty());
    assert!(kexinit.compression_algorithms_server_to_client.contains("none"));
    // The decoded structure re-encodes to the exact payload.
    assert_eq!(encode_vec(&kexinit).unwrap(), payload);
    assert_eq!(kexinit.name(), "KexInit");
}
