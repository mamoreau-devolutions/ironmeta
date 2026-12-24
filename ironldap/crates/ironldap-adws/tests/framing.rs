//! The records of the message framing, and the frames of the negotiate stream.

use ironldap_adws::framing::{ENCODING_BINARY_SESSION, MODE_DUPLEX, Record, UPGRADE_NEGOTIATE, preamble};
use ironldap_adws::negotiate::{Handshake, MAX_DATA, read_data, write_data};

const VIA: &str = "net.tcp://SampleServer/SampleApp/";

fn records(mut bytes: &[u8]) -> Vec<Record<'_>> {
    let mut records = Vec::new();
    while let Some((record, len)) = Record::read(bytes, 1000).expect("a record") {
        records.push(record);
        bytes = &bytes[len..];
    }
    assert!(bytes.is_empty());
    records
}

/// The preamble of \[MC-NMF\] 4.1.1, then the request to protect the stream.
#[test]
fn opens_a_session() {
    let bytes = preamble(VIA).expect("encode");
    let example = [&[0, 1, 0, 1, 2, 2, 0x21], VIA.as_bytes(), &[3, 8]].concat();
    let upgrade = bytes.strip_prefix(example.as_slice()).expect("the example");
    assert_eq!(upgrade, [&[9, 21], UPGRADE_NEGOTIATE.as_bytes()].concat());
    assert_eq!(
        records(&bytes),
        [
            Record::Version { major: 1, minor: 0 },
            Record::Mode(MODE_DUPLEX),
            Record::Via(VIA),
            Record::KnownEncoding(ENCODING_BINARY_SESSION),
            Record::UpgradeRequest(UPGRADE_NEGOTIATE),
        ]
    );
    preamble("").expect_err("no address");
}

#[test]
fn reads_what_it_writes_and_waits_for_the_rest() {
    let payload = vec![7; 300];
    for record in [
        Record::Version { major: 1, minor: 0 },
        Record::Mode(2),
        Record::Via("a"),
        Record::KnownEncoding(8),
        Record::ExtensibleEncoding("text/xml"),
        Record::SizedEnvelope(&payload),
        Record::End,
        Record::Fault("http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound"),
        Record::UpgradeRequest("application/ssl-tls"),
        Record::UpgradeResponse,
        Record::PreambleAck,
        Record::PreambleEnd,
    ] {
        let mut bytes = Vec::new();
        record.write(&mut bytes).expect("encode");
        for end in 0..bytes.len() {
            assert_eq!(Record::read(&bytes[..end], 1000).expect("a part of a record"), None);
        }
        let len = bytes.len();
        bytes.push(0xFF);
        assert_eq!(Record::read(&bytes, 1000).expect("a record"), Some((record, len)));
    }
}

#[test]
fn refuses_records_that_are_not_valid() {
    for bytes in [
        &[0x05, 1, 0, 0][..],                        // an unsized envelope
        &[0x0D],                                     // an unknown record
        &[0x02, 0],                                  // an empty URI
        &[0x02, 1, 0xFF],                            // not UTF-8
        &[0x02, 0x81, 0x10],                         // a URI of 2049 bytes
        &[0x06, 0],                                  // an empty envelope
        &[0x06, 0xE9, 0x07],                         // an envelope of 1001 bytes
        &[0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],       // more than 31 bits
        &[0x06, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01], // more than five bytes
    ] {
        Record::read(bytes, 1000).expect_err("not a record");
    }
    Record::SizedEnvelope(&[])
        .write(&mut Vec::new())
        .expect_err("an empty envelope");
}

#[test]
fn handshakes_and_data() {
    for (frame, expected) in [
        (Handshake::InProgress(&[1, 2]), vec![0x16, 1, 0, 0, 2, 1, 2]),
        (Handshake::Done(&[]), vec![0x14, 1, 0, 0, 0]),
        (
            Handshake::Error(0x8009_030C),
            vec![0x15, 1, 0, 0, 8, 0, 0, 0, 0, 0x80, 0x09, 0x03, 0x0C],
        ),
    ] {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).expect("encode");
        assert_eq!(bytes, expected);
        for end in 0..bytes.len() {
            assert_eq!(Handshake::read(&bytes[..end]).expect("a part of a frame"), None);
        }
        assert_eq!(Handshake::read(&bytes).expect("a frame"), Some((frame, bytes.len())));
    }
    for bytes in [&[0x17][..], &[0x16, 1, 0, 0, 0], &[0x15, 1, 0, 0, 1, 0]] {
        Handshake::read(bytes).expect_err("not a frame");
    }
    Handshake::InProgress(&[])
        .write(&mut Vec::new())
        .expect_err("an empty token");
    Handshake::Done(&vec![0; 65_536])
        .write(&mut Vec::new())
        .expect_err("a token that is too long");
    let debug = format!("{:?}", Handshake::InProgress(&[0x41; 3]));
    assert_eq!(debug, "InProgress(3 bytes)");

    let mut bytes = Vec::new();
    write_data(&mut bytes, &[5; 0x0102]).expect("encode");
    assert_eq!(bytes[..4], [2, 1, 0, 0]);
    assert_eq!(read_data(&bytes[..3]).expect("a part of a frame"), None);
    assert_eq!(read_data(&bytes[..bytes.len() - 1]).expect("a part of a frame"), None);
    assert_eq!(
        read_data(&bytes).expect("a frame"),
        Some(([5; 0x0102].as_slice(), bytes.len()))
    );
    write_data(&mut Vec::new(), &vec![0; MAX_DATA + 1]).expect_err("too much data");
    read_data(&[0x31, 0xFC, 0, 0]).expect_err("too much data");
}
