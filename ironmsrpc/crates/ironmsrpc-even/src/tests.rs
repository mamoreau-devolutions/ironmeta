#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{NdrEncoder, NdrSyntax, RpcSid};

use crate::{EventLogRecord, ReadResponse, encode_record, event_type, open_elw_stub, parse_records, status};

fn record(n: u32) -> EventLogRecord {
    EventLogRecord {
        record_number: n,
        time_generated: 1_800_000_000,
        time_written: 1_800_000_001,
        event_id: 0x4000_1B58,
        event_type: event_type::INFORMATION,
        event_category: 0,
        source_name: String::from("Service Control Manager"),
        computer_name: String::from("DC1.contoso.com"),
        user_sid: Some(RpcSid::new(5, vec![18])),
        strings: vec![String::from("Windows Update"), String::from("running")],
        data: vec![1, 2, 3],
    }
}

#[test]
fn records() {
    let mut buffer = encode_record(&record(1));
    buffer.extend(encode_record(&EventLogRecord {
        user_sid: None,
        strings: Vec::new(),
        data: Vec::new(),
        ..record(2)
    }));
    let records = parse_records(&buffer).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0], record(1));
    assert_eq!(records[0].event_code(), 7000);
    assert_eq!(records[0].user_sid.as_ref().unwrap().to_string(), "S-1-5-18");
    assert_eq!(records[1].record_number, 2);
    assert!(records[1].strings.is_empty());

    let mut bad = encode_record(&record(1));
    bad[4] = 0;
    assert!(parse_records(&bad).is_err());
}

#[test]
fn read_response() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let buffer = encode_record(&record(7));
        let read = u32::try_from(buffer.len()).unwrap();
        let mut padded = buffer;
        padded.resize(1024, 0);
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&padded).unwrap();
        e.write_value(&read).unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&status::SUCCESS).unwrap();
        let response = ReadResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.records, vec![record(7)]);
    }
}

#[test]
fn open_request() {
    let stub = open_elw_stub(NdrSyntax::Ndr20, "System").unwrap();
    // Null server name; the name with room for a terminator (12 of 14 bytes, 6 of 7 characters); a null
    // RegModuleName; the versions.
    assert_eq!(&stub[..12], &[0, 0, 0, 0, 12, 0, 14, 0, 0, 0, 2, 0]);
    assert_eq!(&stub[12..24], &[7, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0]);
    assert_eq!(&stub[24..36], b"S\0y\0s\0t\0e\0m\0");
    assert_eq!(&stub[36..], &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
}

/// A string that its 16-bit length cannot hold is refused, not cut or sent with a wrong length.
#[test]
fn strings_too_long_for_their_length() {
    let longest = "a".repeat(32766);
    open_elw_stub(NdrSyntax::Ndr20, &longest).unwrap();
    for extra in [1, 2, 40_000] {
        let name = format!("{longest}{}", "a".repeat(extra));
        assert!(open_elw_stub(NdrSyntax::Ndr20, &name).is_err(), "{extra}");
    }
}

#[test]
fn report_event_request() {
    use crate::{NewEvent, report_event_stub};

    let handle = ironmsrpc_ndr::ContextHandle::default();
    let event = NewEvent {
        time: 1,
        event_type: 4,
        event_category: 2,
        event_id: 1000,
        computer_name: "pc",
        strings: &["a"],
        data: &[9],
    };
    let stub = report_event_stub(NdrSyntax::Ndr20, &handle, &event).unwrap();
    // Time, type, category, event ID, one string, one data byte.
    assert_eq!(&stub[20..36], &[1, 0, 0, 0, 4, 0, 2, 0, 0xE8, 3, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&stub[36..40], &[1, 0, 0, 0]);
    // The computer name: its length leaves room for a terminator.
    assert_eq!(&stub[40..44], &[4, 0, 6, 0]);
}

#[test]
fn log_information() {
    use crate::{get_log_information_response, get_log_information_stub};

    let stub = get_log_information_stub(NdrSyntax::Ndr20, &ironmsrpc_ndr::ContextHandle::default()).unwrap();
    assert_eq!(&stub[20..], &[0, 0, 0, 0, 4, 0, 0, 0]);
    // The conformant buffer (4 bytes: full), the size needed, STATUS_SUCCESS.
    let response = [4, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        get_log_information_response(NdrSyntax::Ndr20, &response).unwrap(),
        (true, 0)
    );
}

/// The offset of no data, or of no SID, means nothing: one outside of the record failed the read of the whole log.
#[test]
fn a_record_without_data() {
    let mut buffer = encode_record(&EventLogRecord {
        record_number: 7,
        ..EventLogRecord::default()
    });
    buffer[44..48].fill(0xFF);
    buffer[48..52].fill(0);
    buffer[52..56].fill(0xFF);
    let records = parse_records(&buffer).unwrap();
    assert_eq!(records[0].record_number, 7);
    assert!(records[0].data.is_empty());
    buffer[48] = 1;
    assert!(parse_records(&buffer).is_err());
}

#[test]
fn clear_a_log() {
    use crate::{clear_elfw_stub, status_response};

    let handle = ironmsrpc_ndr::ContextHandle::default();
    for (syntax, size) in [(NdrSyntax::Ndr20, 4), (NdrSyntax::Ndr64, 8)] {
        let none = clear_elfw_stub(syntax, &handle, None).unwrap();
        // The handle, then a null pointer.
        assert!(none.len() >= 20 + size && none[20..].iter().all(|b| *b == 0));
        assert_eq!(
            status_response(syntax, &[0x22, 0, 0, 0xC0]).unwrap(),
            status::ACCESS_DENIED
        );
    }
    let stub = clear_elfw_stub(NdrSyntax::Ndr20, &handle, Some(r"C:\a")).unwrap();
    // The referent; Length and MaximumLength of `\??\C:\a`, with room for a terminator; the buffer's referent and
    // counts.
    assert_eq!(&stub[20..32], &[0, 0, 2, 0, 16, 0, 18, 0, 4, 0, 2, 0]);
    assert_eq!(&stub[32..44], &[9, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0]);
    let path: Vec<u8> = r"\??\C:\a".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(&stub[44..], path);
    let stub = clear_elfw_stub(NdrSyntax::Ndr64, &handle, Some(r"C:\a")).unwrap();
    assert_eq!(&stub[24..36], &[0, 0, 2, 0, 0, 0, 0, 0, 16, 0, 18, 0]);

    let same = |a: &str, b: &str| {
        let stub = |p| clear_elfw_stub(NdrSyntax::Ndr20, &handle, Some(p)).unwrap();
        assert_eq!(stub(a), stub(b));
    };
    same(r"C:\a", r"\??\C:\a");
    same(r"\\?\C:\a", r"\??\C:\a");
    same(r"\\s\d\a", r"\??\UNC\s\d\a");
    // The server would clear the log without a copy, or put it somewhere else.
    for refused in [
        "", "a.evtx", r"C:a", r"C:\", r"\a", r"\\", r"\??\", r"\\.\a", "C:\\a\0b",
    ] {
        assert!(
            clear_elfw_stub(NdrSyntax::Ndr20, &handle, Some(refused)).is_err(),
            "{refused:?}"
        );
    }
}

#[test]
fn operations() {
    let mut all = [crate::EVENTLOG_READS, crate::EVENTLOG_ACTIONS].concat();
    all.sort_unstable();
    // The rest is only used on the machine itself.
    let expected: Vec<u16> = (0..=26).filter(|n| ![6, 19, 20, 21, 23].contains(n)).collect();
    assert_eq!(all, expected);
}
