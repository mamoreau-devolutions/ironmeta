#![allow(clippy::unwrap_used)]

use ironmsrpc_core::utf16le;
use ironmsrpc_ndr::{NdrSyntax, decode, encode};

use crate::binxml::file_time;
use crate::variant::EvtRpcVariantList;
use crate::{
    EventRecord, EventSystem, Variant, clear_log_stub, control_response, error, event_values, export_log_stub,
    log_info_response, next_response, parse_binxml, register_log_query_stub,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(16)).collect();
    digits
        .chunks(2)
        .map(|b| u8::try_from(b[0] * 16 + b[1]).unwrap())
        .collect()
}

/// The event of [MS-EVEN6] 4.8: a template in a template, with values left out. The time and the record number are
/// those of its bytes, not of the text next to them.
#[test]
fn the_event_of_the_specification() {
    let event = parse_binxml(&hex(include_str!("event.hex"))).unwrap();
    assert_eq!(
        event.to_string(),
        concat!(
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>",
            "<Provider Name=\"Microsoft-Windows-Wevttest\" Guid=\"{03f41308-fa7b-4fb3-98b8-c2ed0a40d1ef}\"/>",
            "<EventID>100</EventID><Version>0</Version><Level>1</Level><Task>100</Task><Opcode>1</Opcode>",
            "<Keywords>0x4000000000e00000</Keywords><TimeCreated SystemTime=\"2006-06-14T21:40:54.6258076Z\"/>",
            "<EventRecordID>6</EventRecordID><Correlation/><Execution ProcessID=\"2088\" ThreadID=\"2464\"/>",
            "<Channel>Microsoft-Windows-Wevttest/Operational/Wevttest</Channel>",
            "<Computer>michaelm4-lh.ntdev.corp.microsoft.com</Computer>",
            "<Security UserID=\"S-1-5-21-397955417-626881126-188441444-2967838\"/></System>",
            "<UserData><MyEvent xmlns:auto-ns2=\"http://schemas.microsoft.com/win/2004/08/events\" xmlns=\"myNs\">",
            "<Property>1</Property><Property2>2</Property2></MyEvent></UserData></Event>"
        )
    );
    let system = EventSystem::new(&event).unwrap();
    assert_eq!(system.provider, "Microsoft-Windows-Wevttest");
    assert_eq!((system.event_id, system.qualifiers), (100, None));
    assert_eq!((system.process_id, system.record_id), (Some(2088), Some(6)));
    assert_eq!(
        system.descriptor().to_bytes(),
        [100, 0, 0, 0, 1, 1, 100, 0, 0, 0, 0xE0, 0, 0, 0, 0, 0x40]
    );
    assert_eq!(event_values(&event), ["1", "2"]);
}

/// Cut anywhere, or with any byte changed, an event is an error or another event.
#[test]
fn a_damaged_event() {
    let event = hex(include_str!("event.hex"));
    for len in 0..event.len() - 2 {
        assert!(parse_binxml(&event[..len]).is_err(), "{len}");
    }
    for i in 0..event.len() {
        for flip in [1, 0x40, 0xFF] {
            let mut damaged = event.clone();
            damaged[i] ^= flip;
            if let Ok(event) = parse_binxml(&damaged) {
                let _ = (event.to_string(), EventSystem::new(&event));
            }
        }
    }
}

fn name(name: &str) -> Vec<u8> {
    let len = u16::try_from(name.len()).unwrap().to_le_bytes();
    [&[0, 0], &len[..], &utf16le(name), &[0, 0]].concat()
}

/// An element of a template, with `content` as it is encoded.
fn element(tag: &str, content: &[u8]) -> Vec<u8> {
    [&[1, 0xFF, 0xFF, 0, 0, 0, 0], &name(tag)[..], &[2], content, &[4]].concat()
}

/// An instance of the template `element` with `values`: their types and bytes.
fn template(element: &[u8], values: &[(u8, &[u8])]) -> Vec<u8> {
    let len = u32::try_from(element.len() + 1).unwrap().to_le_bytes();
    let mut bytes = [&[0x0C, 0], &[7; 16][..], &len, element, &[0]].concat();
    bytes.extend(u32::try_from(values.len()).unwrap().to_le_bytes());
    for (kind, value) in values {
        bytes.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
        bytes.extend([*kind, 0]);
    }
    bytes.extend(values.iter().flat_map(|(_, value)| value.iter().copied()));
    bytes.push(0);
    bytes
}

/// The text of a value.
fn text_of(kind: u8, value: &[u8]) -> Result<String, String> {
    let template = template(&element("E", &[0x0D, 0, 0, kind]), &[(kind, value)]);
    let element = parse_binxml(&template).map_err(|e| e.to_string())?;
    Ok(element.text())
}

#[test]
fn values_as_text() {
    let cases: &[(u8, &[u8], &str)] = &[
        (0x00, &[], ""),
        (0x01, &[b'a', 0, 0xE9, 0, 0, 0], "a\u{e9}"),
        (0x02, b"ab\0", "ab"),
        (0x03, &[0xFE], "-2"),
        (0x04, &[0xFE], "254"),
        (0x05, &[0xFE, 0xFF], "-2"),
        (0x07, &[0xFE, 0xFF, 0xFF, 0xFF], "-2"),
        (0x09, &[0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], "-2"),
        (0x0B, &[0, 0, 0xC0, 0x3F], "1.5"),
        (0x0C, &[0, 0, 0, 0, 0, 0, 0xF8, 0xBF], "-1.5"),
        (0x0D, &[1, 0, 0, 0], "true"),
        (0x0D, &[0], "false"),
        (0x0E, &[0x0A, 0xFF], "0AFF"),
        (0x10, &[0x12, 0, 0, 0, 0, 0, 0, 0], "0x12"),
        (0x11, &[0; 8], "1601-01-01T00:00:00.0000000Z"),
        (
            0x12,
            &[0xE8, 7, 2, 0, 4, 0, 29, 0, 1, 0, 2, 0, 3, 0, 4, 0],
            "2024-02-29T01:02:03.004Z",
        ),
        (0x13, &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0], "S-1-5-18"),
        (0x14, &[0x12, 0, 0, 0], "0x12"),
    ];
    for (kind, value, expected) in cases {
        assert_eq!(text_of(*kind, value).as_deref(), Ok(*expected), "{kind:#x}");
    }
    assert!(text_of(0x08, &[1, 2, 3]).is_err());
    assert!(text_of(0x08, &[1, 2, 3, 4, 5]).is_err());
    assert!(text_of(0x23, &[1]).is_err());
}

#[test]
fn dates() {
    // From a Unix time, by its difference with 1601.
    let ticks = |unix: u64| (unix + 11_644_473_600) * 10_000_000;
    for (unix, date) in [
        (951_782_400, "2000-02-29T00:00:00.0000000Z"),
        (951_868_800, "2000-03-01T00:00:00.0000000Z"),
        (1_704_067_199, "2023-12-31T23:59:59.0000000Z"),
        (4_107_542_400, "2100-03-01T00:00:00.0000000Z"),
    ] {
        assert_eq!(file_time(ticks(unix)), date);
    }
    assert!(file_time(u64::MAX).starts_with("60056-"));
}

/// The element that holds an array is repeated for each of its items.
#[test]
fn arrays() {
    let data = element("Data", &[0x0D, 0, 0, 0x81]);
    let root = element("Event", &data);
    let render = |kind, value: &[u8]| {
        let event = parse_binxml(&template(&root, &[(kind, value)])).unwrap();
        event.elements().map(crate::XmlElement::text).collect::<Vec<_>>()
    };
    assert_eq!(render(0x81, &utf16le("one\0\0two\0")), ["one", "", "two"]);
    assert_eq!(render(0x82, b"one\0two\0"), ["one", "two"]);
    assert_eq!(render(0x86, &[1, 0, 2, 0]), ["1", "2"]);
    assert_eq!(
        render(0x93, &[1, 0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 0, 0, 1]),
        ["S-1-5", "S-1-1"]
    );
    assert_eq!(render(0x81, &[]), [""]);
}

/// An element with much content that gives nothing, repeated for each item of an array: the time went with the
/// product of both, and nothing counted it.
#[test]
fn content_that_gives_nothing() {
    // Empty texts, then the array.
    let mut content = [0x05, 1, 0, 0].repeat(2000);
    content.extend([0x0D, 0, 0, 0x84]);
    let event = template(&element("E", &content), &[(0x84, &[0; 60_000])]);
    let refused = parse_binxml(&event).unwrap_err().to_string();
    assert!(refused.contains("too large"), "{refused}");
}

/// Text that is not that of XML is escaped, or replaced.
#[test]
fn escapes() {
    let template = template(
        &element("E", &[0x0D, 0, 0, 1]),
        &[(1, &utf16le("<a & \"b\">\r\n\u{1}"))],
    );
    let event = parse_binxml(&template).unwrap();
    assert_eq!(event.to_string(), "<E>&lt;a &amp; \"b\"&gt;&#13;\n\u{FFFD}</E>");
    // A name goes into the XML as it is: one with markup is refused.
    assert!(parse_binxml(&self::template(&element("E/><F", &[]), &[])).is_err());
}

/// An event of 2 KB that would take exabytes: each template uses its value twice, and the value is such a template.
#[test]
fn templates_that_multiply() {
    let twice = element("E", &[0x0D, 0, 0, 0x21, 0x0D, 0, 0, 0x21]);
    let mut event = template(&twice, &[(0x04, &[1])]);
    for _ in 0..40 {
        event = template(&twice, &[(0x21, &event)]);
    }
    let refused = parse_binxml(&event).unwrap_err().to_string();
    assert!(refused.contains("too large"), "{refused}");
    // One in another, too deep.
    let once = element("E", &[0x0D, 0, 0, 0x21]);
    let mut event = template(&once, &[(0x04, &[1])]);
    for _ in 0..100 {
        event = template(&once, &[(0x21, &event)]);
    }
    let refused = parse_binxml(&event).unwrap_err().to_string();
    assert!(refused.contains("too deep"), "{refused}");
    // Elements in an element, too deep.
    let deep = (0..5000).fold(Vec::new(), |inner, _| {
        if inner.len() < 60_000 {
            element("E", &inner)
        } else {
            inner
        }
    });
    assert!(parse_binxml(&template(&deep, &[])).is_err());
}

#[test]
fn the_values_of_a_message() {
    let values = [
        Variant::Null,
        Variant::Boolean(true),
        Variant::UInt32(7),
        Variant::UInt64(1 << 40),
        Variant::String("text".to_owned()),
        Variant::Guid(crate::EVENT_SERVICE.uuid),
        Variant::BooleanArray(vec![true, false]),
        Variant::UInt32Array(vec![1, 2]),
        Variant::UInt64Array(vec![3]),
        Variant::StringArray(vec!["a".to_owned(), String::new()]),
        Variant::GuidArray(vec![crate::EVENT_SERVICE.uuid]),
    ];
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let bytes = encode(syntax, &EvtRpcVariantList::from(&values[..])).unwrap();
        let list: EvtRpcVariantList = decode(syntax, &bytes).unwrap();
        assert_eq!(Vec::<Variant>::from(list), values);
    }
    // Worked out from the IDL: the count, the pointer and its referent; each variant is aligned to 8 in NDR20 too, for
    // the 64 bits of one of its arms.
    let one = EvtRpcVariantList::from(&[Variant::UInt32(7)][..]);
    let bytes = encode(NdrSyntax::Ndr20, &one).unwrap();
    assert_eq!(
        bytes,
        [
            1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0
        ]
    );
}

#[test]
fn a_query() {
    let stub = register_log_query_stub(NdrSyntax::Ndr20, Some("A"), "*", 0x101).unwrap();
    assert_eq!(
        stub,
        [
            0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'A', 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'*', 0,
            0, 0, 1, 1, 0, 0,
        ]
    );
}

/// A result of one event with the BinXml `xml`.
fn record(xml: &[u8]) -> Vec<u8> {
    let xml_len = u32::try_from(xml.len()).unwrap();
    let mut bytes = Vec::new();
    for field in [xml_len + 28 + 40, 16, 16, 28 + xml_len, xml_len] {
        bytes.extend(field.to_le_bytes());
    }
    bytes.extend(xml);
    for field in [1, 5, 40, 24, 2, 1, 0, 24] {
        bytes.extend(u32::to_le_bytes(field));
    }
    bytes.extend(10u64.to_le_bytes());
    bytes.extend(11u64.to_le_bytes());
    bytes
}

fn next(offsets: &[u32], sizes: &[u32], buffer: &[u8]) -> Result<(Vec<EventRecord>, u32), String> {
    let mut e = ironmsrpc_ndr::NdrEncoder::new(NdrSyntax::Ndr20);
    e.write_value(&u32::try_from(offsets.len()).unwrap()).unwrap();
    e.write_value(&Some(offsets.to_vec())).unwrap();
    e.write_value(&Some(sizes.to_vec())).unwrap();
    e.write_value(&u32::try_from(buffer.len()).unwrap()).unwrap();
    e.write_value(&Some(buffer.to_vec())).unwrap();
    e.write_value(&error::SUCCESS).unwrap();
    next_response(NdrSyntax::Ndr20, &e.into_inner()).map_err(|e| e.to_string())
}

#[test]
fn a_result_set() {
    let bytes = record(b"xml");
    let len = u32::try_from(bytes.len()).unwrap();
    let expected = EventRecord {
        binxml: b"xml".to_vec(),
        subquery_ids: vec![5],
        channel: 1,
        record_numbers: vec![10, 11],
    };
    let two = [&bytes[..], &bytes].concat();
    let (records, _) = next(&[0, len], &[len, len], &two).unwrap();
    assert_eq!(records, [expected.clone(), expected]);
    // Outside of the buffer, not as many of each, or the same bytes again and again.
    assert!(next(&[1], &[len], &bytes).is_err());
    assert!(next(&[u32::MAX], &[u32::MAX], &bytes).is_err());
    assert!(next(&[0], &[], &bytes).is_err());
    assert!(next(&[0, 0], &[len, len], &bytes).is_err());
    for cut in 0..bytes.len() {
        assert!(EventRecord::parse(&bytes[..cut]).is_err(), "{cut}");
    }
    // Counts that would overflow.
    for field in [8, 12, 16, 23, 39, 51] {
        let mut hostile = bytes.clone();
        hostile[field..field + 4].fill(0xFF);
        assert!(EventRecord::parse(&hostile).is_err(), "{field}");
    }
}

#[test]
fn a_property_of_a_log() {
    let response = |kind: u8| {
        let value = [1, 0, 0, 0, 9, 9, 9, 9, 7, 7, 7, 7, kind, 0, 0, 0];
        let stub = [&[16, 0, 0, 0], &value[..], &[16, 0, 0, 0, 0, 0, 0, 0]].concat();
        log_info_response(NdrSyntax::Ndr20, &stub)
    };
    assert_eq!(response(0x08).unwrap(), (Some(1), 0));
    assert_eq!(response(0x0D).unwrap(), (Some(1), 0));
    assert_eq!(response(0x0A).unwrap(), (Some(0x0909_0909_0000_0001), 0));
    assert!(response(0x01).is_err());
}

#[test]
fn clear_and_export_a_log() {
    let control = ironmsrpc_ndr::ContextHandle {
        attributes: 0,
        uuid: ironmsrpc_core::Uuid::new(7, 0, 0, [0; 8]),
    };
    let string = |text: &str| -> Vec<u8> {
        let units: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        let count = u8::try_from(units.len() / 2).unwrap();
        [&[count, 0, 0, 0, 0, 0, 0, 0, count, 0, 0, 0], &units[..]].concat()
    };
    let handle = [&[0, 0, 0, 0, 7][..], &[0; 15]].concat();

    let stub = clear_log_stub(NdrSyntax::Ndr20, &control, "Log", None).unwrap();
    // No file, no flags.
    assert_eq!(stub, [&handle[..], &string("Log"), &[0; 8]].concat());
    let stub = clear_log_stub(NdrSyntax::Ndr20, &control, "Log", Some("C:\\a")).unwrap();
    let expected = [&handle[..], &string("Log"), &[0, 0, 2, 0], &string("C:\\a"), &[0; 6]].concat();
    assert_eq!(stub, expected);

    let stub = export_log_stub(NdrSyntax::Ndr20, &control, Some("Log"), "*", "C:\\abc", 0x1001).unwrap();
    let expected = [
        &handle[..],
        &[0, 0, 2, 0],
        &string("Log"),
        &string("*"),
        &string("C:\\abc"),
        &[0, 0, 1, 0x10, 0, 0],
    ]
    .concat();
    assert_eq!(stub, expected);

    // The counts, the pointer and what is after it are aligned to 8.
    let stub = clear_log_stub(NdrSyntax::Ndr64, &control, "Log", Some("C:\\a")).unwrap();
    assert_eq!(&stub[24..32], &[4, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&stub[56..72], &[0, 0, 2, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0]);
    let stub = export_log_stub(NdrSyntax::Ndr64, &control, None, "*", "C:\\a", 2).unwrap();
    assert_eq!(&stub[24..40], &[0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&stub[stub.len() - 4..], &[2, 0, 0, 0]);

    // The server would clear the log without a copy.
    for path in ["", "C:\\a\0b"] {
        assert!(clear_log_stub(NdrSyntax::Ndr20, &control, "Log", Some(path)).is_err());
        assert!(export_log_stub(NdrSyntax::Ndr20, &control, None, "*", path, 1).is_err());
    }
    let response = [&handle[..], &[5, 0, 0, 0]].concat();
    assert_eq!(control_response(NdrSyntax::Ndr20, &response).unwrap(), (control, 5));
}

#[test]
fn operations() {
    let mut all = [crate::EVENT_SERVICE_READS, crate::EVENT_SERVICE_ACTIONS].concat();
    all.sort_unstable();
    assert_eq!(all, (0..=28).collect::<Vec<u16>>());
}
