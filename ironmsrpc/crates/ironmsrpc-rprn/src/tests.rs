#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::wildcard_imports)]

use ironmsrpc_ndr::{NdrEncoder, NdrSyntax};

use crate::*;

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

#[test]
fn printer_info_1() {
    // Two fixed portions, then the strings, with offsets from the start of each structure.
    let mut buffer = vec![0u8; 32];
    let put = |buffer: &mut Vec<u8>, structure: usize, field: usize, s: &str| {
        let offset = u32::try_from(buffer.len() - structure).unwrap();
        buffer[structure + field..structure + field + 4].copy_from_slice(&offset.to_le_bytes());
        buffer.extend(utf16z(s));
    };
    buffer[..4].copy_from_slice(&0x0080_0000u32.to_le_bytes());
    put(&mut buffer, 0, 4, "Printer A,Driver,Here");
    put(&mut buffer, 0, 8, "Printer A");
    put(&mut buffer, 16, 8, "Printer B");
    put(&mut buffer, 16, 12, "Second");
    let printers = parse_printer_info_1(&buffer, 2).unwrap();
    assert_eq!(
        printers,
        [
            PrinterInfo1 {
                flags: 0x0080_0000,
                description: Some("Printer A,Driver,Here".into()),
                name: Some("Printer A".into()),
                comment: None,
            },
            PrinterInfo1 {
                flags: 0,
                description: None,
                name: Some("Printer B".into()),
                comment: Some("Second".into()),
            },
        ]
    );
    assert!(parse_printer_info_1(&buffer[..20], 2).is_err());
}

#[test]
fn printer_info_2() {
    let mut buffer = vec![0u8; 84];
    let offset = u32::try_from(buffer.len()).unwrap();
    buffer[4..8].copy_from_slice(&offset.to_le_bytes());
    buffer.extend(utf16z("Microsoft Print to PDF"));
    buffer[52..56].copy_from_slice(&attributes::LOCAL.to_le_bytes());
    buffer[76..80].copy_from_slice(&3u32.to_le_bytes());
    let printer = parse_printer_info_2(&buffer, 1).unwrap().pop().unwrap();
    assert_eq!(printer.printer_name.as_deref(), Some("Microsoft Print to PDF"));
    assert_eq!(
        (printer.attributes, printer.jobs, printer.server_name),
        (attributes::LOCAL, 3, None)
    );
}

#[test]
fn enum_printers() {
    // A size query sends a null buffer.
    let stub = enum_printers_stub(NdrSyntax::Ndr20, enum_flags::LOCAL, None, 1, 0).unwrap();
    assert_eq!(stub, [2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(vec![1u8, 2, 3])).unwrap();
        e.write_value(&3u32).unwrap();
        e.write_value(&1u32).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            enum_response(syntax, &e.into_inner()).unwrap(),
            (vec![1, 2, 3], 3, 1, 0)
        );
    }
}

#[test]
fn driver_and_port_info() {
    let mut buffer = vec![0u8; 24];
    buffer[..4].copy_from_slice(&3u32.to_le_bytes());
    for (field, text) in [(4, "Microsoft Print To PDF"), (8, "Windows x64")] {
        let offset = u32::try_from(buffer.len()).unwrap();
        buffer[field..field + 4].copy_from_slice(&offset.to_le_bytes());
        buffer.extend(utf16z(text));
    }
    let driver = parse_driver_info_2(&buffer, 1).unwrap().pop().unwrap();
    assert_eq!(driver.version, 3);
    assert_eq!(driver.name.as_deref(), Some("Microsoft Print To PDF"));
    assert_eq!(driver.environment.as_deref(), Some(ENVIRONMENT_X64));
    assert_eq!(driver.driver_path, None);

    // Two port names; the offsets count from each structure.
    let mut buffer = vec![0u8; 8];
    buffer[..4].copy_from_slice(&8u32.to_le_bytes());
    buffer.extend(utf16z("LPT1:"));
    let second = u32::try_from(buffer.len() - 4).unwrap();
    buffer[4..8].copy_from_slice(&second.to_le_bytes());
    buffer.extend(utf16z("PORTPROMPT:"));
    assert_eq!(parse_port_info_1(&buffer, 2).unwrap(), ["LPT1:", "PORTPROMPT:"]);

    // Every structure points to the same long string: 4 KiB made 1 MiB, and 1 MiB would make 64 GiB.
    let mut buffer: Vec<u8> = (0..512u32).flat_map(|i| (2048 - 4 * i).to_le_bytes()).collect();
    buffer.resize(4096, 0x41);
    assert!(parse_port_info_1(&buffer, 512).is_err());
}

#[test]
fn start_doc_request() {
    let doc = DocInfo1 {
        doc_name: Some(WideString::from("d")),
        output_file: None,
        datatype: None,
    };
    let handle = ironmsrpc_ndr::ContextHandle::default();
    let stub = start_doc_printer_stub(NdrSyntax::Ndr20, &handle, &doc).unwrap();
    // Level, the union's discriminant, then the DOC_INFO_1 referent.
    assert_eq!(&stub[20..32], &[1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0]);
    let stub = start_doc_printer_stub(NdrSyntax::Ndr64, &handle, &doc).unwrap();
    // NDR64 aligns the structure, the union and its pointer arm to 8.
    #[rustfmt::skip]
    assert_eq!(&stub[20..48], &[
        0, 0, 0, 0, 1, 0, 0, 0,
        0, 0, 0, 0, 1, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0,
    ][..]);
}

#[test]
fn job_info_1() {
    let mut buffer = vec![0u8; 64];
    buffer[0] = 7;
    buffer[16..20].copy_from_slice(&64u32.to_le_bytes());
    buffer[28] = job_status::SPOOLING as u8;
    buffer[48..50].copy_from_slice(&2026u16.to_le_bytes());
    buffer[50] = 12;
    buffer.extend_from_slice(b"d\0o\0c\0\0\0");
    let jobs = parse_job_info_1(&buffer, 1).unwrap();
    assert_eq!(jobs[0].job_id, 7);
    assert_eq!(jobs[0].document.as_deref(), Some("doc"));
    assert_eq!(jobs[0].printer_name, None);
    assert_eq!(jobs[0].status, job_status::SPOOLING);
    assert_eq!((jobs[0].submitted.year, jobs[0].submitted.month), (2026, 12));
    assert!(parse_job_info_1(&buffer[..60], 1).is_err());
}
