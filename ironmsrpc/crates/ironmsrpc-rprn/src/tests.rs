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
}
