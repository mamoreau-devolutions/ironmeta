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

/// The bytes are worked out from the IDL of [MS-RPRN] 6.
#[test]
fn job_and_printer_requests() {
    let handle = ironmsrpc_ndr::ContextHandle {
        attributes: 0,
        uuid: ironmsrpc_core::Uuid::new(1, 2, 3, [4; 8]),
    };
    let handle_bytes: &[u8] = &[0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 4, 4, 4, 4, 4, 4, 4];
    let check = |stub: Vec<u8>, expected: &[&[u8]]| assert_eq!(stub, [&[handle_bytes], expected].concat().concat());
    assert_eq!((OPNUM_SET_JOB, OPNUM_GET_JOB, OPNUM_SET_PRINTER), (2, 3, 7));

    // The job, the level, no buffer, its size.
    check(
        get_job_stub(NdrSyntax::Ndr20, &handle, 7, 4, 0).unwrap(),
        &[&[7, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
    );
    #[rustfmt::skip]
    check(get_job_stub(NdrSyntax::Ndr64, &handle, 7, 4, 2).unwrap(), &[&[
        7, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 2, 0, 0, 0,
    ]]);

    // The job, a null JOB_CONTAINER, the command.
    let delete = job_control::DELETE;
    check(
        set_job_stub(NdrSyntax::Ndr20, &handle, 7, delete).unwrap(),
        &[&[7, 0, 0, 0], &[0; 4], &[5, 0, 0, 0]],
    );
    check(
        set_job_stub(NdrSyntax::Ndr64, &handle, 7, delete).unwrap(),
        &[&[7, 0, 0, 0], &[0; 8], &[5, 0, 0, 0]],
    );

    // PRINTER_CONTAINER (the level, the same as the discriminant, a null pointer), DEVMODE_CONTAINER and
    // SECURITY_CONTAINER (a size, a null pointer), and the command.
    let purge = printer_control::PURGE;
    check(
        set_printer_stub(NdrSyntax::Ndr20, &handle, purge).unwrap(),
        &[&[0; 28], &[3, 0, 0, 0]],
    );
    check(
        set_printer_stub(NdrSyntax::Ndr64, &handle, purge).unwrap(),
        &[&[0; 60], &[3, 0, 0, 0]],
    );
}

fn put_u32(buffer: &mut [u8], field: usize, value: u32) {
    buffer[field..field + 4].copy_from_slice(&value.to_le_bytes());
}

/// One structure with `text <offset>` in each of the string fields.
fn structure_with_strings(size: usize, fields: &[usize]) -> Vec<u8> {
    let mut buffer = vec![0; size];
    for &field in fields {
        let offset = u32::try_from(buffer.len()).unwrap();
        put_u32(&mut buffer, field, offset);
        buffer.extend(utf16z(&format!("text {field}")));
    }
    buffer
}

fn text(field: usize) -> Option<String> {
    Some(format!("text {field}"))
}

/// Every field is at its own place: the offsets of `_DRIVER_INFO_6` ([MS-RPRN] 2.2.2.4.6).
#[test]
fn driver_info_6() {
    let mut buffer = structure_with_strings(80, &[4, 8, 12, 16, 20, 24, 32, 36, 64, 68, 72, 76]);
    put_u32(&mut buffer, 0, 4);
    // The other files and the previous names are not read.
    put_u32(&mut buffer, 28, u32::MAX);
    put_u32(&mut buffer, 40, u32::MAX);
    buffer[44..52].copy_from_slice(&0x01C6_94C5_9A8D_0000_u64.to_le_bytes());
    buffer[56..64].copy_from_slice(&0x000A_0000_65F4_0001_u64.to_le_bytes());
    let expected = DriverInfo6 {
        version: 4,
        name: text(4),
        environment: text(8),
        driver_path: text(12),
        data_file: text(16),
        config_file: text(20),
        help_file: text(24),
        monitor_name: text(32),
        datatype: text(36),
        date: 0x01C6_94C5_9A8D_0000,
        driver_version: [10, 0, 26100, 1],
        manufacturer: text(64),
        manufacturer_url: text(68),
        hardware_id: text(72),
        provider: text(76),
    };
    assert_eq!(parse_driver_info_6(&buffer, 1).unwrap(), [expected]);
    assert!(parse_driver_info_6(&[0; 79], 1).is_err());
}

/// Every field is at its own place: the offsets of `_JOB_INFO_4` ([MS-RPRN] 2.2.2.6.4).
#[test]
fn job_info_4() {
    let mut buffer = structure_with_strings(108, &[4, 8, 12, 16, 20, 24, 28, 32, 36, 44]);
    for field in [0, 52, 56, 60, 64, 68, 72, 76, 96, 100, 104] {
        put_u32(&mut buffer, field, u32::try_from(field).unwrap() + 1);
    }
    // The device mode and the security descriptor are not read, wherever they are.
    put_u32(&mut buffer, 40, u32::MAX);
    put_u32(&mut buffer, 48, u32::MAX);
    for (i, word) in [2026u16, 12, 0, 20, 23, 5, 9, 250].into_iter().enumerate() {
        buffer[80 + 2 * i..82 + 2 * i].copy_from_slice(&word.to_le_bytes());
    }
    let expected = JobInfo4 {
        job_id: 1,
        printer_name: text(4),
        machine_name: text(8),
        user_name: text(12),
        document: text(16),
        notify_name: text(20),
        datatype: text(24),
        print_processor: text(28),
        parameters: text(32),
        driver_name: text(36),
        status_text: text(44),
        status: 53,
        priority: 57,
        position: 61,
        start_time: 65,
        until_time: 69,
        total_pages: 73,
        size: 0x69_0000_004D,
        submitted: SystemTime {
            year: 2026,
            month: 12,
            day_of_week: 0,
            day: 20,
            hour: 23,
            minute: 5,
            second: 9,
            milliseconds: 250,
        },
        printing_time_ms: 97,
        pages_printed: 101,
    };
    assert_eq!(parse_job_info_4(&buffer, 1).unwrap(), [expected]);
    assert!(parse_job_info_4(&[0; 107], 1).is_err());
}

#[test]
fn port_info_2() {
    let mut buffer = structure_with_strings(20, &[0, 4, 8]);
    put_u32(&mut buffer, 12, port_type::WRITE | port_type::NET_ATTACHED);
    let expected = PortInfo2 {
        name: text(0),
        monitor_name: text(4),
        description: text(8),
        types: 9,
    };
    assert_eq!(parse_port_info_2(&buffer, 1).unwrap(), [expected]);
    assert!(parse_port_info_2(&[0; 19], 1).is_err());
    assert!(parse_port_info_2(&buffer, u32::MAX).is_err());
}

#[test]
fn operations() {
    let mut all = [SPOOLSS_READS, SPOOLSS_ACTIONS].concat();
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), count, "an operation is in both lists, or twice in one");
    for opnum in [
        OPNUM_ENUM_PRINTERS,
        OPNUM_OPEN_PRINTER,
        OPNUM_GET_JOB,
        OPNUM_ENUM_JOBS,
        OPNUM_GET_PRINTER,
        OPNUM_ENUM_PRINTER_DRIVERS,
        OPNUM_CLOSE_PRINTER,
        OPNUM_ENUM_PORTS,
    ] {
        assert!(SPOOLSS_READS.contains(&opnum), "{opnum}");
    }
    for opnum in [
        OPNUM_SET_JOB,
        OPNUM_SET_PRINTER,
        OPNUM_START_DOC_PRINTER,
        OPNUM_ABORT_PRINTER,
    ] {
        assert!(SPOOLSS_ACTIONS.contains(&opnum), "{opnum}");
    }
}
