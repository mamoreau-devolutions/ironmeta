#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{NdrEncoder, NdrSyntax, WideString};

use crate::{EnumResponse, SystemTime, enum_stub, get_last_run_info_response, hresult, retrieve_task_response};

#[test]
fn enumeration() {
    let stub = enum_stub(NdrSyntax::Ndr20, "\\", 0, 0, 256).unwrap();
    // The path as a [string] array (2 characters with the terminator), then flags, start index, count.
    assert_eq!(&stub[..12], &[2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
    assert_eq!(&stub[16..], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&2u32).unwrap();
        e.write_value(&2u32).unwrap();
        e.write_value(&Some(vec![
            Some(WideString::from("Microsoft")),
            Some(WideString::from("Other")),
        ]))
        .unwrap();
        e.write_value(&hresult::S_FALSE).unwrap();
        let response = EnumResponse::from_stub(syntax, &e.into_inner()).unwrap();
        assert_eq!(response.names, ["Microsoft", "Other"]);
        assert_eq!((response.start_index, response.hresult), (2, hresult::S_FALSE));
    }
}

#[test]
fn task_and_last_run() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(WideString::from("<?xml version=\"1.0\"?><Task/>")))
            .unwrap();
        e.write_value(&0u32).unwrap();
        let (xml, status) = retrieve_task_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(status, 0);
        assert!(xml.unwrap().contains("<Task"));

        let time = SystemTime {
            year: 2026,
            month: 12,
            day: 20,
            ..SystemTime::default()
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&time).unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            get_last_run_info_response(syntax, &e.into_inner()).unwrap(),
            (time, 0, 0)
        );
    }
}

#[test]
fn register_and_run() {
    use ironmsrpc_ndr::{NdrEncoder, WideString};

    use crate::{TaskXmlErrorInfo, register_task_response, run_stub};

    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let error = TaskXmlErrorInfo {
            line: 3,
            column: 7,
            node: Some(WideString::from("Exec")),
            value: None,
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&None::<WideString>).unwrap();
        e.write_value(&Some(error.clone())).unwrap();
        e.write_value(&0x8004_1318u32).unwrap();
        assert_eq!(
            register_task_response(syntax, &e.into_inner()).unwrap(),
            (None, Some(error), 0x8004_1318)
        );
    }
    // The path (padded to 4), no arguments (a count and a null pointer), flags, session and a null user.
    let stub = run_stub(NdrSyntax::Ndr20, r"\t", &[], 0, 0).unwrap();
    assert_eq!(
        &stub[..18],
        &[3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, b'\\', 0, b't', 0, 0, 0]
    );
    assert_eq!(&stub[18..], &[0; 22]);
}

#[test]
fn task_info_and_enable() {
    // "\t": maximum count 3, offset 0, actual count 3, then the characters and the padding to 4.
    let stub = crate::get_task_info_stub(NdrSyntax::Ndr20, r"\t").unwrap();
    assert_eq!(&stub[12..], &[b'\\', 0, b't', 0, 0, 0, 0, 0, 0, 0, 0, 0x10]);
    let stub = crate::enable_task_stub(NdrSyntax::Ndr20, r"\t", false).unwrap();
    assert_eq!(&stub[stub.len() - 4..], &[0; 4]);
    let stub = crate::create_folder_stub(NdrSyntax::Ndr20, r"\t").unwrap();
    // No SDDL, no flags.
    assert_eq!(&stub[stub.len() - 8..], &[0; 8]);
}

#[test]
fn scheduled_runtimes() {
    use crate::{scheduled_runtimes_response, scheduled_runtimes_stub};

    let time = SystemTime {
        year: 2026,
        month: 12,
        day_of_week: 2,
        day: 22,
        hour: 3,
        ..SystemTime::default()
    };
    let ndr20 = "0500000000000000050000005C0041005C0074000000000000000200\
                 EA070C00020016000300000000000000000000000000000005000000";
    let ndr64 = "0500000000000000000000000000000005000000000000005C0041005C00740000000000000000000000020000000000\
                 EA070C0002001600030000000000000000000000000000000000000005000000";
    for (syntax, expected) in [(NdrSyntax::Ndr20, ndr20), (NdrSyntax::Ndr64, ndr64)] {
        let stub = scheduled_runtimes_stub(syntax, "\\A\\t", Some(time), None, 5).unwrap();
        assert_eq!(stub.iter().map(|b| format!("{b:02X}")).collect::<String>(), expected);
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&2u32).unwrap();
        e.write_value(&Some(vec![time, SystemTime { day: 23, ..time }]))
            .unwrap();
        e.write_value(&hresult::S_FALSE).unwrap();
        let (runs, status) = scheduled_runtimes_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(
            (runs.len(), runs[0], runs[1].day, status),
            (2, time, 23, hresult::S_FALSE)
        );
    }
}
