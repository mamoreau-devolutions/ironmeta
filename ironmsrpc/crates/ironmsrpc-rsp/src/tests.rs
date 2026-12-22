#![allow(clippy::unwrap_used)]

use ironmsrpc_ndr::NdrSyntax;

use crate::{
    RegUnicodeString, ShutdownOptions, base_abort_shutdown_stub, base_initiate_shutdown_ex_stub, reason,
    status_response, wsdr_abort_shutdown_stub, wsdr_initiate_shutdown_stub,
};

const REASON: u32 = reason::PLANNED | reason::MAJOR_APPLICATION | reason::MINOR_INSTALLATION;

// The bytes are worked out from the IDL of MS-RSP 6; the C# port has the same.

#[test]
fn windows_shutdown() {
    let stub = |syntax| wsdr_initiate_shutdown_stub(syntax, Some("Hi"), 30, 5, REASON, None).unwrap();
    assert_eq!(
        stub(NdrSyntax::Ndr20),
        [
            0, 0, 2, 0, 4, 0, 6, 0, 4, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'H', 0, b'i', 0, 30, 0, 0, 0, 5,
            0, 0, 0, 2, 0, 4, 0x80, 0, 0, 0, 0,
        ]
    );
    assert_eq!(
        stub(NdrSyntax::Ndr64),
        [
            0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 6, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, b'H', 0, b'i', 0, 30, 0, 0, 0, 5, 0, 0, 0, 2, 0, 4, 0x80, 0, 0, 0, 0,
            0, 0, 0, 0,
        ]
    );
    // An empty string still has room for its terminator.
    assert_eq!(
        wsdr_abort_shutdown_stub(NdrSyntax::Ndr20, Some("")).unwrap(),
        [0, 0, 2, 0, 0, 0, 2, 0, 4, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(wsdr_abort_shutdown_stub(NdrSyntax::Ndr64, None).unwrap(), [0; 8]);
}

#[test]
fn named_pipes() {
    let options = ShutdownOptions {
        message: Some("Hi"),
        delay: 30,
        force_apps_closed: true,
        restart: false,
        reason: REASON,
    };
    assert_eq!(
        base_initiate_shutdown_ex_stub(NdrSyntax::Ndr20, &options).unwrap(),
        [
            0, 0, 0, 0, 0, 0, 2, 0, 4, 0, 6, 0, 4, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'H', 0, b'i', 0, 30,
            0, 0, 0, 1, 0, 0, 0, 2, 0, 4, 0x80,
        ]
    );
    assert_eq!(base_abort_shutdown_stub(NdrSyntax::Ndr20).unwrap(), [0; 4]);
    assert_eq!(status_response(NdrSyntax::Ndr20, &[0x5C, 4, 0, 0]).unwrap(), 1116);
}

#[test]
fn long_strings() {
    let longest = "x".repeat(32766);
    assert_eq!(RegUnicodeString::new(&longest).unwrap().to_string_lossy(), longest);
    RegUnicodeString::new(&"x".repeat(32767)).unwrap_err();
}
