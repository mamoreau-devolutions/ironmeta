#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod bytes;
mod information;
mod invitation;
mod messages;

use ironmsrpc_ndr::{ContextHandle, NdrEncoder, NdrSyntax, RpcUnicodeString, WideString};

use crate::{
    LsmSessionInformation, MessageBox, ProcessInformation, ServerProcess, SessionClient, SessionEnumLevel1, SizeT,
    encode_enum_result, encode_remote_address, get_all_processes_response, get_enum_result_response,
    get_remote_address_response, get_session_information_response, show_message_box_stub, state,
};

fn name(s: &str) -> [u16; 33] {
    let mut n = [0; 33];
    for (d, u) in n.iter_mut().zip(s.encode_utf16()) {
        *d = u;
    }
    n
}

#[test]
fn enum_result() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let sessions = [
            SessionEnumLevel1 {
                session_id: 0,
                state: state::DISCONNECTED,
                name: name("Services"),
            },
            SessionEnumLevel1 {
                session_id: 2,
                state: state::ACTIVE,
                name: name("RDP-Tcp#0"),
            },
        ];
        let stub = encode_enum_result(syntax, &sessions, 0).unwrap();
        let (decoded, status) = get_enum_result_response(syntax, &stub).unwrap();
        assert_eq!(status, 0);
        assert_eq!(decoded[1].name, "RDP-Tcp#0");
        assert_eq!((decoded[1].session_id, decoded[1].state), (2, state::ACTIVE));
    }
}

#[test]
fn session_information() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let information = LsmSessionInformation {
            user_name: Some(WideString::from("alice")),
            domain: Some(WideString::from("CONTOSO")),
            terminal_name: Some(WideString::from("LAPTOP")),
            session_state: state::ACTIVE,
            logon_time: 133_000_000_000_000_000,
            ..LsmSessionInformation::default()
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&information).unwrap();
        e.write_value(&0u32).unwrap();
        assert_eq!(
            get_session_information_response(syntax, &e.into_inner()).unwrap(),
            (information, 0)
        );
    }
}

#[test]
fn session_requests() {
    let stub = crate::session_id_stub(NdrSyntax::Ndr20, -1).unwrap();
    assert_eq!(stub, [0xFF; 4]);
    let (state, status) = crate::number_response(NdrSyntax::Ndr20, &[4, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!((state.cast_signed(), status), (state::DISCONNECTED, 0));
}

#[test]
fn message_box() {
    // The handle, two strings with their three counts, the style, the timeout and bDoNotWait.
    let message_box = MessageBox {
        title: "Hi",
        message: "Yes",
        style: 0x40,
        timeout: 5,
        wait: false,
    };
    let stub = show_message_box_stub(NdrSyntax::Ndr20, &ContextHandle::default(), &message_box).unwrap();
    assert_eq!(stub.len(), 20 + (12 + 6 + 2) + (12 + 8) + 12);
    assert_eq!(
        stub[20..38],
        [3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, b'H', 0, b'i', 0, 0, 0]
    );
    assert_eq!(stub[60..], [0x40, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0]);
}

/// The offsets are those of the C structure of [MS-TSTS] 6.5.
#[test]
fn session_client() {
    let mut buffer = vec![0u8; 4000];
    let mut put = |offset: usize, text: &str| {
        for (i, unit) in text.encode_utf16().enumerate() {
            buffer[offset + 2 * i..][..2].copy_from_slice(&unit.to_le_bytes());
        }
    };
    put(4, "LAPTOP");
    put(46, "CONTOSO");
    put(82, "alice");
    put(124, "not to be read");
    put(154, "C:\\work");
    put(668, "app.exe");
    put(1196, "192.0.2.7");
    buffer[1258..1266].copy_from_slice(&0x0002_0020_0438_0780u64.to_le_bytes());
    let expected = SessionClient {
        computer_name: "LAPTOP".into(),
        domain: "CONTOSO".into(),
        user_name: "alice".into(),
        working_directory: "C:\\work".into(),
        initial_program: "app.exe".into(),
        address: "192.0.2.7".into(),
        horizontal_resolution: 1920,
        vertical_resolution: 1080,
        color_depth: 32,
        protocol_type: 2,
    };
    assert_eq!(SessionClient::from_bytes(&buffer).unwrap(), expected);
    // A name that fills its field has no NUL.
    let long = "x".repeat(21);
    buffer[4..46].copy_from_slice(&long.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
    assert_eq!(SessionClient::from_bytes(&buffer).unwrap().computer_name, long);
    SessionClient::from_bytes(&buffer[..1267]).unwrap_err();
}

#[test]
fn remote_address() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        for address in ["192.0.2.7:50000", "[2001:db8::7]:50000"] {
            let address = address.parse().unwrap();
            let stub = encode_remote_address(syntax, address, 0).unwrap();
            assert_eq!(get_remote_address_response(syntax, &stub).unwrap(), (address, 0));
        }
    }
    // The family, padding, the port in network order, padding, the address, sin_zero and the status.
    assert_eq!(
        encode_remote_address(NdrSyntax::Ndr20, "192.0.2.7:50000".parse().unwrap(), 0).unwrap(),
        [
            2, 0, 0, 0, 0xC3, 0x50, 0, 0, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
}

#[test]
fn processes() {
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let processes = vec![
            ServerProcess {
                information: Some(ProcessInformation::default()),
                ..ServerProcess::default()
            },
            ServerProcess {
                information: Some(ProcessInformation {
                    image_name: RpcUnicodeString::from("notepad.exe\0"),
                    process_id: 1234,
                    session_id: 2,
                    virtual_size: SizeT(1 << 30),
                    ..ProcessInformation::default()
                }),
                sid_size: 12,
                sid: Some(vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]),
            },
        ];
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&0u32).unwrap();
        e.write_value(&2u32).unwrap();
        e.write_value(&Some(processes.clone())).unwrap();
        e.write_value(&true).unwrap();
        let decoded = get_all_processes_response(syntax, &e.into_inner()).unwrap();
        assert_eq!(decoded, (0, processes, true));
        assert_eq!(decoded.1[0].information.as_ref().unwrap().name(), None);
        assert_eq!(decoded.1[1].information.as_ref().unwrap().name(), Some("notepad.exe"));
    }
}
