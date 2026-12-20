#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ironmsrpc_ndr::{NdrEncoder, NdrSyntax, WideString};

use crate::{
    LsmSessionInformation, SessionEnumLevel1, encode_enum_result, get_enum_result_response,
    get_session_information_response, state,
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
