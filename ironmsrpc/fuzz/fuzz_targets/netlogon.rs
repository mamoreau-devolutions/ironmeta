#![no_main]
//! Netlogon's secure channel, against someone without the secret of the computer. The first byte picks the side.
use std::sync::{Arc, LazyLock};

use ironmsrpc_connector::ProtectedPdu;
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString};
use ironmsrpc_nrpc::secure_channel::{Authenticator, Chain, Key};
use ironmsrpc_nrpc::server::{NetlogonAuthenticator, TestDomainController};
use ironmsrpc_nrpc::{
    Capabilities, LoggedIn, NetlogonSecurity, OPNUM_LOGON_GET_CAPABILITIES, OPNUM_LOGON_SAM_LOGON_EX,
    OPNUM_SERVER_AUTHENTICATE3, OPNUM_SERVER_REQ_CHALLENGE, Validation, channel_type,
};
use ironmsrpc_pdu::{AuthLevel, AuthType};
use ironmsrpc_server::{Authenticator as _, CallInfo, Service as _};
use libfuzzer_sys::fuzz_target;

const KEY: [u8; 16] = *b"secret of WEB1!!";

static CONTROLLER: LazyLock<Arc<TestDomainController>> = LazyLock::new(|| {
    let controller = TestDomainController::new(|_| panic!("a logon without the secret"));
    controller.add_account("WEB1$", KEY, 1500, channel_type::WORKSTATION);
    Arc::new(controller)
});

fuzz_target!(|input: &[u8]| {
    let [which, options, data @ ..] = input else { return };
    let syntax = if options & 1 == 0 {
        NdrSyntax::Ndr20
    } else {
        NdrSyntax::Ndr64
    };
    match which % 5 {
        // What a domain controller answers.
        0 => {
            if let Ok(Validation::Sam4(Some(info))) = NdrDecoder::new(syntax, data).read_value() {
                drop(LoggedIn::try_from(info));
            }
        }
        1 => {
            let mut d = NdrDecoder::new(syntax, data);
            let Ok(answer) = d.read_value::<Authenticator>() else {
                return;
            };
            drop(d.read_value::<Capabilities>());
            assert!(
                !Chain::new(Key::new(KEY), [7; 8]).check_answer(&answer),
                "a forged answer"
            );
        }
        // Calls without the secret, on a connection that says it is WEB1 but has no protection.
        2 => {
            let opnum = match options >> 1 & 3 {
                0 => OPNUM_SERVER_REQ_CHALLENGE,
                1 => OPNUM_SERVER_AUTHENTICATE3,
                2 => OPNUM_LOGON_GET_CAPABILITIES,
                _ => OPNUM_LOGON_SAM_LOGON_EX,
            };
            let call = CallInfo {
                call_id: 1,
                syntax,
                object: None,
                client: Some("WEB1"),
                auth_level: AuthLevel::PKT_INTEGRITY,
                verified: false,
            };
            // Without a valid start, next to no input gets past the names.
            let mut stub = NdrEncoder::new(syntax);
            if options & 8 != 0 {
                let (server, computer) = (WideString::from("DC1"), WideString::from("WEB1"));
                let written = match opnum {
                    OPNUM_SERVER_REQ_CHALLENGE => stub
                        .write_value(&Some(server))
                        .and_then(|()| stub.write_value(&computer)),
                    OPNUM_SERVER_AUTHENTICATE3 => stub
                        .write_value(&Some(server))
                        .and_then(|()| stub.write_value(&WideString::from("WEB1$")))
                        .and_then(|()| stub.write_value(&NdrEnum(channel_type::WORKSTATION)))
                        .and_then(|()| stub.write_value(&computer)),
                    OPNUM_LOGON_GET_CAPABILITIES => stub
                        .write_value(&server)
                        .and_then(|()| stub.write_value(&Some(computer))),
                    _ => stub
                        .write_value(&Some(server))
                        .and_then(|()| stub.write_value(&Some(computer))),
                };
                written.expect("the names encode");
            }
            let mut stub = stub.into_inner();
            stub.extend(data);
            let answer = CONTROLLER.call(&call, opnum, &stub);
            match (opnum, answer) {
                (OPNUM_SERVER_AUTHENTICATE3, Ok(answer)) => assert!(!answer.ends_with(&[0; 4]), "authenticated"),
                (OPNUM_LOGON_GET_CAPABILITIES | OPNUM_LOGON_SAM_LOGON_EX, answer) => {
                    assert!(answer.is_err(), "a call without protection");
                }
                _ => {}
            }
        }
        // The first token: no computer has a session.
        3 => {
            let mut acceptor = NetlogonAuthenticator(Arc::clone(&CONTROLLER))
                .acceptor(AuthType::NETLOGON)
                .expect("Netlogon has an acceptor");
            assert!(acceptor.accept(data).is_err(), "a session without the secret");
        }
        // A forged message.
        _ => {
            let (token, body) = data.split_at(data.len().min(56));
            let (mut token, mut body) = (token.to_vec(), body.to_vec());
            let pdu = ProtectedPdu {
                header: &mut [0; 24],
                body: &mut body,
                trailer: &mut [0; 8],
                token: &mut token,
                sign_header: options & 2 != 0,
                seal: true,
            };
            assert!(
                NetlogonSecurity::new(Key::new(KEY), false).unseal(pdu).is_err(),
                "a forged message"
            );
        }
    }
});
