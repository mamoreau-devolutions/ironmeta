#![no_main]
//! The relay in front of the server: a call the server takes is one the filter was shown, as it is, and allowed.
use std::collections::VecDeque;
use std::sync::Arc;

use ironmsrpc_connector::{ProtectedPdu, SecurityToken};
use ironmsrpc_core::{Uuid, encode_vec};
use ironmsrpc_pdu::*;
use ironmsrpc_proxy::{BindInfo, Filter, PduFramer, Relay, RequestInfo, StubVisibility, Verdict};
use ironmsrpc_server::{
    Authenticator, ConnectionConfig, Event, IncomingCall, ServerConnection, ServerResult, ServerSecurityProvider,
};
use libfuzzer_sys::fuzz_target;

const fn interface(n: u32) -> SyntaxId {
    SyntaxId::new(Uuid::new(n, 1, 1, [1; 8]), 1, 0)
}

#[derive(Debug)]
struct Fake;
impl Authenticator for Fake {
    fn acceptor(&self, auth_type: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        (auth_type == AuthType::WINNT).then(|| Box::new(Fake) as _)
    }
}
impl ServerSecurityProvider for Fake {
    fn auth_type(&self) -> AuthType {
        AuthType::WINNT
    }
    fn accept(&mut self, token: &[u8]) -> ServerResult<SecurityToken> {
        Ok(SecurityToken {
            token: vec![1; 4],
            complete: token.first() != Some(&0),
        })
    }
    fn client_name(&self) -> Option<String> {
        None
    }
    fn token_size(&mut self, _level: AuthLevel) -> ServerResult<usize> {
        Ok(4)
    }
    fn protect(&mut self, _: ProtectedPdu<'_>) -> ServerResult<()> {
        Ok(())
    }
    fn unprotect(&mut self, _: ProtectedPdu<'_>) -> ServerResult<()> {
        Ok(())
    }
}

type Key = (Option<SyntaxId>, u16, Option<Uuid>);

#[derive(Default)]
struct Oracle {
    allowed: Vec<(Key, Option<Vec<u8>>, u32, StubVisibility)>,
}
impl Filter for Oracle {
    fn on_bind(&mut self, bind: &BindInfo) -> bool {
        !bind.interfaces.contains(&interface(3))
    }
    fn wants_stub(&mut self, r: &RequestInfo) -> bool {
        r.opnum & 1 == 1
    }
    fn on_request(&mut self, r: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
        // An odd operation is decided on its stub, unless it is sealed.
        let ok = r.interface.is_some()
            && r.interface != Some(interface(2))
            && r.opnum != 2
            && !(r.opnum & 1 == 1 && r.visibility == StubVisibility::Sealed);
        if ok {
            self.allowed.push((
                (r.interface, r.opnum, r.object),
                stub.map(<[u8]>::to_vec),
                r.call_id,
                r.visibility,
            ));
            Verdict::Allow
        } else {
            Verdict::deny()
        }
    }
}

struct Bytes<'a>(&'a [u8]);
impl Bytes<'_> {
    fn u8(&mut self) -> u8 {
        let Some((b, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *b
    }
    fn vec(&mut self, max: u8) -> Vec<u8> {
        let n = usize::from(self.u8() % max).min(self.0.len());
        let (a, rest) = self.0.split_at(n);
        self.0 = rest;
        a.to_vec()
    }
}

fn pdu(b: &mut Bytes<'_>) -> Vec<u8> {
    let kind = b.u8();
    if kind & 0x0F == 15 {
        return b.vec(255);
    }
    let call_id = u32::from(b.u8() & 3);
    let body = match kind & 7 {
        k @ (0 | 1) => {
            let contexts = (0..=b.u8() & 3)
                .map(|_| {
                    let x = b.u8();
                    let syntaxes = match x >> 6 {
                        0 | 1 => vec![NDR20],
                        2 => vec![NDR64],
                        _ => vec![NDR20, NDR64],
                    };
                    if x & 0x20 != 0 {
                        return ContextElement::bind_time_feature_negotiation(
                            u16::from(x & 3),
                            interface(u32::from(x >> 2) & 3),
                            BindTimeFeatures::all(),
                        );
                    }
                    ContextElement::new(u16::from(x & 3), interface(u32::from(x >> 2) & 3), syntaxes)
                })
                .collect();
            let bind = Bind {
                contexts,
                ..Bind::default()
            };
            if k == 0 {
                PduBody::Bind(bind)
            } else {
                PduBody::AlterContext(bind)
            }
        }
        6 => PduBody::Orphaned,
        7 => PduBody::CoCancel,
        _ => {
            let x = b.u8();
            PduBody::Request(Request {
                alloc_hint: 0,
                context_id: u16::from(x & 3),
                opnum: u16::from(x >> 2) & 3,
                object: (x & 0x10 != 0).then(|| Uuid::new(u32::from(x >> 5), 0, 0, [0; 8])),
                stub_data: b.vec(48),
            })
        }
    };
    let flags = b.u8();
    let mut pdu = Pdu::new(call_id, body).with_flags(PfcFlags::from_bits_truncate(flags & 0x77 ^ 3));
    if flags & 0x80 != 0 {
        let x = b.u8();
        pdu.auth = Some(AuthVerifier {
            auth_type: AuthType::WINNT,
            auth_level: AuthLevel(x & 7),
            pad_length: 0,
            context_id: u32::from(x >> 3) & 1,
            token: vec![x >> 4; if x & 0x80 != 0 { 4 } else { 0 }],
        });
    }
    let mut bytes = encode_vec(&pdu).unwrap_or_default();
    if kind & 0x80 != 0 && !bytes.is_empty() {
        let at = usize::from(b.u8()) % bytes.len();
        bytes[at] = b.u8();
    }
    bytes
}

fuzz_target!(|data: &[u8]| {
    let mut b = Bytes(data);
    let options = b.u8();
    let mut config = ConnectionConfig::new(vec![]).with_any_interface();
    if options & 1 != 0 {
        config = config.with_authenticator(Arc::new(Fake));
    }
    if options & 2 != 0 {
        config = ConnectionConfig::new(vec![interface(0), interface(1), interface(2)]);
    }
    let mut server = ServerConnection::new(Arc::new(config), 7);
    let mut relay = Relay::new(Oracle::default());
    if options & 4 != 0 {
        relay = relay.with_response_stubs();
    }
    let (mut to_server, mut from_server) = (PduFramer::new(), PduFramer::new());
    let mut late: VecDeque<Vec<u8>> = VecDeque::new();
    let mut pending: VecDeque<IncomingCall> = VecDeque::new();
    while !b.0.is_empty() {
        let step = b.u8();
        if step & 3 == 0 {
            // The server answers a call.
            if let Some(call) = pending.pop_front() {
                let result = if step & 4 == 0 { Ok(call.stub.clone()) } else { Err(5) };
                if let Ok(parts) = server.respond(&call, result) {
                    late.extend(parts);
                }
            }
        }
        if step & 0x18 != 0 {
            while let Some(message) = late.pop_front() {
                for one in from_server.push(&message).expect("the server frames its PDUs") {
                    let Ok(out) = relay.from_server(&one) else { return };
                    if out.close {
                        return;
                    }
                }
            }
        }
        let bytes = pdu(&mut b);
        // The framing of a relay's client side.
        let Ok(pdus) = to_server.push(&bytes) else { return };
        for one in pdus {
            let Ok(out) = relay.from_client(&one) else { return };
            for sent in out.to_server {
                let Ok(events) = server.receive(&sent) else { return };
                for event in events {
                    match event {
                        Event::Send(bytes) => late.push_back(bytes),
                        Event::Refuse {
                            call_id,
                            context_id,
                            status,
                        } => {
                            if let Ok(bytes) = server.refuse(call_id, context_id, status) {
                                late.push_back(bytes);
                            }
                        }
                        Event::Call(call) => {
                            let key: Key = (Some(call.context.interface), call.opnum, call.object);
                            let allowed = &mut relay.filter_mut().allowed;
                            let at = allowed.iter().position(|(k, stub, id, _)| {
                                *k == key && *id == call.call_id && stub.as_ref().is_none_or(|s| *s == call.stub)
                            });
                            match at {
                                Some(at) => {
                                    let seen = allowed.remove(at).3;
                                    assert_eq!(seen, StubVisibility::of(server.auth_level()), "MISJUDGED: {call:?}");
                                }
                                None => panic!("BYPASS: {call:?}\nallowed: {allowed:?}"),
                            }
                            pending.push_back(call);
                        }
                        Event::Close => return,
                        _ => {}
                    }
                }
            }
            if out.close {
                return;
            }
        }
    }
});
