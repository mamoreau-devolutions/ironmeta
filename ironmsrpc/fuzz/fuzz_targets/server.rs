#![no_main]
//! A hostile client of the server, which has no authenticator: no panic. Each PDU is a length and its bytes.
use std::sync::Arc;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{ConnectionConfig, ServerConnection};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let id = SyntaxId::new(Uuid::new(1, 1, 1, [1; 8]), 1, 0);
    let mut server = ServerConnection::new(Arc::new(ConnectionConfig::new(vec![id]).with_any_interface()), 7);
    let mut rest = data;
    while let Some((&n, tail)) = rest.split_first() {
        let (one, tail) = tail.split_at(usize::from(n).min(tail.len()));
        rest = tail;
        if server.receive(one).is_err() {
            break;
        }
    }
});
