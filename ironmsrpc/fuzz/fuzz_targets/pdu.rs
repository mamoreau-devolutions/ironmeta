#![no_main]
use ironmsrpc_core::{Decode as _, ReadCursor, encode_vec};
use ironmsrpc_pdu::{Pdu, PduBody};
use libfuzzer_sys::fuzz_target;

// What decodes encodes again, and to the same thing.
fuzz_target!(|data: &[u8]| {
    let _ = ironmsrpc_pdu::frame_len(data);
    if let Ok(pdu) = Pdu::decode(&mut ReadCursor::new(data)) {
        // A signed bind_nak does not exist: its padding would pass for extended error information.
        if matches!(pdu.body, PduBody::BindNak(_)) && pdu.auth.is_some() {
            return;
        }
        if let Ok(bytes) = encode_vec(&pdu) {
            let again = Pdu::decode(&mut ReadCursor::new(&bytes)).expect("what we encode decodes");
            let bytes2 = encode_vec(&again).expect("encodes again");
            assert_eq!(bytes, bytes2);
        }
    }
});
