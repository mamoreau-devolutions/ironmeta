//! Compressed messages ([MS-SMB2] 2.2.42) with every algorithm, chained or not: no panic, and never more output
//! than the limit.

#![no_main]

use ironsmb_pdu::compression::{CompressionAlgorithm, CompressionContext, decompress_message};
use libfuzzer_sys::fuzz_target;

const LIMIT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    for chained in [false, true] {
        let context = CompressionContext {
            algorithms: CompressionAlgorithm::SUPPORTED.to_vec(),
            chained,
        };
        if let Ok(message) = decompress_message(data, &context, LIMIT) {
            assert!(message.len() <= LIMIT);
        }
    }
});
