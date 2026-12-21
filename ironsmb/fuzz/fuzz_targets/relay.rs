//! The relay proxy's view of a connection: frames from either side, split by its frame reader, through a policy.

#![no_main]

use ironsmb_proxy::{FrameReader, Policy, Relay};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut relay = Relay::new(Policy::new().allow_share("data").read_only());
    // The first byte picks the side of each frame, in turn.
    let Some((&sides, rest)) = data.split_first() else { return };
    let mut reader = FrameReader::new();
    reader.push(rest);
    let mut i = 0;
    while let Ok(Some(frame)) = reader.next_frame() {
        let _ = if sides >> (i % 8) & 1 == 0 {
            relay.from_client(&frame)
        } else {
            relay.from_server(&frame)
        };
        i += 1;
    }
});
