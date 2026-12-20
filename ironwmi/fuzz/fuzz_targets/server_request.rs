#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ironwmi_fuzzing::server_request(data);
});
