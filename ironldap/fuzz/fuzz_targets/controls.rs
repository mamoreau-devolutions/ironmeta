#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ironldap_fuzzing::controls(data);
});
