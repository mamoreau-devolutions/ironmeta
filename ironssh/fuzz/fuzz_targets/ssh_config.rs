#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ironssh_fuzzing::ssh_config(data);
});
