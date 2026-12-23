# ironwmi-fuzz

cargo-fuzz targets for ironwmi; the oracles live in [ironwmi-fuzzing](../crates/ironwmi-fuzzing), whose
`tests/smoke.rs` also runs them on the stable toolchain in CI.

```sh
# from the root of the repository
cargo +nightly fuzz run --fuzz-dir ironwmi/fuzz encoding_unit
```

Targets: `encoding_unit`, `object_array`, `dcom_response`, `context`, `wsman_response`, `encrypted` and
`server_request`.
