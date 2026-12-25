# ironldap fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the oracles of `ironldap-fuzzing`. They need the
nightly toolchain and live outside the main workspace.

```sh
cd ironldap/fuzz
cargo +nightly fuzz run message      # or controls, text, policy, server, client, adws, adws_proxy
```
