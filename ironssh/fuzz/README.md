# ironssh-fuzz

cargo-fuzz targets for ironssh; the oracles live in [ironssh-fuzzing](../crates/ironssh-fuzzing), whose
`tests/smoke.rs` also runs them on the stable toolchain in CI.

```sh
cd ironssh/fuzz
cargo +nightly fuzz run client
```

Targets: `message`, `packet`, `host_key`, `user_key`, `known_hosts`, `ssh_config`, `sftp`, `sftp_server`, `client`,
`server`, `client_session`, `key_exchange` and `compression`.
