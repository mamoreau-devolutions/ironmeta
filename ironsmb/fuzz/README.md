# ironsmb fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for what ironsmb reads from a peer. They need the
nightly toolchain and live outside the main workspace.

```sh
cd ironsmb/fuzz
cargo +nightly fuzz run messages     # SMB2 requests, responses, compounds, DFS, RPC, share enumeration
cargo +nightly fuzz run decompress   # compressed messages, every algorithm, chained or not
cargo +nightly fuzz run relay        # the relay proxy with a policy, frames from both sides
```
