# ironsmb-web

SMB from the browser: `ironsmb-async` compiled to WebAssembly (`wasm32-unknown-unknown`), with wasm-bindgen
bindings, over a WebSocket to [Devolutions Gateway].

- Transport: `gloo-net`'s WebSocket as `AsyncRead + AsyncWrite`, on a URL the caller gets from its gateway:
  `wss://gateway/jet/fwd/tcp/{id}?token=...`, the token's destination on port 445 (the gateway opens TCP to it and
  copies bytes). The connection's driver runs in the background of the page (`spawn_local`); nothing else spawns.
- Kerberos: only through a KDC proxy, `https://gateway/jet/KdcProxy/{token}`, posted with `fetch`
  (`FetchNetworkClient`); `tcp://` and `udp://` KDCs are refused. NTLM needs nothing more.
- API: `SmbSession.connect(url, new ConnectOptions().serverName("fs.example.com").credentials(user, password))`
  (`.package("kerberos").kdcProxyUrl(url)`, `.spn(...)`, `.requireEncryption(true)`), then
  `treeConnect(share)` → `SmbTree`: `listDirectory`, `readFile`, `writeFile`, `createDirectory`, `removeFile`,
  `removeDirectory`, `rename`, `copyFile(from, to, replace, onProgress)`, `exists`, `stat`, `open(path, write, create)` → `SmbFile` (`readAt`, `writeAt`,
  `size`, `setLength`, `close`), `openPipe(name)` → `SmbPipe` (`transact`, `write`, `readMessage`, `close`),
  `disconnect`; `close()` logs off. Paths take `/` or `\`. Sizes and offsets are JavaScript numbers (exact below
  2^53); times are milliseconds since 1970.

Build: `cargo build -p ironsmb-web --target wasm32-unknown-unknown`, then `wasm-bindgen` or `wasm-pack`. The
getrandom WebAssembly backends that sspi, picky and the client need are enabled here, not in the libraries (check
the libraries for wasm32 together with this crate, so the features unify). The native test of the same client
through a `/jet/fwd/tcp` stand-in is in `ironsmb-async/tests/client.rs`.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway

## Tests in Node.js

`tests/node.rs` runs the WebAssembly build in Node.js, whose `WebSocket` and `fetch` stand in for the browser's,
against the test server behind ironsmb-async's `/jet/fwd/tcp` stand-in: NTLM, files and directories (a 3 MiB file
in multi-credit reads and writes), a named pipe, and failures. Start the stand-in, export the `IRONSMB_WEB_TEST_*`
lines it prints, and run the tests with `wasm-bindgen-test-runner` (the same version as the `wasm-bindgen` crate
in `Cargo.lock`):

```sh
cargo run -p ironsmb-async --example gateway_standin > standin.env &
set -a; . ./standin.env; set +a
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ironsmb-web --target wasm32-unknown-unknown
```

Without the variables the tests return at once. With `IRONSMB_TEST_SERVER` given to the stand-in (it then prints
`IRONSMB_WEB_TEST_LIVE_FWD` too) and `IRONSMB_TEST_USER` (`user@REALM`), `IRONSMB_TEST_PASSWORD`,
`IRONSMB_TEST_SHARE`, `IRONSMB_TEST_KDC_PROXY` and `IRONSMB_TEST_SPN` (`cifs/server.fqdn`) in the environment, a
live test authenticates to the real server with Kerberos through the KDC proxy and writes, reads and deletes a
file; `NODE_EXTRA_CA_CERTS` must name the proxy's root in PEM if it is not publicly trusted. The tests define
`CloseEvent` when Node.js lacks it (22 does): gloo-net dispatches one when a WebSocket is dropped.
