# ironssh-web

SSH and SFTP from the browser: `ironssh-async` compiled to WebAssembly (`wasm32-unknown-unknown`), with
wasm-bindgen bindings, over a WebSocket to [Devolutions Gateway].

- Transport: `gloo-net`'s WebSocket as `AsyncRead + AsyncWrite`, on a URL the caller gets from its gateway:
  `wss://gateway/jet/fwd/tcp/{id}?token=...` (association token with `jet_ap` `ssh`, `sftp` or `scp`: the
  gateway opens TCP to the token's `dst_hst`, port 22 by default, and copies bytes). SSH carries its own
  encryption, so the byte pipe is all it needs.
- Logins: password (and `keyboard-interactive`), an OpenSSH private key, or Kerberos (`gssapi-with-mic`) through
  a KDC proxy only, `https://gateway/jet/KdcProxy/{token}`, posted with `fetch` (`FetchNetworkClient`); `tcp://`
  and `udp://` KDCs are refused.
- Server keys: give the SHA-256 fingerprint to trust (`hostKeySha256`), or `acceptAnyHostKey()` for a first
  contact, then keep `session.hostKeySha256()`. One of them is required.
- Port forwarding, browser style: `openTcp(host, port)` (`direct-tcpip`) and `openUnixSocket(path)`
  (`direct-streamlocal@openssh.com`) give a connection the server makes, as a channel to read and write; there
  is no local listener in a page. The other way, `forwardRemote(address, port)` and `forwardRemoteSocket(path)`
  make the server listen: `await listener.accept()` gives each connection as a channel for the page to answer
  (`peerAddress`, `peerPort`), and `listener.close()` stops it.
- `compression()` asks for `zlib@openssh.com` after the login; `session.compression()` and
  `session.keyExchange()` give what was negotiated (`mlkem768x25519-sha256` by default).
- Host key rotation: `updateHostKeys()` asks the server for every key it holds after the login;
  `await session.hostKeysSha256()` gives their fingerprints, each proven, to keep in place of the old ones.

```js
const options = new SshOptions("alice").password(password).hostKeySha256(fingerprint);
const session = await SshSession.connect("wss://gateway/jet/fwd/tcp/" + id + "?token=" + token, options);
const result = await session.exec("uname -a");          // stdout, stderr, stdoutText, exitStatus
const shell = await session.shell("xterm-256color", 120, 40);
shell.write(new TextEncoder().encode("ls\n"));           // while reading: for (let d; (d = await shell.read());) {...}
await shell.resize(100, 30);
const sftp = await session.sftp();
await sftp.writeFile("/tmp/a.txt", bytes);
const entries = await sftp.list("/tmp");                 // [{name, nameBytes, longname, size, permissions, mtime, isDirectory, ...}]
const db = await session.openTcp("db.internal", 5432);   // a connection from the server: read, write, eof, close
const docker = await session.openUnixSocket("/var/run/docker.sock");
await session.close();
```

The connection runs in the background of the page (`spawn_local`); `session.keepalive()` from a timer detects a
dead connection. An SFTP path is a string, or a `Uint8Array` with its bytes: a file on Unix may have a name that is
not UTF-8, which `list` shows as `caf\xE9` in `name` and gives as it is in `nameBytes`. Every method borrows its object shared, so a shell's `read` and `write` run side by side.

Build: `cargo build -p ironssh-web --target wasm32-unknown-unknown`, then `wasm-bindgen` or `wasm-pack`. The
getrandom WebAssembly backends that sspi and picky need are enabled here, not in the libraries; nothing in the
WebAssembly build uses `ring` or `aws-lc-rs`. The native test of the same client through a `/jet/fwd/tcp`
stand-in is in `ironssh-async/tests/gateway.rs`.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway

## Tests in Node.js

`tests/node.rs` runs the WebAssembly build in Node.js, whose `WebSocket` stands in for the browser's, against
the test server behind ironssh-async's `/jet/fwd/tcp` stand-in: exec, a pty shell, a channel read and written
side by side, SFTP, forwarded TCP and Unix socket connections both ways, host key rotation, and the refusals (no trusted host key, a wrong fingerprint, a KDC that is not a proxy).
Start the stand-in, export the `IRONSSH_WEB_TEST_*` lines it prints, and run the tests with
`wasm-bindgen-test-runner` (the same version as the `wasm-bindgen` crate in `Cargo.lock`):

```sh
cargo run -p ironssh-async --example gateway_standin > standin.env &
set -a; . ./standin.env; set +a
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ironssh-web --target wasm32-unknown-unknown
```

Without the variables the tests return at once.
