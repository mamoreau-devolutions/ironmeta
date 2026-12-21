# ironmsrpc-web

MS-RPC from the browser: `ironmsrpc-async` compiled to WebAssembly (`wasm32-unknown-unknown`), with
wasm-bindgen bindings, over a WebSocket to [Devolutions Gateway].

- Transport: `gloo-net`'s WebSocket as `AsyncRead + AsyncWrite`, on a URL the caller gets from its gateway:
  `wss://gateway/jet/fwd/tcp/{id}?token=...` (the gateway opens TCP to the token's `dst_hst` and copies bytes).
- Kerberos: only through a KDC proxy, `https://gateway/jet/KdcProxy/{token}`, posted with `fetch`
  (`FetchNetworkClient`); `tcp://` and `udp://` KDCs are refused. NTLM needs nothing more. Every package works at
  `authLevel(6)` (packet privacy, the default) and `authLevel(5)` (packet integrity: signed, not sealed);
  `headerSigning(false)` stops offering header signing, and `isHeaderSigned()` tells what the server accepted.
- API: `RpcSession.connect(url, new ConnectOptions().addInterface(uuid).credentials(user, password)...)`, then
  `call(interface, opnum, stub)` with stubs marshaled by the caller (`isNdr64` tells the transfer syntax),
  `alterContext`, `mapTcpPort` on an endpoint mapper association, `close`.

Which route to use: `/jet/fwd/tcp` is one TCP connection per association token. A service on a fixed port (the
endpoint mapper on 135, a service configured with a static port) takes one token. Dynamic endpoints need a second
token for the port the endpoint mapper returns, or JMUX: `JmuxConnection.connect("wss://gateway/jet/jmux?token=...")`
then `RpcSession.connectChannel(jmux, "tcp://server:135", options)` and again for the port `mapTcpPort` returns,
all over one WebSocket (the token's `dst_hst` filter must allow them, `server:0` for any port).

DCOM: `DcomSession.connect(jmux, "server", options)` opens the object resolver and the exporters as channels of the
JMUX connection; `activate(clsid, iid)` returns a `ComObject` with `call`, `callOrpc` (adds `ORPCTHIS`, strips
`ORPCTHAT`), `queryInterface` and `release`. Call `ping()` at least every 6 minutes while objects are alive. The Node.js tests run it against the
stand-in's DCOM test server (`dcom_against_the_test_server`) and, with the lab variables, against Windows.
`RpcSession.connectHttp(jmux, "tcp://server:593", options)` runs RPC over HTTP v2 on two channels of the same
JMUX connection. `RpcSession.connectHttpProxy(jmux, "tcp://proxy:80", new RpcProxyOptions("proxy", "server", 593),
options)` goes through an RPC proxy (IIS's `/rpc/rpcproxy.dll`) instead: each channel authenticates to the proxy
with the options' credentials (NTLM, or Negotiate, whose Kerberos tickets for `HTTP/proxy` come from the KDC proxy
like the bind's), or `basic(...)` / `anonymous()`; TLS to a proxy on 443 is not done here.

Named pipes (`ncacn_np`): `SmbConnection.connect("wss://gateway/jet/fwd/tcp/...", "server", options)` (or
`SmbConnection.connectChannel(jmux, "tcp://server:445", "server", options)`) authenticates an SMB session with the
options' credentials (NTLM, or Kerberos through their KDC proxy) and connects `IPC$`; then
`RpcSession.connectPipe(smb, "lsarpc", options)` opens a pipe and binds over it, one association per call, all over
the one SMB connection. `authLevel(1)` binds without RPC security, as Windows clients do over pipes: the SMB session
already authenticated the user (srvsvc, for one, refuses RPC-level authentication over its pipe). The Node.js tests
run it against the stand-in's SMB server, whose pipe `echorpc` is served by ironmsrpc-server, and, with the lab
variables, against `srvsvc` on Windows.

Build: `cargo build -p ironmsrpc-web --target wasm32-unknown-unknown`, then `wasm-bindgen` or `wasm-pack`. The
getrandom WebAssembly backends sspi and picky need are enabled here, not in the libraries. The native test of the
same client through a `/jet/fwd/tcp` stand-in is in `ironmsrpc-async/tests/client.rs`.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway

## Tests in Node.js

`tests/node.rs` runs the WebAssembly build in Node.js, whose `WebSocket` and `fetch` stand in for the browser's,
against the test server behind ironmsrpc-async's stand-ins for `/jet/fwd/tcp` and `/jet/jmux`: an NTLM bind and
calls over `/jet/fwd/tcp`, then the endpoint mapper, the port it names, RPC over HTTP direct and through the
stand-in's RPC proxy over one JMUX WebSocket. With `IRONMSRPC_TEST_RPC_PROXY` (IIS), `IRONMSRPC_TEST_SERVER` and
the KDC proxy variables, another test goes through IIS with Kerberos to both the proxy and the server.
Start the stand-ins, export the `IRONMSRPC_WEB_TEST_*` lines they print, and run the tests with
`wasm-bindgen-test-runner` (the same version as the `wasm-bindgen` crate in `Cargo.lock`):

```sh
cargo run -p ironmsrpc-async --example gateway_standin > standin.env &
set -a; . ./standin.env; set +a
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ironmsrpc-web --target wasm32-unknown-unknown
```

Without the variables the tests return at once. With a service account for the stand-in (`IRONMSRPC_TEST_SERVICE_*`, see
`gateway_standin.rs`) and `IRONMSRPC_TEST_KDC_PROXY`, `IRONMSRPC_TEST_USER`, `IRONMSRPC_TEST_PASSWORD`, a third test
binds with Kerberos, raw and through SPNEGO, its tickets fetched from the KDC proxy; `NODE_EXTRA_CA_CERTS` must
name the proxy's root in PEM if it is not publicly trusted. The tests define `CloseEvent` when Node.js lacks it
(22 does): gloo-net dispatches one when a WebSocket is dropped.
