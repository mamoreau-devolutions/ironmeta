# ironwmi-web

WMI from a browser, compiled to WebAssembly with wasm-bindgen, through Devolutions Gateway, over WinRM or DCOM.

WinRM:

- transport: a WebSocket (`gloo-net`) to the gateway's `wss://gateway/jet/fwd/tcp/{id}?token=...` (WinRM over
  HTTP, port 5985, with WinRM message encryption) or `wss://gateway/jet/fwd/tls/{id}?token=...` (HTTPS, port
  5986, TLS done by the gateway); the caller supplies the URL with its association token. Over `/jet/fwd/tls`,
  `setEndPointHash(hex)` binds the authentication to the gateway's TLS session with the server (required when
  WinRM's `CbtHardeningLevel` is `Strict`): pass the token's `cert_thumb256`, which is the `tls-server-end-point`
  hash of a certificate signed with SHA-256, SHA-1 or MD5 (a SHA-384 or SHA-512 signature needs that hash
  instead);
- authentication: Negotiate, Kerberos or NTLM through sspi-rs. Kerberos only through a KDC proxy, such as the
  gateway's `https://gateway/jet/KdcProxy/{token}`, with sspi-rs's requests sent by `fetch`; `tcp://` and
  `udp://` KDC URLs are refused;
- API: `WinRmSession.connect(new ConnectOptions(gatewayUrl, server, username, password))`, then `query(wql)`,
  `get(class, selectors)`, `invoke(class, selectors, method, parameters)`, `create(class, properties)`,
  `put(class, selectors, properties)`, `delete(class, selectors)`, `subscribe(wql, expiresMs)` (a `WinRmEvents`
  with `next(max, timeoutMs)`, `expiresMs`, `renew(expiresMs)` (WinRM refuses: subscribe again) and `close()`,
  pulling over the same session), `identify()` (`{ protocolVersions, productVendor, productVersion,
  securityProfiles }`),
  `associators(class, selectors, filter)` and `references(class, selectors, filter)` (`filter` may name
  `associationClass`, `role`, `resultClass`, `resultRole`), `getClass(class)` and `close()`. Instances
  come back as `{ className, properties }` objects. `ConnectOptions.setContext(object)` takes the same context
  object as `DcomConnectOptions.setContext` and sends it with every call as typed `wmi:` options (arrays as
  `wmiarray:` ones), which Windows gives the provider as an `IWbemContext`.
- classes: `getClass(class)` on either session resolves to the same shape, inherited members included:
  `{ name, superclass, properties: [{ name, type, className, key, embedded }], methods: [{ name, returnType,
  isStatic, parameters: [{ name, type, className, key, embedded, in, out }] }] }`, `type` being the CIM-XML
  type (`uint32`, `string[]`, `reference`; an embedded instance is a `string` with `embedded` and its
  `className`). `WmiDcomSession.classes(superclass, shallow)` lists class names (DCOM only:
  WS-Management does not enumerate WMI classes).

DCOM:

- transport: one JMUX WebSocket (`wss://gateway/jet/jmux?token=...`) whose channels reach the object resolver
  (135) and the object exporter's dynamic port of the server;
- authentication: as above, at packet privacy by default (`setAuthLevel(5)` for packet integrity, which lets a
  filtering gateway read the calls);
- API: `WmiDcomSession.connect(new DcomConnectOptions(jmuxUrl, server, username, password))`, then
  `query(wql)`, `getObject(path)`, `callMethod(path, method, parameters)`, `createInstance(class, properties)`,
  `updateInstance(path, properties)`, `deleteInstance(path)`, `deleteClass(name)`, `subscribe(wql)` (a `WmiDcomEvents` with
  `next(max, timeoutMs)` and `close()`), `refresher()` (a `WmiDcomRefresher` with `addObject(path)`,
  `addEnum(class)`, `isRemote(id)`, `refresh()` → `[{ id, instances }]`, `remove(id)` and `close()`, closed
  before the session), `getClass(class)`, `classes(superclass, shallow)`, `openNamespace(child)`, `ping()` (more often than every 6 minutes) and
  `close()`. Parameters and properties are typed by the class: numbers or decimal strings (or BigInts) for
  integers, strings for date-times and references, arrays for arrays; 64-bit integers come back as strings.
  The client is `ironwmi-async`'s. `DcomConnectOptions.setClientInfo(machine, processId)` sends
  `IWbemLoginClientID::SetClientInfo` at the login; `DcomConnectOptions.setContext({ __ProviderArchitecture: 32,
  __RequiredArchitecture: true })` sends that `IWbemContext` with every call of the session and of the
  namespaces it opens (booleans, 32-bit integers, other numbers, strings, and arrays of them). Asynchronous calls need the server to call the client back,
  which a page cannot accept: `startGetObject(path)`, `startMethod(path, method, parameters)`,
  `startCreateInstance(class, properties)`, `startUpdateInstance(path, properties)` and
  `startDeleteInstance(path)` are the semisynchronous stand-in, returning a `WmiDcomPendingCall` at once whose
  `poll(timeoutMs)` resolves to `{ done: false }` or `{ done: true, value }` (the object, the path of the
  instance a put wrote, or null; then `close()`);
- Hyper-V: `WmiDcomSession.hyperv()`, of a session on `root\virtualization\v2`, has `machines()` with what a list shows,
  `request(id, action, onProgress)` (`start`, `turnOff`, `save`, `pause`, `reset`), `shutDown(id, force, reason)` and
  `restart(id, force, reason)` through the system of the machine, `thumbnail(id, width, height)` (for the `ImageData` of a
  canvas), `checkpoints(id)` in the order of their tree, `createCheckpoint(id, name, onProgress)`, `applyCheckpoint`,
  `deleteCheckpoint` and `renameCheckpoint`;
- administration: `WmiDcomBackupRestore.connect(options)` (its own JMUX connection) with `backup(file)`,
  `restore(file)` (ends every session), `pause()`, `resume()` (when `isExtended`) and `close()`; paths are
  the server's and the calls need an administrator.

The WinRM client is `ironwmi-winrm`'s, which runs over any `futures` stream; its tests run natively through an
in-process `/jet/fwd/tcp` stand-in (`ironwmi_server::JetForwarder`).

`tests/node.rs` runs the WebAssembly build in Node.js 22 (its `WebSocket` is the browser's; a shim supplies the
missing `CloseEvent`) through ironwmi-server's stand-ins for the gateway, `/jet/fwd/tcp` in front of the WinRM
test server and `/jet/jmux` in front of the DCOM one. Both sessions query, get, call methods, read
`Win32_Process`'s definition (which must be the same JavaScript object over both transports), create, change and
delete an instance, and receive the creation event the stand-in's `Win32_Process.Create` raises; WinRM also
follows associations, DCOM lists classes and runs the semisynchronous calls and a refresher; both send a
context, which the stand-in's `Test_Context.Read` echoes.

```sh
cargo run -p ironwmi-server --features dcom --example gateway_standin   # prints IRONWMI_WEB_TEST_...=...
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ironwmi-web --target wasm32-unknown-unknown
```

Put the printed variables in the environment first (the stand-in takes a few seconds to print them); without
them the tests return at once, unless `IRONWMI_WEB_TEST_REQUIRE=1` is set, which makes missing variables a
failure (one variable of a pair without the other always is). A panic aborts the
WebAssembly module, so one failing test can fail the others running with it: read the first panic.
