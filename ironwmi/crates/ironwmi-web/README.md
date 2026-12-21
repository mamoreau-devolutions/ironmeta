# ironwmi-web

WMI over WinRM from a browser, compiled to WebAssembly with wasm-bindgen, through Devolutions Gateway:

- transport: a WebSocket (`gloo-net`) to the gateway's `wss://gateway/jet/fwd/tcp/{id}?token=...` (WinRM over
  HTTP, port 5985, with WinRM message encryption) or `wss://gateway/jet/fwd/tls/{id}?token=...` (HTTPS, port
  5986, TLS done by the gateway); the caller supplies the URL with its association token;
- authentication: Negotiate, Kerberos or NTLM through sspi-rs. Kerberos only through a KDC proxy, such as the
  gateway's `https://gateway/jet/KdcProxy/{token}`, with sspi-rs's requests sent by `fetch`; `tcp://` and
  `udp://` KDC URLs are refused;
- API: `WinRmSession.connect(new ConnectOptions(gatewayUrl, server, username, password))`, then `query(wql)`,
  `get(class, selectors)`, `invoke(class, selectors, method, parameters)` and `close()`. Instances come back as
  `{ className, properties }` objects.

The client is `ironwmi-winrm`'s, which runs over any `futures` stream; its tests run natively through an
in-process `/jet/fwd/tcp` stand-in (`ironwmi_server::JetForwarder`).

```sh
cargo check -p ironwmi-web --target wasm32-unknown-unknown
```
