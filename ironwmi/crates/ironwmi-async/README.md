# ironwmi-async

A runtime-agnostic WMI client over DCOM ([MS-WMI]), on [ironmsrpc-async]'s DCOM client: the same API as
`ironwmi_tokio::WmiClient` (`connect_with`, queries with smart enumeration, `GetObject`, methods, `PutInstance`,
deletes, semisynchronous calls, event subscriptions, `OpenNamespace`), generic over the `Connect` that opens
connections to the server's ports.

Nothing is spawned and there are no timers, so it runs in a browser (`wasm32-unknown-unknown`) as well as on any
native executor:

- through Devolutions Gateway, `JmuxConnect` opens the object resolver (135) and the object exporter's dynamic
  port as channels of one JMUX WebSocket (`/jet/jmux`);
- natively, any `Connect` that returns a futures `AsyncRead + AsyncWrite` stream, such as a TCP socket.

`WmiClient::jobs` and `WmiClient::hyperv` are the helpers of `ironwmi-tokio` for methods that give a job and for the virtual
machines of Hyper-V. They wait between their questions, so the caller names a `Clock`: `client.hyperv::<BrowserClock>()`.

Keep objects alive by calling `DcomClient::ping` more often than every 6 minutes; Kerberos reaches the KDC through
the `AsyncNetworkClient` given to the `DcomClient` (a KDC proxy in a browser).

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[ironmsrpc-async]: ../../../ironmsrpc/crates/ironmsrpc-async
