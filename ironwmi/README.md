# ironwmi

A Rust implementation of WMI remoting: the [MS-WMI] DCOM interfaces with the [MS-WMIO] object encoding, and
CIM over WinRM, following the architecture of [IronRDP]: encoding and the client sequence are sans-I/O, and
the I/O layer is a thin driver on top.

**Status: encoding implemented, transport not started.** `ironwmi-core` and `ironwmi-wmio` (the [MS-WMIO]
object encoding of classes and instances) are implemented and tested against the examples of [MS-WMIO].
`ironwmi-pdu`, `ironwmi-connector` and `ironwmi-tokio` are skeletons: they wait on the NDR and DCOM layers
of [ironmsrpc].

## Planned scope

- Objects: classes and instances in the [MS-WMIO] encoding, CIM types, qualifiers, embedded objects
- Operations: connect to a namespace, WQL queries, get and enumerate objects, put and delete instances,
  execute methods, semisynchronous calls and enumerator paging
- Transports: DCOM ([MS-DCOM] over MS-RPC, with `ironmsrpc-dcom` of [ironmsrpc]) and WS-Management ([MS-WSMV], with the WinRM
  support of [ironposh])
- Authentication: NTLM, Kerberos and Negotiate through [sspi-rs], packet privacy
- A test server for self-tests, and integration tests against Windows

## Crates

| Crate | Purpose |
| --- | --- |
| `ironwmi-core` | byte cursors, encode and decode traits, errors (implemented) |
| `ironwmi-wmio` | [MS-WMIO] classes and instances (implemented) |
| `ironwmi-pdu` | [MS-WMI] interface requests and responses |
| `ironwmi-connector` | sans-I/O login, queries, methods and enumerations |
| `ironwmi-tokio` | Tokio client over DCOM and WinRM |
| `ironwmi` | meta crate |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
[MS-WSMV]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[ironmsrpc]: ../ironmsrpc
[ironposh]: ../ironposh
