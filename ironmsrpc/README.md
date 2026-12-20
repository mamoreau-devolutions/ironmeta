# ironmsrpc

A Rust implementation of MS-RPC: connection-oriented DCE/RPC ([C706]) with the Microsoft extensions
([MS-RPCE]), following the architecture of [IronRDP]: PDU encoding, NDR marshaling and the association
sequence are sans-I/O, and the I/O layer is a thin driver on top.

**Status: skeleton.** The crates exist, but nothing is implemented yet.

## Planned scope

- PDUs: bind, bind ack and nak, alter context, request, response, fault, auth3, shutdown; fragmentation
- Marshaling: NDR20 and NDR64, with the interface definitions written on top
- Authentication: NTLM, Kerberos and Negotiate through [sspi-rs], packet integrity and privacy
- DCOM ([MS-DCOM]): ORPC headers, object references, activation, OXID resolution, `IRemUnknown`, pinging
- Transports: `ncacn_ip_tcp` with the endpoint mapper, `ncacn_np` over SMB named pipes (with [ironsmb]),
  `ncacn_http` ([MS-RPCH])
- A test server for self-tests, and integration tests against Samba

## Crates

| Crate | Purpose |
| --- | --- |
| `ironmsrpc-core` | byte cursors, encode and decode traits, errors |
| `ironmsrpc-ndr` | NDR20 and NDR64 marshaling |
| `ironmsrpc-pdu` | connection-oriented DCE/RPC PDUs |
| `ironmsrpc-connector` | sans-I/O bind, authentication and packet protection |
| `ironmsrpc-dcom` | [MS-DCOM]: object references, activation, OXID resolution |
| `ironmsrpc-tokio` | Tokio transports |
| `ironmsrpc` | meta crate |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
[MS-RPCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpch/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[ironsmb]: ../ironsmb
