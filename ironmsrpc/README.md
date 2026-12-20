# ironmsrpc

A Rust implementation of MS-RPC: connection-oriented DCE/RPC ([C706]) with the Microsoft extensions
([MS-RPCE]), following the architecture of [IronRDP]: PDU encoding, NDR marshaling and the association
sequence are sans-I/O, and the I/O layer is a thin driver on top.

**Status: in progress.** Implemented: byte cursors (`ironmsrpc-core`), NDR20 and NDR64 marshaling
(`ironmsrpc-ndr`), the connection-oriented PDUs (`ironmsrpc-pdu`) and the association state machine
(`ironmsrpc-connector`: bind and alter context, NDR64 preference, bind time feature negotiation, NTLM, Kerberos
and SPNEGO through sspi-rs, packet integrity and privacy with header signing, fragmentation and reassembly, and
an endpoint mapper client) and DCOM (`ironmsrpc-dcom`: object references, activation through
`IRemoteSCMActivator`, OXID resolution, `IRemUnknown`). The Tokio transports are not implemented yet.

## Planned scope

- PDUs: bind, bind ack and nak, alter context, request, response, fault, auth3, shutdown; fragmentation
- Marshaling: NDR20 and NDR64, with the interface definitions written on top
- Authentication: NTLM, Kerberos and Negotiate through [sspi-rs], packet integrity and privacy
- DCOM ([MS-DCOM]): ORPC headers, object references, activation, OXID resolution, `IRemUnknown`, pinging
- Transports: `ncacn_ip_tcp` with the endpoint mapper, `ncacn_np` over SMB named pipes (with [ironsmb]),
  `ncacn_http` ([MS-RPCH])
- A test server for self-tests, and integration tests against Samba

## Testing

```sh
cargo test -p ironmsrpc-core -p ironmsrpc-ndr -p ironmsrpc-pdu -p ironmsrpc-connector -p ironmsrpc-dcom
```

The tests check round trips and known byte layouts: the examples of [MS-RPCE] section 4 (`RPC_UNICODE_STRING`,
the NDR64 trailing gap), an srvsvc `NetrShareEnum` call in NDR20 and NDR64, endpoint mapper bind and bind_ack
PDUs captured from Windows, authenticated PDUs and bind time feature negotiation. The connector is tested
against a mock security provider: context selection, three-leg (auth3) and four-leg (alter_context)
authentication, one alter_context per additional interface, fragmentation, reassembly, sealing, tampering and
downgrade detection, `ept_map` stubs. The DCOM tests cover the `OBJREF` formats, `DUALSTRINGARRAY`, type
serialization, the activation properties BLOB in both directions and the stubs of the object exporter and
`IRemUnknown`.

The live tests of `ironmsrpc-connector` (`tests/live.rs`) run an endpoint mapper lookup against a Windows
domain controller, without authentication and with NTLM, Kerberos and SPNEGO at each authentication level. Those
of `ironmsrpc-dcom` call `ServerAlive2`, activate the WMI service (`WbemLevel1Login`), resolve its OXID, and call
`RemQueryInterface` and `RemRelease` on its exporter, with NTLM (any Windows host where the user is an
administrator). They pass without doing anything unless configured:

| Variable | Value |
| --- | --- |
| `IRONMSRPC_TEST_SERVER` | a domain controller's host name or address |
| `IRONMSRPC_TEST_USER`, `IRONMSRPC_TEST_PASSWORD` | domain credentials: `DOMAIN\user` for NTLM, `user@REALM` for Kerberos |
| `IRONMSRPC_TEST_KDC`, `IRONMSRPC_TEST_SPN` | `tcp://dc:88` and `host/dc.example.com`: enable the Kerberos and SPNEGO tests |

## Known limitations

- Little-endian data representation only (which every Windows and Samba peer uses).
- NDR: no multidimensional conformant arrays, pipes or `[range]` checks; full pointers are encoded without
  aliasing.
- No connectionless (`ncadg_*`) PDUs.
- Packet integrity without privacy needs NTLM: sspi-rs has no Kerberos `MakeSignature`. Kerberos and SPNEGO
  work at `PKT_PRIVACY` (the default) and `CONNECT`.
- One security context per association (no security context multiplexing), and alter_context PDUs that add
  interfaces carry no authentication; client side only.
- DCOM: client side only, no pinging state machine (the stubs of `SimplePing` are there, `ComplexPing` is not),
  no `IActivation` (pre-5.6 servers).

## Crates

| Crate | Purpose |
| --- | --- |
| `ironmsrpc-core` | byte cursors, encode and decode traits, UUIDs, errors |
| `ironmsrpc-ndr` | NDR20 and NDR64 marshaling |
| `ironmsrpc-pdu` | connection-oriented DCE/RPC PDUs |
| `ironmsrpc-connector` | sans-I/O bind, authentication, packet protection, fragmentation; endpoint mapper |
| `ironmsrpc-dcom` | [MS-DCOM]: object references, activation, OXID resolution, `IRemUnknown` |
| `ironmsrpc-tokio` | Tokio transports (not implemented yet) |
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
