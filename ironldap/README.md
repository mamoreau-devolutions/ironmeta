# ironldap

A Rust implementation of LDAPv3 ([RFC 4511]) and its Active Directory extensions ([MS-ADTS]), following the
architecture of [IronRDP]: message encoding and the connection sequence are sans-I/O, and the I/O layer is a
thin driver on top.

**Status: in progress.** Message encoding (`ironldap-core`, `ironldap-pdu`) is implemented; the connector
and the Tokio client are not written yet.

## Implemented

- BER primitives with the restrictions of RFC 4511 section 5.1, and tolerant of Active Directory's
  four-byte lengths
- Every LDAPv3 operation, `LDAPResult` and result codes, including the Sicily bind choices of Active
  Directory
- Search filters, on the wire and as strings ([RFC 4515])
- Controls: paged results, server-side sorting, virtual list views and the other standard ones, and the
  `LDAP_SERVER_*` controls of [MS-ADTS]
- Extended operations: StartTLS, "Who am I?", fast bind, TTL refresh, batched requests, password modify,
  cancel, Notice of Disconnection

## Testing

```sh
cargo test -p ironldap-core -p ironldap-pdu
```

The tests encode and decode known wire vectors (RFC 4511 and RFC 4515 examples, Active Directory encodings)
and round-trip every operation and control.

## Planned scope

- Authentication: simple bind, SASL with GSS-SPNEGO and GSSAPI (NTLM, Kerberos, Negotiate through [sspi-rs]),
  SASL signing and sealing, TLS channel binding
- Transport: LDAP with StartTLS, LDAPS, Kerberos through a KDC proxy
- Active Directory: rootDSE, ranged attributes
- A test server for self-tests, and integration tests against a Samba AD domain controller

## Crates

| Crate | Purpose |
| --- | --- |
| `ironldap-core` | byte cursors, BER primitives, errors |
| `ironldap-pdu` | LDAPv3 messages, filters and controls |
| `ironldap-connector` | sans-I/O bind and StartTLS sequence (not implemented) |
| `ironldap-tokio` | Tokio client (not implemented) |
| `ironldap` | meta crate (not implemented) |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
