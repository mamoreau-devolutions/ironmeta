# ironldap

A Rust implementation of LDAPv3 ([RFC 4511]) and its Active Directory extensions ([MS-ADTS]), following the
architecture of [IronRDP]: message encoding and the connection sequence are sans-I/O, and the I/O layer is a
thin driver on top.

**Status: skeleton.** The crates exist, but nothing is implemented yet.

## Planned scope

- Messages: bind, search (filters, paging), compare, add, modify, modify DN, delete, extended operations,
  controls, referrals
- Authentication: simple bind, SASL with GSS-SPNEGO and GSSAPI (NTLM, Kerberos, Negotiate through [sspi-rs]),
  SASL signing and sealing, TLS channel binding
- Transport: LDAP with StartTLS, LDAPS, Kerberos through a KDC proxy
- Active Directory: rootDSE, controls (paged results, SD flags, show deleted), ranged attributes
- A test server for self-tests, and integration tests against a Samba AD domain controller

## Crates

| Crate | Purpose |
| --- | --- |
| `ironldap-core` | byte cursors, BER primitives, errors |
| `ironldap-pdu` | LDAPv3 messages, filters and controls |
| `ironldap-connector` | sans-I/O bind and StartTLS sequence |
| `ironldap-tokio` | Tokio client |
| `ironldap` | meta crate |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
