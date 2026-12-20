# ironldap

A Rust implementation of LDAPv3 ([RFC 4511]) and its Active Directory extensions ([MS-ADTS]), following the
architecture of [IronRDP]: message encoding and the connection sequence are sans-I/O, and the I/O layer is a
thin driver on top.

**Status: in progress.** Message encoding (`ironldap-core`, `ironldap-pdu`) and the connection sequence
(`ironldap-connector`) are implemented; the Tokio client is not written yet.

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
- Binds: anonymous, simple, and SASL `GSS-SPNEGO` with NTLM, Kerberos or Negotiate through [sspi-rs], with a
  sealing SASL security layer or, on TLS, the `tls-server-end-point` channel binding
- StartTLS, and the rootDSE (SASL mechanisms, capabilities, DNS host name, Kerberos realm)

## Testing

```sh
cargo test -p ironldap-core -p ironldap-pdu -p ironldap-connector
```

The tests encode and decode known wire vectors (RFC 4511 and RFC 4515 examples, Active Directory encodings),
round-trip every operation and control, and run the bind state machine against scripted responses.

Live tests run the connector against an Active Directory domain controller over a blocking socket: the
rootDSE, NTLM and Kerberos binds with a sealing layer (and a paged search through it), a wrong password,
StartTLS with a simple bind, LDAPS binds with channel binding, and the wire forms of the `GET_STATS` and
`SET_OWNER` controls (the latter adds and deletes a contact in `CN=Users`). They are skipped unless
`IRONLDAP_TEST_SERVER` is set (`host` or `host:port`); the binds also need `IRONLDAP_TEST_USER`
(`DOMAIN\user`) and `IRONLDAP_TEST_PASSWORD`. LDAPS uses port 636 of the same host (`IRONLDAP_TEST_LDAPS_PORT`)
and Kerberos the KDC on port 88 of that host. The tests accept any server certificate.

```sh
IRONLDAP_TEST_SERVER=dc.example.test IRONLDAP_TEST_USER='EXAMPLE\alice' IRONLDAP_TEST_PASSWORD=... \
  cargo test -p ironldap-connector --test live
```

## Planned scope

- Authentication: SASL `GSSAPI` and `EXTERNAL`, Sicily NTLM, the system security library (current user)
- Transport: the Tokio client (LDAP with StartTLS, LDAPS), Kerberos through a KDC proxy
- Active Directory: rootDSE, ranged attributes
- A test server for self-tests, and integration tests against a Samba AD domain controller

## Crates

| Crate | Purpose |
| --- | --- |
| `ironldap-core` | byte cursors, BER primitives, errors |
| `ironldap-pdu` | LDAPv3 messages, filters and controls |
| `ironldap-connector` | sans-I/O bind, SASL security layer, StartTLS and rootDSE |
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
