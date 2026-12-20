# ironldap

A Rust implementation of LDAPv3 ([RFC 4511]) and its Active Directory extensions ([MS-ADTS]), following the
architecture of [IronRDP]: message encoding and the connection sequence are sans-I/O, and the I/O layer is a
thin driver on top.

**Status: in progress.** Message encoding (`ironldap-core`, `ironldap-pdu`), the connection sequence
(`ironldap-connector`), the Tokio client (`ironldap-tokio`) and the `ironldap` meta crate are implemented.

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
- Binds: anonymous, simple, SASL `GSS-SPNEGO` with NTLM, Kerberos or Negotiate, SASL `GSSAPI`, Sicily NTLM,
  and SASL `EXTERNAL` with a TLS client certificate, through [sspi-rs] or, on Windows, the system SSPI library
  (which can log in as the current user), with a sealing SASL security layer or, on TLS, the `tls-server-end-point` channel binding
- StartTLS, and the rootDSE (SASL mechanisms, capabilities, DNS host name, Kerberos realm, and Active Directory's
  functional levels, highest committed USN, synchronization and global catalog state)
- A Tokio client: LDAP, StartTLS and LDAPS, concurrent requests on one connection, streamed and paged
  searches, every operation, ranged retrieval of large attributes (`member;range=…`), Active Directory password changes and resets
  (`unicodePwd`), rebinding an open connection, and an opt-in follower of referrals and continuation references (LDAP URLs,
  [RFC 4516])

## Testing

```sh
cargo test -p ironldap-core -p ironldap-pdu -p ironldap-connector -p ironldap-tokio -p ironldap-server \
  -p ironldap-cli -p ironldap-fuzzing
```

The tests encode and decode known wire vectors (RFC 4511 and RFC 4515 examples, Active Directory encodings),
round-trip every operation and control, run the bind state machine against scripted responses, and run the
Tokio client against a scripted in-memory server (multiplexing, paged searches, abandon, Notice of
Disconnection). `ironldap-server`'s tests run the client end to end against the test server, over TCP: simple
binds and rebinds, NTLM `GSS-SPNEGO` and Sicily binds and rebinds with the sealing layer, LDAPS and StartTLS with a test CA, `EXTERNAL` with a client certificate, searches with every scope and Active Directory's bitwise filters, the size limit, paged
and sorted searches, virtual list views, DirSync, ranged retrieval, password changes and resets through `unicodePwd`, and every write operation.

Live tests run the connector against an Active Directory domain controller over a blocking socket: the
rootDSE, NTLM and Kerberos (`GSS-SPNEGO` and `GSSAPI`) and Sicily NTLM binds with a sealing layer (and a paged search through it), a wrong password,
StartTLS with a simple bind, LDAPS binds with channel binding, and the wire forms of the `GET_STATS` and
`SET_OWNER` controls (the latter adds and deletes a contact in `CN=Users`). The Tokio client's live tests
(`-p ironldap-tokio --test live`) bind with NTLM, Kerberos, StartTLS and LDAPS, run a paged search of the
domain's users, rebind (NTLM, Kerberos, a refused password, StartTLS), bind with Sicily NTLM and with a
client certificate (`EXTERNAL`, when `IRONLDAP_TEST_CLIENT_CERT` and `IRONLDAP_TEST_CLIENT_KEY` are set), bind
through the Windows SSPI library (and as the current Windows user when `IRONLDAP_TEST_CURRENT_USER` is set), and follow the continuation references of a search from the domain root. They are skipped unless
`IRONLDAP_TEST_SERVER` is set (`host` or `host:port`); the binds also need `IRONLDAP_TEST_USER`
(`DOMAIN\user`) and `IRONLDAP_TEST_PASSWORD`. LDAPS uses port 636 of the same host (`IRONLDAP_TEST_LDAPS_PORT`)
and Kerberos the KDC on port 88 of that host. The tests accept any server certificate.

```sh
IRONLDAP_TEST_SERVER=dc.example.test IRONLDAP_TEST_USER='EXAMPLE\alice' IRONLDAP_TEST_PASSWORD=... \
  cargo test -p ironldap-connector --test live
```

## Planned scope

- Authentication: the system security library on other platforms (GSSAPI on Linux and macOS)
- Integration tests against a Samba AD domain controller

## Crates

| Crate | Purpose |
| --- | --- |
| `ironldap-core` | byte cursors, BER primitives, errors |
| `ironldap-pdu` | LDAPv3 messages, filters and controls |
| `ironldap-connector` | sans-I/O bind, SASL security layer, StartTLS and rootDSE |
| `ironldap-tokio` | Tokio client: transports, multiplexing, searches |
| `ironldap` | meta crate: re-exports the crates above |
| `ironldap-server` | in-memory LDAP server for end-to-end tests of clients |
| `ironldap-fuzzing` | fuzzing oracles: decoders, controls, filters and URLs, the test server (cargo-fuzz targets in `fuzz/`) |
| `ironldap-cli` | `ironldap` command-line client: rootDSE, who am I, LDIF searches (paged, sorted, virtual list views, DirSync, attribute scoped queries, extended DNs, change notifications, referrals followed) and changes, ranged values, passwords |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
