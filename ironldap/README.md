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
  (which can log in as the current user), with a sealing SASL security layer or, on TLS, the
  `tls-server-end-point` channel binding
- StartTLS, and the rootDSE (SASL mechanisms, capabilities, DNS host name, Kerberos realm, and Active Directory's
  functional levels, highest committed USN, synchronization and global catalog state)
- A Tokio client: LDAP, StartTLS and LDAPS, concurrent requests on one connection, streamed and paged
  searches, every operation, ranged retrieval of large attributes (`member;range=…`), Active Directory
  password changes and resets (`unicodePwd`), DirSync, fast binds, TTL refreshes and batches, rebinding an open
  connection, and an opt-in follower of referrals and continuation references (LDAP URLs, [RFC 4516]);
  Kerberos through a KDC proxy (MS-KKDCP); finding the domain controllers of a domain through DNS, and failover
- Building blocks for an LDAP proxy: a sans-I/O relay that hands each message of both directions to a filter
  (forward, rewrite, deny, drop), with StartTLS, and a Tokio driver that terminates TLS at the proxy

## Servers you do not trust

A call that gathers results (`collect` of a search or of a paged one, `dirsync`, `read_all_values`, `ReferralFollower`, and
the others of the client that search) returns once the server ends the search. Without a limit, a server that never does fills
the memory: the operation timeout is for each response, and the size limit of a request is for the server to respect.
For a server you do not trust, whose certificate is not checked, or to which referrals lead:

- Set `ClientConfig::result_limits` (`Client::set_result_limits` in `ironldap-async`) to the most entries and bytes that
  make sense, such as 100,000 entries and 256 MiB. They hold for each call, with all its pages, rounds and followed
  servers together. Past one, the call gives the search up and fails with `Error::LimitExceeded`. An entry takes more
  memory decoded than encoded, several times as much when its values are short.
- Or read the results one by one, with `Search::next`, `PagedSearch::next` or `Client::next_response`, and stop when you want:
  dropping a search abandons it (`Client::abandon` for `next_response`).
- Set `ClientConfig::max_unread_bytes` too, for the responses that come faster than they are read (`ironldap-async` has such a
  limit by default).
- Put a timeout around the whole call: a server can also send little, slowly, without end.

## Testing

```sh
cargo test -p ironldap-core -p ironldap-pdu -p ironldap-connector -p ironldap-tokio -p ironldap-server \
  -p ironldap-cli -p ironldap-fuzzing
```

The tests encode and decode known wire vectors (RFC 4511 and RFC 4515 examples, Active Directory encodings),
round-trip every operation and control, run the bind state machine against scripted responses, and run the
Tokio client against a scripted in-memory server (multiplexing, paged searches, abandon, Notice of
Disconnection). `ironldap-server`'s tests run the client end to end against the test server, over TCP: simple
binds and rebinds, NTLM `GSS-SPNEGO` and Sicily binds and rebinds with the sealing layer, LDAPS and StartTLS
with a test CA, `EXTERNAL` with a client certificate, searches with every scope and Active Directory's bitwise
filters, the size limit, domain controller discovery and failover, paged and sorted searches, virtual list views, ranged retrieval, password changes and
resets through `unicodePwd`, every write operation, and the Active Directory controls and extended operations
the live tests pin down.

Live tests run against an Active Directory domain controller:

- The connector's (`-p ironldap-connector --test live`), over a blocking socket: the rootDSE, NTLM, Kerberos
  (`GSS-SPNEGO` and `GSSAPI`) and Sicily NTLM binds with a sealing layer (and a paged search through it), a
  wrong password, StartTLS with a simple bind, LDAPS binds with channel binding, and the wire forms of the
  `GET_STATS` and `SET_OWNER` controls.
- Those of Active Directory Web Services (`-p ironldap-tokio --test adws_live`), which only read: NTLM, Kerberos and the
  Windows SSPI library, objects, searches compared with those of LDAP, ranged values, the custom actions, a refused login and other errors.
- The Tokio client's (`-p ironldap-tokio --test live`): binds with NTLM, Kerberos, Sicily, StartTLS, LDAPS and a
  client certificate (`EXTERNAL`, when `IRONLDAP_TEST_CLIENT_CERT` and `IRONLDAP_TEST_CLIENT_KEY` are set), through
  the Windows SSPI library (and as the current Windows user when `IRONLDAP_TEST_CURRENT_USER` is set), Kerberos
  through a real KDC proxy (when `IRONLDAP_TEST_KDC_PROXY`, its URL, and `IRONLDAP_TEST_KDC_PROXY_CA`, its CA, are
  set), rebinds and fast binds; a paged search of the domain's users, ranged values, referrals, search scoping and
  the global catalog; the discovery of controllers, also by the short name of the domain (with what Windows knows alone
  when `IRONLDAP_TEST_IN_DOMAIN` is `1`, on a computer of the domain); and, on objects the tests create and delete, password changes, resets and policy hints,
  DirSync, change notifications, attribute scoped queries, extended DNs, expected entry counts, dynamic objects,
  permissive modifies, verify name and DN input, tree deletes (and the extended one), DirSync EX, set owner, the
  restore of deleted objects, search and update statistics, quotas, batch requests (with their rollback) and the
  controls a remote client is refused; and the LDAP proxy
  in front of the domain controller. These pin down what the domain controller answers, and `ironldap-server` copies
  those answers, with tests of its own.
- The test server's (`-p ironldap-server --test kerberos --test kdc_proxy`): Kerberos binds to the test server
  with tickets from the domain controller, and Kerberos binds to the domain controller through the test
  server's KDC proxy (MS-KKDCP), over HTTP and over HTTPS with a test CA.

They are skipped unless `IRONLDAP_TEST_SERVER` is set (`host` or `host:port`); the binds also need
`IRONLDAP_TEST_USER` (`DOMAIN\user`) and `IRONLDAP_TEST_PASSWORD`. LDAPS uses port 636 of the same host
(`IRONLDAP_TEST_LDAPS_PORT`) and Kerberos the KDC on port 88 of that host. The tests accept any server
certificate.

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
| `ironldap-tokio` | Tokio client: transports, binds and rebinds, multiplexing, searches, Active Directory helpers (DirSync, passwords, fast bind, TTL refresh, batches) |
| `ironldap-async` | runtime-agnostic client over `futures` I/O, for any executor and the browser: binds with signing and sealing, paged searches, writes, Active Directory helpers (DirSync, ranged retrieval, passwords) |
| `ironldap-web` | the browser client (WebAssembly, wasm-bindgen) over Devolutions Gateway's `/jet/fwd/tcp` and `/jet/fwd/tls` WebSockets, Kerberos through a KDC proxy with `fetch` |
| `ironldap` | meta crate: re-exports the crates above |
| `ironldap-adws` | Active Directory Web Services (port 9389), without I/O: sessions, binary XML, SOAP, searches, changes and custom actions; the client is in `ironldap-tokio` |
| `ironldap-server` | in-memory LDAP server for end-to-end tests of clients |
| `ironldap-fuzzing` | fuzzing oracles: decoders, controls, filters and URLs, the test server (cargo-fuzz targets in `fuzz/`) |
| `ironldap-cli` | `ironldap` command-line client: rootDSE, who am I, LDIF searches (paged, sorted, virtual list views, DirSync, attribute scoped queries, extended DNs, change notifications, referrals followed, search statistics) and changes (all or nothing with Active Directory's batches), ranged values, passwords, TTL refresh |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
