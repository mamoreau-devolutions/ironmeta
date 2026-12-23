# ironldap-connector

The sans-I/O LDAP connection sequence:

- `Bind`: anonymous, simple and SASL binds ([RFC 4513]) through [sspi-rs]: `GSS-SPNEGO` with NTLM, Kerberos
  or Negotiate, and `GSSAPI` (Kerberos, [RFC 4752]); Sicily NTLM ([MS-ADTS] 5.1.1.1.3); TLS channel binding
  (`tls-server-end-point`); on Windows, the system SSPI library (`common/system-sspi`) instead of sspi-rs, to log in as
  the current user (`Credentials::current_user`, `SspiBackend`). `Bind::start` and `Bind::handle_response`
  send Kerberos's KDC requests through a blocking client; `Bind::start_async` and `Bind::handle_response_async`
  send them through an `AsyncNetworkClient` instead (a KDC proxy reached with `fetch` in a browser)
- `SaslLayer`: the SASL security layer (signing and sealing of every message) negotiated by a bind
- `acceptor::Acceptor`: the server side of those binds, for the test server and the credential-injection
  proxy: `GSS-SPNEGO` (NTLM for known users, Kerberos for a service key), `GSSAPI` (Kerberos, with the RFC 4752
  layer negotiation) and Sicily NTLM; its last step names the account, its NTLM domain or Kerberos realm, and
  the package (`AuthStep::Done`), and it seals and unseals the layer it set up. `check_channel_binding` checks
  the client's `tls-server-end-point` binding (NTLM's `MsvAvChannelBindings`, Kerberos's authenticator
  checksum, decrypted with the service key: sspi-rs's Kerberos acceptor does not check it) as Active
  Directory's never / when supported / always policy
- `start_tls_request` / `check_start_tls_response`: the StartTLS extended operation
- `RootDse`: the rootDSE search and the attributes a client needs before it binds
- `Relay`: the core of an LDAP proxy. It frames the messages of both directions, hands each one to a
  `MessageFilter` (forward unchanged, rewrite, deny with a result, drop, disconnect), handles StartTLS
  (forwarded to the server or answered locally) and notices when a SASL security layer hides the messages,
  which it then passes through unseen or refuses (`RelayOptions`)
- `Policy`: a ready-made filter for the relay: read-only, refused operations, allowed DN subtrees (entries
  elsewhere are removed from results, and so are continuation references, referral URLs and the matched DN of
  errors that name a DN elsewhere), hidden attributes (with the attributes holding the same links, such as
  `memberOf` and `tokenGroups` with `member`; removed from entries, refused in filters, compares,
  writes, sort keys and attribute scoped queries; while attributes are hidden, attribute OIDs, `anr` and
  extensible matches without an attribute, which could reach them, are refused too) and refused controls. The rules reach inside Active Directory's batch requests: each batched
  request is checked as if sent alone (one refused refuses the batch), and the entries of a batch response are
  filtered like a search's; the DN of a TTL refresh must lie in the allowed subtrees

The driver (such as `ironldap-tokio`) assigns message ids, writes and reads the messages, and runs the TLS
handshake. This crate performs no I/O, except `KdcClient`, the blocking KDC transport handed to sspi-rs.

[RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513
[RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
