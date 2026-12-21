# ironldap-async

A runtime-agnostic async LDAP client over the `futures` I/O traits, on top of `ironldap-connector`. It runs on any
executor and in the browser (WebAssembly): one request at a time, no spawned tasks, no timers (wrap calls in your
own timeouts), and the KDC reached through an `AsyncNetworkClient` (a KDC proxy) instead of blocking sockets.

- `Client::new(stream)` on any `AsyncRead + AsyncWrite` stream: a TCP or TLS stream, or a WebSocket to Devolutions
  Gateway's `/jet/fwd/tcp/{id}` (LDAP) or `/jet/fwd/tls/{id}` (LDAPS, TLS done by the gateway).
- `bind` with any `ironldap_connector::Bind`: `GSS-SPNEGO` and `GSSAPI` with signing and sealing (the SASL
  security layer), Sicily NTLM, simple, anonymous. Kerberos sends its KDC requests through the given
  `AsyncNetworkClient`; `NoNetwork` for binds that need none.
- `search`, `search_paged` (the paged results control), `modify`, `add`, `delete`, `modify_dn`, `compare`,
  `extended`, `who_am_i`, `root_dse`, `unbind`, and `request` for anything else.

`ironldap-tokio` stays the full-featured client for Tokio (multiplexed requests, referrals, StartTLS, timeouts);
`ironldap-web` builds on this crate for the browser.

The tests run the client natively over a WebSocket through an in-process stand-in for the gateway's
`/jet/fwd/tcp` route, against `ironldap-server`; the live test does the same against a domain controller, with
Kerberos through a KDC proxy (see the root README for its environment variables).
