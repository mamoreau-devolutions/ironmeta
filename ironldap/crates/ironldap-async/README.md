# ironldap-async

A runtime-agnostic async LDAP client over the `futures` I/O traits, on top of `ironldap-connector`. It runs on any
executor and in the browser (WebAssembly): no spawned tasks, no timers (wrap calls in your own timeouts), and the
KDC reached through an `AsyncNetworkClient` (a KDC proxy) instead of blocking sockets.

- Several requests at once: a handle runs one request at a time, and `Client::new_handle` gives another handle on
  the same connection. The connection sits in an `Rc<RefCell>` that whichever request is polled drives: it writes
  what the handles queued, reads what arrived and queues each message for its request (by message ID), and a
  request that gets its message wakes the others so that one of them watches the transport. So a change
  notification search (`start_search`, `next_response`, `abandon`) runs on one handle while the others run
  operations. A request may hold `MAX_UNREAD_BYTES` (16 MiB, `set_max_unread`) of responses it has not read:
  past it, it is abandoned and its next read fails; the request reading the transport lets the others catch up
  before that. `set_result_limits` limits what a call that gathers results takes, none by default: see the
  [project's README](../../README.md#servers-you-do-not-trust). The client is not `Send`. A bind changes the identity of every handle, and
  requests sent meanwhile go out once it is over; `unbind` needs the last handle, and `start_tls`, `map_stream` and `into_inner` panic when other handles exist.

- `Client::new(stream)` on any `AsyncRead + AsyncWrite` stream: a TCP or TLS stream, or a WebSocket to Devolutions
  Gateway's `/jet/fwd/tcp/{id}` (LDAP) or `/jet/fwd/tls/{id}` (LDAPS, TLS done by the gateway).
- `bind` with any `ironldap_connector::Bind`: `GSS-SPNEGO` and `GSSAPI` with signing and sealing (the SASL
  security layer), Sicily NTLM, simple, anonymous. Kerberos sends its KDC requests through the given
  `AsyncNetworkClient`; `NoNetwork` for binds that need none.
- `search`, `search_paged` (the paged results control), `modify`, `add`, `delete`, `modify_dn`, `compare`,
  `extended`, `who_am_i`, `root_dse`, `unbind` (which returns the closed stream), and `request` for anything else.
- Active Directory helpers, as in ironldap-tokio: `dirsync` (rounds until the DC has no more, returns the new
  cookie), `read_all_values` (ranged retrieval), `change_password` and `reset_password`, `ttl_refresh`, `fast_bind`,
  `batch` (Active Directory batches, undone when a request fails).
- Feature `rustls`: `Client::start_tls` and `tls::connect` (LDAPS) with rustls on a crypto provider the caller
  passes (`rustls-rustcrypto` in a browser: never ring, and aws-lc-rs does not build for wasm32). Certificates
  are checked against the roots given in `tls::TlsOptions`; `tls::peer_certificate_hash` gives the channel
  bindings for the bind (`SaslOptions::tls`). A failed StartTLS hands the stream back to be closed.

`ironldap-tokio` stays the full-featured client for Tokio (multiplexed requests, referrals, StartTLS, timeouts);
`ironldap-web` builds on this crate for the browser.

The tests run the client natively over a WebSocket through an in-process stand-in for the gateway's
`/jet/fwd/tcp` and `/jet/fwd/tls` routes (and StartTLS inside `/jet/fwd/tcp`, with `--features rustls`), against
`ironldap-server`; the live test does the same against a domain controller, with
Kerberos through a KDC proxy (see the root README for its environment variables).
