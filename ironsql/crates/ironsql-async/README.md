# ironsql-async

A SQL Server ([MS-TDS]) client over [`futures`](https://docs.rs/futures) I/O traits, for any runtime and any
transport: a socket, a Devolutions Gateway WebSocket in a browser (see `ironsql-web`), a tunnel. It drives the
same sans-I/O connector as `ironsql-tokio`, and spawns nothing and sets no timers: wrap calls in the caller's
timeouts. It builds for `wasm32-unknown-unknown`.

On a TCP socket, set `TCP_NODELAY` before `Client::connect`: each TDS packet is a write of its own, and Nagle's
algorithm would hold it back until the server acknowledges the one before.

- **Login**: SQL Server logins, NTLM, Kerberos and Negotiate with sspi-rs (Kerberos requests to the KDC go through
  an [`AsyncNetworkClient`] when given: `fetch` to a KDC proxy in a browser), access tokens.
- **Encryption**: TLS from a [`TlsConnector`]. With the `rustls` feature, [`RustlsConnector`] runs rustls on a crypto
  provider the caller chooses: a pure-Rust one (`rustls-rustcrypto`) in WebAssembly, where neither `ring` nor
  `aws-lc-rs` is used. With `aws-lc-rs` elsewhere, put X25519 before P-384 in its `kx_groups`: it saves a round trip
  with a server that has only X25519. TDS 7.x carries the handshake inside PRELOGIN packets ([`PreloginFramed`]), limited to
  TLS 1.2; TDS 8.0 (`Encrypt=Strict`) starts with TLS, and can also run on a transport that already is TLS to the
  server (`ConnectOptions::transport_is_tls`, a gateway's `/jet/fwd/tls` route). Login-only encryption drops TLS
  after LOGIN7.
- **Requests**: SQL batches, parameterized queries (`sp_executesql`), stored procedures with output parameters and
  return status, transactions. Responses are read to their end into [`Results`] (result sets of [`Row`]s, row
  counts, messages), or as they arrive through a [`QueryStream`] (`simple_query_stream`, `query_stream`,
  `rpc_stream`): large results are not held in memory, a stream dropped before its end is read to its end before
  the next request, and `QueryStream::cancel` sends an attention so the server stops. `QueryStream::next` is cancel
  safe: time it out, then cancel. A [`DetachedStream`] keeps a stream across calls where a borrow cannot be held
  (the JavaScript bindings).

- **Bulk load**: [`BulkInsert`] (`INSERT BULK` and the bulk load stream) with the same [`BulkOptions`] as
  `ironsql-tokio`; a bulk insert dropped before `finalize` is abandoned by the next request (a packet with IGNORE,
  [MS-TDS] 2.2.1.6), and the server inserts none of it.

- **Prepared statements** ([`Statement`]: `sp_prepexec` on first use, then `sp_execute` by handle) and savepoints
  (`save_transaction`, `rollback_to`).

- **Routing** (Azure SQL redirection, read-only and Enhanced Routing): `connect` reports it as `Error::Routed`
  with the target; `Client::connect_following` follows it, opening each stream with a closure the caller gives.

- **MARS** ([MC-SMP]): with `MultipleActiveResultSets=true`, `Client::new_session` opens another session on the
  connection, a `Client` of its own that runs requests while the others read theirs, in the same transaction.
  Nothing runs in the background: whichever session is polled moves the bytes of all of them, so a session waiting
  on the server makes progress while another is driven.

- **Connection pooling**: [`Pool`] hands out connections up to `Max Pool Size`, in turn, resets their session
  state between users (`RESETCONNECTION`), cancels a response a previous user left unread, and closes broken
  ones (`Client::is_broken`). Nothing runs in the background: there is no checkout deadline (wrap `get` in the
  caller's timeout; it is cancel safe), and idle and lifetime expiry need a clock ([`Pool::with_clock`]:
  `instant_clock()` where `Instant` exists, `performance.now()` in a page). Not `Send`, like the connections.

- **Session recovery** ([MS-TDS] 2.2.6.4): `Client::check_alive` sees, without waiting, that the server closed
  an idle connection (a restart, a failover, a killed session). `Client::recover` then logs in on a stream the
  caller opened and restores the session: database, language, collation, SET options. It applies when
  `Client::is_recoverable` (no open transaction, the server marked the state recoverable, the connection was idle,
  not MARS). With `Client::set_reconnector` (a `Reconnector` opens the stream: TCP, a new gateway WebSocket),
  this happens by itself before each request, up to `ConnectRetryCount` attempts, as SqlClient's idle connection
  resiliency does; the reconnector waits between attempts if it wants to. A request that fails once sent is not
  repeated: its error is returned.

TLS channel binding (`Channel Binding`, on by default with `Encrypt=Strict`) is sent when the client runs the TLS;
over a transport that already is TLS (`transport_is_tls`) the certificate is not seen, so no binding is sent.

Not here (see `ironsql-tokio`): automatic reconnection inside a request, timeouts (wrap calls
in the caller's, and cancel the stream when one fires).

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/
