# Architecture

ironsql follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver.

```text
ironsql-cli ──► ironsql (meta) ──► ironsql-tokio ──► ironsql-connector ──► ironsql-pdu ──► ironsql-core
                                        │                    │
                                        └──► ironsql-tls     └──► sspi-rs

ironsql-server ──► ironsql-tls (server feature), ironsql-pdu       (tests: ironsql-testsuite)
ironsql-proxy  ──► ironsql-connector (relay), ironsql-tokio (RawConnection), ironsql-server (acceptor)
ironsql-web    ──► ironsql-async ──► ironsql-connector          (futures I/O, rustls on a given provider)
```

## ironsql-core

`ReadCursor` / `WriteBuf` and the `Encode` / `Decode` traits. Decoding reports `NotEnoughBytes` errors that
callers use to read more data and retry (`DecodeError::is_incomplete`).

## ironsql-pdu

Wire formats of [MS-TDS], section 2:

- `packet`: the 8-byte packet header and message splitting
- `prelogin`, `login7` (including `FeatureExt` and password obfuscation)
- `sql_batch`, `rpc`, `tm` (transaction manager), `bulk`, `tvp`, `headers` (`ALL_HEADERS`)
- `token`: a stateful `TokenDecoder` that keeps the current `COLMETADATA` to decode `ROW`/`NBCROW`
- `types`: `TYPE_INFO`, value codecs (including PLP chunking, `sql_variant`, `vector`), collations mapped to
  code pages with `encoding_rs`, and the temporal and numeric types
- `encryption` (Always Encrypted): the CEK table and crypto metadata of COLMETADATA and RETURNVALUE
  ([MS-TDS] 2.2.7.4, 2.2.7.19, read once the decoder knows COLUMNENCRYPTION was negotiated), `ParamCipherInfo`
  of encrypted RPC parameters (`ParamValue::Encrypted`, sent as `varbinary(max)`), and the version 1
  normalization of plaintexts (integers and bits as 8 bytes, money as 8, decimals as 17, times in 100 ns units,
  strings and binaries unpadded), built on the raw value codec

## ironsql-connector

`ClientConnector` is a state machine for the connection sequence ([MS-TDS] 3.2.5). The driver calls
`step(input)` and carries out the returned `Step`:

| Step | Driver action |
|---|---|
| `Send(message)` | write the message (packet type + payload); if `then_disable_tls`, drop TLS after its first packet |
| `Receive` | read one whole message and pass its payload to the next `step` |
| `TlsHandshake { prelogin_wrapped }` | run TLS, then `tls_established(channel_binding)` |
| `FedAuthTokenRequired(info)` | get an Entra ID token, then `provide_fed_auth_token` |
| `Connected(result)` | done; reconnect elsewhere if `result.routing` is set |

Encryption negotiation follows the table of [MS-TDS] 2.2.6.5: `Strict` (TDS 8.0, TLS before PRELOGIN),
`Full`, `LoginOnly` (only the first packet of LOGIN7 is encrypted: its other packets, and everything after, go in
clear text, [MS-TDS] 3.2.5.3) and `None`. A LOGIN7 whose password would not fit in that packet is refused. A login with a
Microsoft Entra ID token always encrypts the whole connection, as SqlClient does: `Encrypt=Optional` is negotiated as
`Mandatory`, and `EncryptionMode::NotSupported` is an error unless the caller's transport is already TLS.

`mars::SmpSession` is the sans-I/O state of a MARS session ([MC-SMP] 3.1): it numbers DATA packets, enforces
both windows, validates received headers and decides when to acknowledge (after more than two packets read
without telling the peer). With MARS, PRELOGIN asks for it and SMP starts once the login completes: LOGIN7 and
its response stay outside SMP (SQL Server drops a LOGIN7 sent in a session).

`SessionRecovery` tracks what a connection needs to recover its session ([MS-TDS] 2.2.6.4): the database,
collation, language and session state after login (the SESSIONRECOVERY acknowledgment), and their latest values
from ENVCHANGE and SESSIONSTATE tokens. A reset acknowledgment brings it back to the state after login. Its
`feature_data` is the LOGIN7 feature of a recovery login (`ClientConnector::with_session_recovery`): the initial
set, then only what changed. It is recoverable while the server has marked every state recoverable.

SSPI authentication (`Ntlm`, `Kerberos`, `Negotiate`) runs on a security library chosen per connection with
`SspiCredentials::backend`: sspi-rs, or the system library (Windows SSPI through the shared
crate [`system-sspi`](../common/system-sspi); a GSSAPI backend would slot in there on other platforms). `Auto`
picks the system library when no user name is given. What the chosen library cannot do is an error, never a change of
library: a KDC URL with the system's, the current user with sspi-rs. The first token is
carried in LOGIN7, continuation tokens in SSPI (0x11) messages; a final server token that needs no answer
(Kerberos AP-REP, SPNEGO accept-completed) is followed by LOGINACK without anything from the client. Kerberos may need the KDC: `KdcClient` talks to it with blocking
`std::net` I/O, and the system library asks a domain controller itself, so the Tokio driver runs those steps with `spawn_blocking` (`ClientConnector::may_block`). The
Tokio driver hands sspi-rs its own network client, which adds KDC proxies ([MS-KKDCP]): sspi-rs wraps each
Kerberos message in a `KDC-PROXY-MESSAGE`, and the client POSTs it (`application/kerberos`) over HTTP or HTTPS
on the runtime, waiting for the reply on the blocking thread; `tcp://` and `udp://` go to `KdcClient`.

`relay::Relay` is the sans-I/O core of a proxy. It frames the bytes of each direction into TDS messages (or TLS
records and SMP packets, which it does not open), decodes requests for a `MessageFilter` (`Content`), and returns
what to write where (`Output`). It follows the PRELOGIN encryption negotiation to know what is visible: everything
without encryption; all but LOGIN7 with login-only encryption (its first packet is a TLS record from the client, after
which both sides talk in clear text; any other packet of LOGIN7 reaches the filter as `Content::Other`);
PRELOGIN only with full encryption (the TLS handshake travels in PRELOGIN packets,
then TLS records flow end to end); nothing with TDS 8.0 (the first byte is a ClientHello). It clears the MARS flag
of the server's PRELOGIN response unless MARS is allowed. Forwarded messages keep their packets; rewritten ones are
split at the packet size of the login response. Batches and calls are only decoded once the login response told that the
client has TDS 7.2 or later: before, the start of a text could pass for `ALL_HEADERS`, and hide the rest from the filter.

## ironsql-tls

- `PreloginFramed`: during a TDS 7.x handshake, TLS records travel inside PRELOGIN packets. Each TLS flight
  (everything written before a flush) becomes one PRELOGIN message. After the handshake the adapter is
  transparent, and for login-only encryption the transport can be taken back out of the TLS stream. The server side
  reads one TLS record at a time, so that the clear text behind it is not taken for TLS.
- The TDS 7.x handshake is limited to TLS 1.2: SQL Server keeps wrapping TLS 1.3 post-handshake messages in
  PRELOGIN packets. TLS 1.3 is offered with TDS 8.0.
- rustls (0.23.48 or newer, aws-lc-rs provider, no `ring`) or native-tls backends, `tls-server-end-point` channel
  binding hash (certificate parsing and hashing with [picky], which sspi-rs already uses).
- Post-quantum key exchange (`X25519MLKEM768`) needs `Encrypt=Strict`: it exists in TLS 1.3 only, so in TDS 8.0 and
  never in TDS 7.x. rustls prefers it, in the clients, the test server and both sides of the terminating proxy.
  `ironsql-tls` puts X25519 right after it, before rustls's P-384, so that its share is in the first flight too: a server
  with only X25519 needs no second round trip (HelloRetryRequest).
  With native-tls the system decides ([its README](crates/ironsql-tls/README.md) says which ones have it).
  `ironsql-proxy/tests/key_exchange.rs` reads the negotiated group from the ServerHello on the wire.
- Such a ClientHello is longer than a TCP segment. Whoever tells TDS 8.0 from TDS 7.x (server, terminating proxy, relay)
  goes by its first byte, 0x16, and leaves the rest to TLS.

`certificate` pins server certificates: `Config::server_certificate_sha256` replaces chain and host name
validation with the certificate's SHA-256, and `PinnedVerifier` (feature `rustls`, shared by `ironsql-tls` and
`ironsql-async`) still checks the handshake signature against the pinned certificate's key, read with a DER walk
that also takes the X.509 v1 certificates SQL Server generates (webpki refuses them). The native-tls backend lets
the OS check the signature, then compares the thumbprint after the handshake. The terminating proxy pins its
target through `TerminateConfig::upstream`.

`column_encryption` holds the Always Encrypted cryptography and the steps both clients share. `CellKey` derives
the encryption, MAC and IV keys from a column encryption key and encrypts cells as `version || HMAC-SHA256 tag ||
IV || AES-256-CBC` (the IV derived from the plaintext for deterministic encryption); the tag is checked before
anything is decrypted. Column encryption keys come encrypted with a column master key (RSA-OAEP, signed with
RSA PKCS#1 v1.5 SHA-256 over the key path and ciphertext); `ColumnEncryption` asks its `KeyStoreProvider`s to
decrypt them and caches the result by encrypted key (servers number their keys alike). Keys and signatures go through picky, the ciphers it
does not expose through RustCrypto at picky's versions (`rsa` for OAEP, `aes`, `cbc`, `hmac`, `sha1`, `sha2`).
Clients turn encrypted columns into their plaintext type (`plaintext_columns`), decrypt rows (`decrypt_row`), and
before an `sp_executesql`, `sp_prepexec` or `sp_execute` call read `sp_describe_parameter_encryption` (`ParameterEncryption`) to encrypt the
parameters it names (`encrypt_parameters`). That answer stays with the request it describes: encrypted output
parameters carry no key in their crypto metadata, and `decrypt_return_value` takes it from there. Known-answer vectors from SqlClient cover every type.

## TDS packets and TLS records

SQL Server reads one TDS packet (with MARS, one SMP packet) per TLS record. A record that holds part of a packet, or
more than one, makes it reset the connection or misread the request; Android's `SslStream`, which cuts writes over
2,048 bytes, ran into it ([dotnet/runtime#95295]). This is SQL Server's behavior: [MS-TDS] does not mention it. So:

- Every writer (both clients, both MARS writers, the test server, the proxy) hands TLS one packet per write and flushes
  it before the next. The login runs with 4,096-byte packets (LOGIN7, SSPI and FEDAUTH messages included), as
  [MS-TDS] 2.2.3.1.3 requires until a size is negotiated.
- The packet size is limited when the session is encrypted (TDS 7.x full encryption, TDS 8.0, a transport the caller
  says is TLS). A record holds 16,384 bytes of plaintext; [Microsoft documents][packet size] 16,383 bytes as the largest
  packet size on encrypted connections, and 16,368 with MARS, whose 16-byte SMP header shares the record.
  `ironsql_pdu::packet::max_packet_size` gives the limit. Without encryption, or with login-only encryption (TLS is
  dropped after LOGIN7), it stays 32,767.
- The connector asks for no more than the limit in LOGIN7, once PRELOGIN settled encryption and MARS. It must not ask for
  more and send less: since TDS 7.3 every packet of a request but the last must have exactly the negotiated size
  ([MS-TDS] 2.2.3 and 2.2.3.1.3), and SQL Server does reset a connection that sends shorter ones. SQL Server 2022 grants
  16,384 when asked for 32,767, even with MARS, where such packets make it reset the connection; asked for 16,383 or
  16,368 it grants 16,192.
- A server that grants more than it was asked anyway gets packets of the limit, with a warning in the log. Longer
  requests may then fail, but whole packets of that size would be split across records, and requests of one packet are
  correct either way.
- TLS must not cut a write into smaller records. rustls does it with `max_fragment_size`, which the configurations built
  here leave unset. native-tls has no such setting: SChannel and OpenSSL write a record per call, up to 16,384 bytes.
  With TLS 1.0 and a CBC cipher, OpenSSL also sends an empty record before each one, so TLS 1.2 is the minimum. An
  `ironsql-async` `TlsConnector` of the caller, or whatever runs TLS under `transport_is_tls`, has to keep to one record
  per write itself: the client cannot tell.

`ironsql-server` checks each record it receives (`check_record`), so tests that break the rule fail as they would against
SQL Server.

[dotnet/runtime#95295]: https://github.com/dotnet/runtime/issues/95295
[packet size]: https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-the-network-packet-size-server-configuration-option

## ironsql-tokio

- `PacketIo` frames messages. Each TDS packet is written separately, as one TLS record (see
  [TDS packets and TLS records](#tds-packets-and-tls-records)). Packet reads are resumable, which makes token reads
  cancel safe (needed for command timeouts).
- `Client` reads responses incrementally: tokens are decoded from a buffer that grows packet by packet (at
  least doubling before a retry), so large rows and result sets stream without quadratic re-decoding.
- A response that is not read to its end is drained before the next request; with a command timeout, a drain
  that takes longer is cancelled. Cancellation sends an ATTENTION packet and reads until the DONE token with
  the `ATTN` flag; past `set_cancel_timeout` (5 s by default) the connection is closed ([MS-TDS] 3.2.2). Every
  request is encoded after that drain (`prepare_request`): the rest of a response may change the transaction
  descriptor, and the handle of a `sp_prepexec` follows its rows.
- `ENVCHANGE` tokens keep the transaction descriptor (sent in `ALL_HEADERS`), database and packet size current.
- Connection resiliency (`ConnectRetryCount`, default 1, as in SqlClient): before each request, an idle
  connection is polled once without waiting. If the server closed it, the driver logs in again with the
  session's recovery data (retrying after `ConnectRetryInterval`) and sends the request on the new connection.
  The request was never sent, so it cannot run twice. There is no recovery inside a transaction, when the
  server marked the state unrecoverable, on MARS, with a token callback, or after an error the caller saw (I/O
  error, class 20+ error): the end of that response, which may change the session, could be missing.
  Prepared statements are prepared again on the new connection.
- `MultiSubnetFailover`: every address of the host is tried at once and the first TCP connection wins;
  otherwise they are tried in turn.
- `QueryStream`, `Row` with `FromSql`, `ToSql` parameters, `BulkInsert` with `BulkOptions`, SQL Browser lookup.
- Prepared statements: `Client::prepare` only assigns an id. The first run on a connection is a `sp_prepexec`
  whose `@handle` output parameter is captured from the RETURNVALUE token (and hidden from the caller); later
  runs are `sp_execute` with that handle. Changed parameter types prepare again; a connection reset forgets
  the handles, which the server releases.
- MARS: after the login, the transport (TLS or not) moves under `mars::Mux`. A reader task dispatches received
  SMP packets to per-session queues; sessions queue their packets to a writer task, which flushes the transport
  after each one, so that each SMP packet is one TLS record. Each session is an `SmpStream` (`AsyncRead`/`AsyncWrite`) under its own `PacketIo`, so
  each `Client` session keeps the ordinary TDS framing; a full send window parks the writer until an ACK or DATA
  widens it. Sessions share the transaction descriptor. The connection lives while any session or handle does.
- SPNs: for SSPI logins without an explicit SPN, the driver resolves the canonical host name
  (`getaddrinfo` with `AI_CANONNAME`) and hands it to the connector, which stays free of I/O. For a named
  instance the connector tries `MSSQLSvc/<host>:<port>`, then `MSSQLSvc/<host>:<instance>` if the KDC does not
  know the first; Kerberos fails locally in that case, so no round trip to the server is lost.
- Pool: a semaphore limits the connections handed out; idle connections are kept in a LIFO stack, and the count
  of open connections is reserved under the same lock, so it never exceeds `max_size`. A returned connection gets
  `RESETCONNECTION` on its next request (which also forgets its transaction descriptor and prepared handles). On
  checkout, an idle connection is polled once without waiting: data or end of stream means the server closed it.
  A response left unread is cancelled with an attention. `Client` marks itself broken on I/O, framing or
  decoding errors, and when a request is abandoned halfway through its write (the future dropped), so the pool
  drops it.

- Streams: the transport boxes any `AsyncRead + AsyncWrite + Send` stream, so `Client::connect_over` and
  `RawConnection::connect_over` log in over a stream the caller opened (no routing, no reconnection).
  `RawConnection` carries whole messages (cancel-safe reads) for proxies that relay a client's requests.

## ironsql-proxy

- `relay_streams`: one task reads both streams with `select!` (cancel-safe reads), feeds the `Relay` and writes its
  outputs; once the traffic is opaque, `copy_bidirectional` takes over.
- `terminate`: the client side runs `ServerAcceptor` (TLS with the proxy's certificate, PRELOGIN-wrapped, strict or
  login-only); at the login decision the proxy asks its `Authenticator`, logs in upstream with a `RawConnection`
  (the configured credentials, with the client's database, language, application name, read-only intent and packet
  size), gives the client that session's database, language and collation, then relays messages:
  requests through the filter, responses
  packet by packet (or buffered for the filter). Each side has its own packet size, as its own encryption allows: the
  client's request is passed upstream, and messages are split again on the way.
  The upstream login asks for the features the client asked for, and the client gets the server's acknowledgements.
- Until its login completes, a client has `TerminateConfig::login_timeout` (two minutes by default) in all, not counting
  the login to the server; if it leaves during that one, the login is abandoned.
- A client whose login the server refuses is told so and no more, as the server's errors name the injected account; only
  that a database cannot be opened (4060, 4063, 4064) is passed on. The log has the server's error.
- A session reset (`RESETCONNECTION`) on a request the filter withholds goes with the next one sent (`PendingReset`).

## ironsql-async

- The same connector, driven over any `futures` `AsyncRead + AsyncWrite` (not `Send`: browser streams are not).
  Nothing is spawned and there are no timers, so it runs on any executor, `wasm-bindgen-futures` included.
- `ClientConnector::step_async` runs the SSPI exchange with an `AsyncNetworkClient` for sspi-rs's network requests
  (`step` is `step_async` over the blocking client, polled once: its futures are ready at once).
- TLS goes through a `TlsConnector` trait: `RustlsConnector` (feature `rustls`) runs rustls over `futures-rustls` on
  the caller's `CryptoProvider`, TLS 1.2 only inside PRELOGIN packets (`PreloginFramed`). With
  `ConnectOptions::transport_is_tls` (a gateway's `/jet/fwd/tls`), strict mode sends TDS on the stream directly.
- Rows and parameters (`Row`, `FromSql`, `ToSql`, `sp_executesql`) live in ironsql-pdu, shared with ironsql-tokio.
- MARS without tasks: `mars::Mux` keeps the transport, the sessions' receive queues and the bytes queued to send
  in an `Rc<RefCell<..>>`. Polling any session writes what is queued, reads what has arrived and dispatches it,
  waking the sessions it concerns; the transport's waker is the last poller's. A session that gets its bytes,
  or ends, wakes the others so that one of them keeps watching the transport. Packets go out one per write,
  each flushed before the next (one per TLS record). Writers wait on the send window and on 128 KiB queued. A
  session's FIN goes out with the next bytes any session moves; the last session to close closes the transport.
- Pooling without a runtime: `Pool` is `Rc`-based. Its semaphore is a queue of waiters in the pool's state: a
  freed slot goes to the first waiter (woken), a waiter that gives up leaves the queue, one granted after giving
  up passes the slot on. Expiry reads an optional caller clock (`Fn() -> Duration`). `PacketIo` marks the
  connection broken on I/O or framing errors and on a write abandoned half-way; an idle connection is checked
  with one `poll_read` on a no-op waker (pending means alive; not done for MARS sessions).
- Session recovery without a runtime: the async client keeps the `SessionRecovery` state like the Tokio client,
  but does not reconnect by itself, since it cannot open a stream or wait between attempts. `check_alive` tells
  a connection closed while idle (recoverable) from one that failed in use (not: the end of its last response may
  be missing), and `recover` runs the recovery login on a stream the caller opened.

## ironsql-web

- `SqlSession.connect(url, connectionString, options)` opens a gloo-net WebSocket and logs in with
  ironsql-async: rustls on `rustls-rustcrypto` (pure Rust; never `ring`, and `aws-lc-rs` does not build for
  `wasm32-unknown-unknown`), to which `key_exchange.rs` adds `X25519MLKEM768` on the `ml-kem` crate, Kerberos through `FetchNetworkClient` (a KDC proxy, with `fetch`).
- The WebSocket is wrapped so that it is never dropped before its close event (gloo-net throws otherwise): dropping
  it closes it and reads it to its end in a `spawn_local` task.
- getrandom's `wasm_js` backends (0.3 and 0.4) and pki-types' `web` time are enabled here, as `ironrdp-web` does.

## ironsql-server

A minimal server, to test clients without SQL Server. It does not run SQL: a `Handler` answers.

- `ServerAcceptor` is the server side of the connection sequence, sans I/O like `Connector`: `step` returns
  what to do next (receive, send, TLS handshake, drop TLS after a login-only exchange, ask the handler to
  authenticate, close), `decide` takes the handler's login decision (accept, reject, route, SSPI round).
- Always Encrypted: the acceptor acknowledges COLUMNENCRYPTION (version 1), `ResponseWriter` then writes a CEK
  table in every COLMETADATA, and `Reply::EncryptedRows` sends encrypted columns; encrypted parameters arrive
  as `ParamValue::Encrypted`. The handler holds the keys, as a test needs.
- `ResponseWriter` turns `Reply` values into tokens. It sets the DONE flags clients rely on: `MORE` on every
  DONE but the last, `ERROR` after an error, DONEINPROC inside RPCs closed by a DONEPROC, `ATTN` for an
  attention acknowledgment. The last DONE stays buffered so that its `MORE` flag can be cleared.
- `Server` (Tokio) peeks the first byte of a connection to tell TDS 8.0 (TLS ClientHello, 0x16) from PRELOGIN.
  After login a reader task feeds requests to the connection task, which runs the handler in a `select!`
  against the next message, so an attention cancels a running handler or a `Reply::Delay`. The server keeps
  the session state that makes requests valid or not: transaction descriptors (error 3989), transaction
  manager requests, `RESETCONNECTION`, and prepared statement handles behind `sp_prepexec`/`sp_execute`.
  With session recovery, state changes are reported in a SESSIONSTATE token placed right before the final DONE,
  as [MS-TDS] 2.2.7.21 requires, and a recovery login restores the session the client sends.
- TLS: `ironsql-tls`'s `server` feature (rustls only) accepts TLS 1.2 inside PRELOGIN, or TLS 1.3/1.2 with
  ALPN `tds/8.0` for strict encryption, and can drop TLS after a login-only handshake.

## Fuzzing

`ironsql-fuzzing` holds the oracles (decoders, token streams, typed values, re-encoding stability, the
connection state machine). The `fuzz/` cargo-fuzz targets call them; so does a stable smoke test that
mutates the corpus in `fuzz/corpus`, recorded from SQL Server by the testsuite's `record_corpus` test.

[IronRDP]: https://github.com/Devolutions/IronRDP
[picky]: https://github.com/Devolutions/picky-rs
[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
