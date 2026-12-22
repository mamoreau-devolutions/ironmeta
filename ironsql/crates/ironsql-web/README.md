# ironsql-web

SQL Server in the browser: WebAssembly bindings (`wasm-bindgen`) of [`ironsql-async`](../ironsql-async) over a
WebSocket to [Devolutions Gateway](https://github.com/Devolutions/devolutions-gateway).

```js
import init, { SqlSession, SqlOptions } from "./pkg/ironsql_web.js";
await init();
const session = await SqlSession.connect(
  "wss://gateway.example.com/jet/fwd/tcp/{session}?token=...",
  "Server=sql.example.com,1433;User Id=app;Password=...;Encrypt=true",
  new SqlOptions().caCertificate(pem),
);
const { resultSets } = await session.query("SELECT name FROM sys.databases WHERE database_id > @P1", [4]);

// Large results, read as they arrive; a page's timeout cancels the request.
const stream = await session.queryStream("SELECT * FROM big_table");
for (let row; (row = await stream.nextRow()) !== null; ) {
  render(row);
}
await stream.cancel(); // when the user stops it: the server stops, and the session is ready again
await session.close();
```

A server that routes the login elsewhere (Azure SQL redirection, read-only routing) makes `connect` reject with an
error whose `routing` is `{ host, port, database }`: the page opens a gateway session to that server and connects
again with `Server=host,port` (and `Database`).

`session.prepare(sql)` returns a statement that `session.queryPrepared(statement, params)` prepares on its first run
and then runs by handle; `session.unprepare(statement)` releases it. `saveTransaction(name)` and `rollbackTo(name)`
set and roll back to savepoints.

With `MultipleActiveResultSets=true`, `session.openSession()` returns another `SqlSession` on the same WebSocket
(MARS): its calls run while this session's are pending, in the same transaction (`session.mars` says whether the
server agreed). The WebSocket closes with the last session.

`session.bulkInsert(table, rows, options)` inserts an array of rows with a bulk load (`options`: `columns`,
`keepIdentity`, `keepNulls`, `tableLock`, `checkConstraints`, `fireTriggers`).

`stream.next()` returns every part of the response (`metadata`, `row`, `done`, `message`, `returnStatus`, `output`)
and `null` at its end; a server error rejects after what came before it. One call at a time per session: a call
made while another is pending rejects as busy. A call on the session while a stream is open reads the rest of the
stream's response first, and the stream ends. `stream.cancel()` also works while a `next()` is pending (a
`WAITFOR`, a long query before its first row): that `next()` resolves to `null`, and `cancel()` once the server has
confirmed. SQL Server may hold rows in its output buffer while a statement runs, so cancel on a timer, not on the
first row.

## Session recovery

When the server closes an idle connection (a restart, a failover, a killed session, an idle timeout on the way), the
next call opens a new WebSocket and restores the session first ([MS-TDS] 2.2.6.4: database, language, SET options),
up to `ConnectRetryCount` times (1 by default, 0 turns it off); `session.reconnections` counts it, and
`session.connected` tells whether the connection still works. Gateway
association tokens may be single-use: give `new SqlOptions().reconnectUrl(() => fetchNewUrl())`, a function that
returns a URL with a fresh token (or a promise of one); without it, the first URL is opened again. A call that fails
once sent is not repeated, and a session with an open transaction or on MARS is not recovered.

Devolutions Gateway accepts a `/jet/fwd` association token a second time only when it carries a `jet_reuse` claim
(a window in seconds), from the same client IP, for a session that was not killed, and at most 10 times in the
window. Give `reconnectUrl` unless the token has `jet_reuse`: reopening the first URL is otherwise refused. (The
stand-in, like the gateway's test configuration with `disable_token_validation`, does not check tokens, so its tests
do not cover this.)

## Routes

| Route | Encryption | Who runs TLS |
| --- | --- | --- |
| `/jet/fwd/tcp/{id}` | `Encrypt=NotSupported`, `false` (login only), `true` (TDS 7.x) | the page, inside PRELOGIN packets, TLS 1.2 |
| `/jet/fwd/tcp/{id}` | `Encrypt=Strict` (TDS 8.0) | the page, TLS 1.3 or 1.2 with ALPN `tds/8.0` |
| `/jet/fwd/tls/{id}` | `Encrypt=Strict` (TDS 8.0) only | the gateway, which checks the server certificate |

With credential injection on `/jet/fwd/tcp`, the gateway terminates the login and answers that it does not support
encryption (the WebSocket already protects the login): use `Encrypt=NotSupported` or `false` there, and TDS 8.0
strict on `/jet/fwd/tls`.

TLS in the page runs on rustls with the pure-Rust [`rustls-rustcrypto`](https://crates.io/crates/rustls-rustcrypto)
provider (never `ring`; `aws-lc-rs` does not build for `wasm32-unknown-unknown`). A page has no store of root
certificates: give the server's CA with `SqlOptions.caCertificate` or its thumbprint with `Server Certificate SHA256`, or set
`TrustServerCertificate=true` (insecure, and ignored with `Encrypt=Strict`).
With `Encrypt=Strict` the page prefers the post-quantum key exchange `X25519MLKEM768`, added to that provider here (on
the `ml-kem` crate), and falls back to X25519 in the same round trip; TDS 7.x is TLS 1.2, which has none. Over
`/jet/fwd/tls` it is up to the gateway.
`rustls-rustcrypto` is a pre-release that has not been audited; `/jet/fwd/tls` leaves TLS to the gateway.

## Authentication

- SQL Server logins, and Microsoft Entra ID access tokens (`Access Token=...`) acquired by the page. Tokens are sent with
  full encryption only: `Encrypt=false` is raised to `true`, and `Encrypt=NotSupported` is refused.
- Microsoft Entra ID as SqlClient (`Authentication=ActiveDirectoryInteractive`, `ActiveDirectoryPassword`, ...):
  the login carries SqlClient's FEDAUTH workflow for the method, and `SqlOptions.tokenProvider(fn)` acquires the token
  once the server named its authority and resource: `fn({ method, authority, resource, scope, userId, server,
  database })` returns the token or a promise of it, such as MSAL.js's `acquireTokenSilent({ scopes: [scope] })`.
  It is called again for session recovery. Not tested against Entra ID or Azure SQL.
- Windows authentication (`Authentication=Ntlm`, `Kerberos` or `Negotiate` with `User Id=DOMAIN\user;Password=...`):
  NTLM, or Kerberos with the KDC reached only through a KDC proxy
  (`KDC Proxy=https://gateway/jet/KdcProxy/{token}`, MS-KKDCP), posted with `fetch`. The browser checks the proxy's
  certificate with its own trust store.

Values come back as `null`, booleans, numbers, `BigInt`s (bigint), strings (decimal, money, dates, GUIDs, XML) or
`Uint8Array`s (binary). Nothing is spawned except the task that reads a closing WebSocket to its close event.

## Tests

`tests/node.rs` runs the WebAssembly build in Node.js 22 (its `WebSocket` and `fetch` are the browser's; a shim
supplies the missing `CloseEvent`) through ironsql-async's stand-in for the gateway's `/jet/fwd` routes:

```sh
cargo run -p ironsql-async --example sql_gateway_standin     # prints IRONSQL_WEB_TEST_TCP=..., _TLS=... and _CERTIFICATE_SHA256=...
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ironsql-web --target wasm32-unknown-unknown
```

Against a real server, start the stand-in with `-- sql.example.com:1433` (it prints `IRONSQL_WEB_TEST_LIVE_TCP`) and
set `IRONSQL_WEB_TEST_SERVER` (the server's DNS name), `IRONSQL_WEB_TEST_USER` (`DOMAIN\user`),
`IRONSQL_WEB_TEST_PASSWORD` and `IRONSQL_WEB_TEST_KDC_PROXY` (the test logs in over both `/jet/fwd/tcp` and
`/jet/fwd/tls`, with the Kerberos package, Negotiate and NTLM) (Node.js trusts the proxy's CA through
`NODE_EXTRA_CA_CERTS`). Without the variables the tests return at once.
