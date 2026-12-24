# ironsql

A Rust implementation of [MS-TDS], the Tabular Data Stream protocol spoken by Microsoft SQL Server and
Azure SQL, following the architecture of [IronRDP]: protocol encoding and the connection sequence are
sans-I/O, and the I/O layer is a thin driver on top.

## Features

- **Connection**: PRELOGIN, LOGIN7 with feature extensions (UTF-8, JSON, vector, data classification,
  session recovery, user agent), routing (Azure SQL gateway, Always On read-only routing, Enhanced Routing to
  another server and database), named instances through SQL
  Server Browser ([MC-SQLR]), which also lists the instances of a server or of the local networks, named pipes on Windows, ADO.NET-style connection strings
- **Encryption**: TDS 8.0 strict (TLS first, ALPN `tds/8.0`), full, login-only and none; certificate
  validation with the OS trust store or a given CA, `TrustServerCertificate` (which strict encryption ignores, as
  SqlClient does), `HostNameInCertificate`, or a
  pinned certificate (`Server Certificate SHA256=<thumbprint>`: only that certificate, from a server holding its
  key, as a gateway logging in for its client checks the target; `connection_info().server_certificate` gives it)
- **TLS backends**: [rustls] 0.23.48 or newer with the `aws-lc-rs` provider (default, no `ring`), or `native-tls`
  (SChannel on Windows, OpenSSL on Linux)
- **Post-quantum key exchange**: `X25519MLKEM768` is preferred by default with `Encrypt=Strict` (TDS 8.0), in the
  browser too, and a classical group is used with a server that does not have it. TDS 7.x is limited to TLS 1.2, which
  has no post-quantum key exchange. With `native-tls`, it depends on the system (see
  [ironsql-tls](crates/ironsql-tls))
- **Authentication**: SQL Server logins, Windows authentication (NTLM, Kerberos, Negotiate, with an optional
  TLS channel binding), Microsoft Entra ID access tokens and token callbacks (always with full encryption:
  `Encrypt=Optional` is raised to `Mandatory`). The security library is chosen
  for each connection: [sspi-rs] (portable, explicit credentials) or the system's (Windows SSPI, which can
  also log in as the current user), with `SSPI Library=sspi-rs|system|auto`. The system's finds
  the KDC by itself: a KDC URL is an error with it. The default SPN uses the server's
  canonical DNS name (`MSSQLSvc/<fqdn>:<port>`), like the Microsoft drivers; Kerberos falls back to
  `MSSQLSvc/<fqdn>:<instance>` for named instances. With sspi-rs, Kerberos reaches the KDC over TCP, UDP or a
  KDC proxy ([MS-KKDCP], `KDC Proxy=https://gateway.example.com/KdcProxy`, with an optional
  `KDC Proxy Certificate` for a private CA, and `KDC Proxy Exclude System Roots=true` to trust only that CA)
- **The current Windows user** is the one of the thread that starts a connection or asks a pool for one, impersonated or
  not; for a proxy, of the one that starts to serve a client. All the logins of that connection are theirs, whichever
  thread goes on with it: redirections, retries, and session recovery later. A pool only gives it to that user.
- **Connection resiliency**: a connection the server closed while idle (failover, network outage, idle
  timeout) is replaced before the next request, with its database, language and SET options restored through
  session recovery (`ConnectRetryCount`, `ConnectRetryInterval`), starting again from the server named in the
  connection string when it had routed the client; `MultiSubnetFailover` connects to every
  address of an availability group listener at once, and `Failover Partner` is tried when the server cannot be reached or
  is the mirror
- **A question about the certificate**: with `Config::certificate_validation`, the application answers for a certificate
  that does not pass validation, given its chain and what is wrong with it, while the connect timeout stops
  (`ironsql-tokio` with rustls)
- **Connection pooling**: `Pool` hands out connections (`Max Pool Size`, `Connection Lifetime`, idle timeout,
  optional checkout test), resets their session state between users and drops broken ones
- **MARS** (Multiple Active Result Sets, [MC-SMP]): with `MultipleActiveResultSets=true`,
  `Client::new_session` opens more sessions on the connection, each running its own requests concurrently
  (sharing the server process and the transaction), with SMP flow control
- **Queries**: SQL batches, parameterized queries (`sp_executesql`), prepared statements (`sp_prepexec`, then
  `sp_execute` by handle), multiple result sets, streaming rows,
  info/error messages, stored procedures with output parameters and return status, table-valued parameters
- **Always Encrypted** (`Column Encryption Setting=Enabled`): encrypted columns are decrypted as they are read,
  and the parameters of `query`/`execute` (and, with `ironsql-tokio`, of prepared statements) that target
  encrypted columns are encrypted after asking the server which ones (`sp_describe_parameter_encryption`, once per
  execution: the answer is not cached); deterministic and randomized encryption
  (AEAD_AES_256_CBC_HMAC_SHA256), checked byte for byte against Microsoft's SqlClient. Column encryption keys are
  decrypted by key store providers: `RsaKeyStoreProvider` holds RSA column master keys by key path (exported
  certificate store keys, for instance), and `KeyStoreProvider` plugs in others (Azure Key Vault, an HSM).
  Encrypted-column parameters need the exact column type: `Typed::sql(value, "nvarchar(11)")`. Bulk inserts encrypt
  the values of encrypted columns by themselves
- **Data types**: all fixed and variable types, `(n)varchar(max)`/`varbinary(max)` (PLP), `decimal`/`numeric`,
  `money`, `uniqueidentifier`, `date`, `time`, `datetime2`, `datetimeoffset`, legacy `datetime`, `xml`,
  `sql_variant`, UDTs (as bytes, and `geometry`, `geography` and `hierarchyid` as the text of their `ToString()`), `json` and `vector` (SQL Server 2025), collations and code pages
- **Transactions** (transaction manager requests, savepoints, T-SQL transaction tracking), **bulk insert**
  (column selection, identity values, `TABLOCK`, `KEEP_NULLS`, `CHECK_CONSTRAINTS`, `FIRE_TRIGGERS`, `ORDER`),
  **cancellation** (attention) and command timeouts, connection reset
- **Proxy building blocks**: a sans-I/O relay that frames TDS messages both ways and hands each one to a filter
  (inspect, forward, rewrite SQL text, RPC procedure names or login fields, deny, drop), following the encryption
  negotiation to tell what stays visible; and a terminating proxy that authenticates the client itself and logs in
  to the server with credentials of its own (credential injection). Both take the client's (and optionally the
  server's) stream from the caller, as a gateway does ([`ironsql-proxy`](crates/ironsql-proxy))
- **Any transport**: `Client::connect_over` logs in over a stream the caller opened (a gateway WebSocket, a tunnel)
- **Any runtime, and the browser**: [`ironsql-async`](crates/ironsql-async) is a client over `futures` I/O that
  spawns nothing, with TLS on a rustls crypto provider of the caller's choice and Kerberos through an asynchronous
  KDC client; [`ironsql-web`](crates/ironsql-web) builds it to WebAssembly over a Devolutions Gateway WebSocket
  (`/jet/fwd/tcp` for TDS 7.x with TLS inside PRELOGIN on pure-Rust cryptography, or TDS 8.0; `/jet/fwd/tls` for
  TDS 8.0 with the gateway running TLS), with Kerberos through a KDC proxy posted with `fetch`
- **Test server**: [`ironsql-server`](crates/ironsql-server) answers TDS clients with a handler instead of a
  database, so the client is tested without SQL Server, including faults (delays, dropped connections, routing)

## Crates

| Crate | Description |
|---|---|
| [`ironsql-core`](crates/ironsql-core) | Cursors and `Encode`/`Decode` traits |
| [`ironsql-pdu`](crates/ironsql-pdu) | TDS messages, tokens and data types |
| [`ironsql-connector`](crates/ironsql-connector) | Sans-I/O connection state machine, configuration, SSPI |
| [`ironsql-tls`](crates/ironsql-tls) | PRELOGIN-wrapped TLS (TDS 7.x) and strict TLS (TDS 8.0) for Tokio |
| [`ironsql-tokio`](crates/ironsql-tokio) | Asynchronous client |
| [`ironsql-async`](crates/ironsql-async) | Client over `futures` I/O: any runtime, any transport, WebAssembly |
| [`ironsql-web`](crates/ironsql-web) | WebAssembly bindings over a Devolutions Gateway WebSocket |
| [`ironsql`](crates/ironsql) | Meta crate re-exporting the above |
| [`ironsql-cli`](crates/ironsql-cli) | Command-line client |
| [`ironsql-proxy`](crates/ironsql-proxy) | Filtering relay and credential-injecting proxy (Tokio) |
| [`ironsql-server`](crates/ironsql-server) | Minimal TDS server (sans-I/O acceptor, Tokio server and a handler trait), for tests |
| [`ironsql-testsuite`](crates/ironsql-testsuite) | Self-tests against `ironsql-server`, integration tests against SQL Server |
| [`ironsql-fuzzing`](crates/ironsql-fuzzing) | Fuzzing oracles, run by the [`fuzz`](fuzz) targets and a stable smoke test |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design.

## Example

```rust,no_run
use ironsql::tokio::{Client, IsolationLevel};

# async fn example() -> ironsql::tokio::Result<()> {
let mut client = Client::connect_str(
    "Server=tcp:db.example.com,1433;Database=app;User Id=app;Password=...;Encrypt=Strict",
)
.await?;

// Parameters are @P1, @P2, ...
let rows = client
    .query("SELECT id, name FROM users WHERE created > @P1", &[&"2024-01-01"])
    .await?
    .into_first_result()
    .await?;
for row in &rows {
    let id: i32 = row.get("id")?;
    let name: Option<&str> = row.get("name")?;
    println!("{id}: {name:?}");
}

client.begin_transaction(IsolationLevel::ReadCommitted).await?;
client.execute("UPDATE users SET seen = 1 WHERE id = @P1", &[&42i32]).await?;
client.commit().await?;
# Ok(())
# }
```

With a pool (the connection goes back to the pool when `client` is dropped):

```rust,no_run
use ironsql::tokio::Pool;

# async fn example() -> ironsql::tokio::Result<()> {
let pool = Pool::from_connection_string("Server=db.example.com;Integrated Security=true;Max Pool Size=20")?;
let mut client = pool.get().await?;
let count: i32 = client
    .query("SELECT COUNT(*) FROM users", &[])
    .await?
    .into_row()
    .await?
    .map(|row| row.get(0))
    .transpose()?
    .unwrap_or(0);
# Ok(())
# }
```

Command line:

```sh
cargo run -p ironsql-cli -- "Server=tcp:localhost,1433;User Id=sa;Password=...;TrustServerCertificate=true" -q "SELECT @@VERSION"
```

## Testing

Unit tests and the self-tests, which run the client against the in-process `ironsql-server` (encryption
modes and certificate validation, logins, data types, packet sizes, cancellation, transactions, prepared
statements, bulk insert, pooling, routing, federated authentication, connection resiliency, Always Encrypted), run with
`cargo test --workspace`.
Integration tests run against SQL Server in Docker (from the `ironsql/` directory):

```sh
./testsuite/gen-cert.sh
docker compose -f testsuite/docker-compose.yml up -d --wait
IRONSQL_TEST_SERVER=localhost,14330 cargo test -p ironsql-testsuite
```

SQL Server 2022 Linux containers do not accept TDS 8.0 strict encryption; to test it, use the 2025 image
(`MSSQL_IMAGE=mcr.microsoft.com/mssql/server:2025-latest`) and set `IRONSQL_TEST_STRICT=1`. The same suite
runs against a domain-joined Windows SQL Server with NTLM, Kerberos or Negotiate (`IRONSQL_TEST_AUTH`).
See [the testsuite README](crates/ironsql-testsuite/README.md).

Decoders and the connection state machine are fuzzed: `cargo test -p ironsql-fuzzing` mutates a corpus of real
server responses on the stable toolchain, and [`fuzz/`](fuzz) has coverage-guided cargo-fuzz targets.

## Known limitations

- Always Encrypted: enclave computations (secure enclaves) are not supported, nor are the certificate store and
  Azure Key Vault reached directly (hand their RSA keys to `RsaKeyStoreProvider`, or implement
  `KeyStoreProvider`). Encrypted output parameters are decrypted when the call went through `encrypt_parameters`
  (which `query` does), since only `sp_describe_parameter_encryption` names their key.
- Extended Protection (SQL Server set to Allowed or Required): SQL Server's channel binding is `tls-unique` (the
  TLS 1.2 Finished message), which rustls does not expose; ironsql's `Channel Binding=true` sends
  `tls-server-end-point`, which SQL Server refuses, so over TDS 7.x Windows logins fail with Required (leave
  `Channel Binding` off). Over TDS 8.0 (`Encrypt=Strict`, TLS 1.3) SQL Server 2022 checks the service binding
  (SPN) instead: Kerberos and NTLM pass, sspi-rs NTLM included (it names the SPN in `MsvAvTargetName`, with the
  sspi-rs fix the workspace patches in), and so do both through a gateway that runs the TLS (`ironsql-async`
  with `transport_is_tls`). Use `Encrypt=Strict` where Extended Protection is required. Checked live against SQL
  Server 2022 set to Required: over TDS 8.0 every Windows login passes with and without the `tls-server-end-point`
  binding, so `Channel Binding` defaults to on with `Encrypt=Strict` (and off otherwise); over TDS 7.x every one is
  refused (18452).
- SQL Server 2022 RTM (16.0.1000) rejects RPC requests (parameterized queries, stored procedures) over TDS 8.0
  strict encryption with error 4002; Microsoft's ODBC Driver 18 fails the same way there. Batches work, and
  SQL Server 2025 accepts both.
- Logging in as the current user needs the system security library, which is Windows SSPI only: GSSAPI is not
  supported yet, so elsewhere sspi-rs with explicit credentials is used.
- On Windows, the last message of a server that ends a session (error 596 for a `KILL`) is often lost: the server resets
  the connection right after, Windows drops what was not read yet, and Tokio reads only once it is told that there is
  something. The error is then one of I/O (10054). The C# client has a read waiting, and gets the message.

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
[MC-SQLR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-sqlr/
[MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[rustls]: https://github.com/rustls/rustls
