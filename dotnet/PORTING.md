# Porting rules

The Rust and C# implementations are peers. A behavior change in one is made in the other, or listed under "Differences"
in `dotnet/<project>/README.md`.

## Projects

Each Rust crate has a C# counterpart with the matching name, so reviewers can go from one to the other:

| Rust | C# |
| --- | --- |
| `<project>-core`, `<project>-pdu` | `Devolutions.<Project>.Pdu` (with `Devolutions.IronMeta.Core` for the cursors) |
| `<project>-crypto` | `Devolutions.<Project>.Crypto` |
| `<project>-connector` | `Devolutions.<Project>.Connector` |
| `<project>-tls`, `-async`, `-tokio` and the meta crate | `Devolutions.<Project>`, the client applications use |
| `<project>-server` | `Devolutions.<Project>.Server` |
| `<project>-proxy` | `Devolutions.<Project>.Proxy` |
| `<project>-cli` | `Devolutions.<Project>.Cli` (`net10.0`, not packed) |
| `<project>-testsuite`, `-fuzzing` and the tests of every crate | `Devolutions.<Project>.Tests` (xUnit) |
| the MS-RPC interface crates | `Devolutions.IronMsrpc.Interfaces`, one folder and namespace each |
| other library crates (`ironssh-sftp`, `ironwmi-wmio`, `ironwmi-wsman`, ...) | `Devolutions.<Project>.<Name>` |
| `<project>-web` | none: the client accepts any `Stream`, so a WebSocket to Devolutions Gateway works the same way |

`<Project>` is `IronSql`, `IronSmb`, `IronLdap`, `IronMsrpc`, `IronSsh`, `IronWmi` or `IronPosh`. A project may reference
another one only as in Rust: `IronMsrpc` uses `IronSmb` for named pipes, and `IronWmi` uses `IronMsrpc`. There is one
exception: `IronPosh` uses `Devolutions.IronWmi.WsMan`, `Devolutions.IronWmi.WinRm` and, for its test server and proxy,
`Devolutions.IronWmi.WinRm.Server`, so that WinRM is written once; these three packages stay free of WMI types. Name each
file and class after its Rust module (`login7.rs` becomes `Login7.cs`).

## Design

- **Layers as in Rust.** PDUs and connection sequences do no I/O; the client drives them over a `Stream`.
- **`Devolutions.IronMeta.Core`** has the cursors (`WireReader`, `WireWriter`) and the authentication interface
  (`ISecurityContext`, its options and `ISecurityContextFactory`, in the namespace `Devolutions.IronMeta.Security`), and
  opens connections (`IStreamConnector`). It has no native code. Add there only what two projects need.
- **`Devolutions.IronMeta.Security`** implements that interface, and is the only place that calls `Devolutions.Sspi`, whose
  native files need special handling on some platforms. The PDU, connector, server and proxy projects reference `Core`
  only, and take an `ISecurityContext` or an `ISecurityContextFactory`. Only the client package (`Devolutions.<Project>`),
  the command-line tool and the tests reference `Security`.
- **Every platform.** The libraries run on Windows, macOS, Linux, iOS and Android, also with NativeAOT: assume no desktop
  system.
- **Hostile input never crashes.** Whatever a peer sends fails with `WireFormatException` (or a protocol exception derived
  from it): no `IndexOutOfRangeException`, no unbounded allocation from a length field, no unbounded recursion. Every fix
  of the Rust bug hunts applies here too: port its test.
- **Async first.** Public I/O methods are `...Async` with a `CancellationToken`, use `ConfigureAwait(false)`, and are never
  sync-over-async. Add synchronous methods only where a .NET contract needs them, such as `DbConnection`.
- **Connections** come from an `IStreamConnector` (`Devolutions.IronMeta.Core`), called again for each one: reconnections,
  referrals, dynamic ports. With the stream it may return a `Credential` and a `KdcUrl` for that connection, as Devolutions
  Gateway injects them. They win over the client's own options, also over the current user; what is null leaves the client's
  own. `ClientSecurityOptions.For(connection)` applies this for `ISecurityContext`; a protocol that sends a password itself
  (SQL logins, SSH, simple LDAP binds) does the same with `connection.Credential`. Never keep them for another connection,
  and treat the URL as a secret: it can have a token in it. A client that takes one `Stream` or `ConnectedStream` follows
  the same rule.
  `WebSocketConnector` opens a WebSocket per connection, for Devolutions Gateway.
- **The current Windows user** is an explicit option of each client (`ClientSecurityOptions.UseCurrentUser`), never what a
  missing credential or an empty user name means: those are errors. A client that authenticates again later (it
  reconnects, adds a channel, follows a referral) keeps its user with `CapturedUser`, as another thread may run as
  someone else.
- **Portable or Windows SSPI** is a choice at run time, as in Rust: `ClientSecurityOptions.Backend`, a `SecurityBackend`.
  `Portable` (`sspi-rs` as text) is the library of the factory, `System` (`system`) is that of Windows, also for an account
  with its password, or the GSSAPI of Linux and macOS, for the current user only, and `Auto` (`auto`, the default) is the
  system for the current user and portable for an account. Each
  client has this option next to its credential, and hands it on wherever it copies the security options. An
  `ISecurityContextFactory` asks `ResolveBackend()` first: what a library cannot do (the URL of a KDC for Windows,
  which takes only that of a KDC proxy, the current user for the portable one, an account with that of the system elsewhere) is an error, and never makes
  the other one take over. What a connector gives is for the portable one, except a KDC proxy for the current user:
  `For(connection)` sees to it.
- **.NET idioms at the edge.** Offer the shape callers expect (`DbConnection`, `Stream`, `IAsyncEnumerable`), and keep the
  Rust structure inside.
- **Trimming and AOT safe.** No reflection-based serialization, no `dynamic`, no `Reflection.Emit`.
- **Secrets** (passwords, keys, tokens) are never logged, never in exception messages or `ToString()`, and cleared with
  `CryptographicOperations.ZeroMemory` when their buffer is ours. Compare MACs with
  `CryptographicOperations.FixedTimeEquals`.
- **TLS** is `SslStream`. Certificates are checked by default; the options to accept others match Rust.

## Dependencies

The .NET base class library, `Devolutions.Sspi` (built from the `sspi-rs` submodule, see [README.md](README.md#commands)),
and the test packages of `common`. For cryptography that .NET lacks, use
`Devolutions.Crypto.Core` ([devolutions-crypto](https://github.com/Devolutions/devolutions-crypto)) first, then
`Devolutions.Picky` for keys and certificates. Both have native code: keep them, like `Devolutions.Sspi`, out of the
protocol and proxy projects, behind an interface. Anything else needs the user's approval first (BouncyCastle was refused).
Constructions the BCL lacks but that are only modes over its
primitives (AES-CMAC, AES-CTR) may be written here, with the published test vectors. Do not implement a new primitive, such
as an elliptic curve or a KEM.

## Tests

- Port the Rust tests with their vectors, including the malformed-input ones. A fixture shared by both stays in the Rust
  tree and is linked from the C# project, not copied.
- **Interoperability, both ways:** the C# client against the Rust server and the Rust client against the C# server. Tests
  that need a Rust binary or a live server are `[SkippableFact]`, and skip unless their environment variable is set.
- Encoders produce the same bytes as Rust wherever Rust is deterministic.
- Live tests use the same environment variables as the Rust ones.
