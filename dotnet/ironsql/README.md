# ironsql for .NET

The C# implementation of [ironsql](../../ironsql/README.md): TDS 7.x and 8.0, the protocol of SQL Server and Azure SQL
([MS-TDS], [MC-SMP]). It follows the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironsql/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSql.Pdu` | `ironsql-core`, `ironsql-pdu` | done: packets, SMP, logins, requests, tokens, values, Always Encrypted metadata |
| `Devolutions.IronSql.Connector` | `ironsql-connector` | done: configuration, login, MARS sessions, session recovery, bulk plans, Always Encrypted, relaying and statement policy; no I/O |
| `Devolutions.IronSql.Tests` | the tests of every crate | follows |

Not started: the client and its ADO.NET classes, the test server, the proxy, the command-line tool.

```sh
dotnet test ironsql/Devolutions.IronSql.slnx --artifacts-path ../target/dotnet/ironsql
```

The tests read the streams the Rust test suite recorded from SQL Server (`ironsql/fuzz/corpus`).

## Reading a stream of tokens

`TokenDecoder.Decode` throws `IncompleteDataException` when a token is not all there, and `WireFormatException` when it is
wrong. An exception for every packet of a large value would be slow, so a client first asks `TokenDecoder.RequiredLength`,
which walks the lengths of a row without decoding it and says how much data to wait for.

## Logging in

`ClientConnector` does no I/O and calls no security library: each `ConnectorStep` tells its driver what to do, and
`Authenticate` and `AcquireToken` are steps like the others. So the connector needs nothing but
`Devolutions.IronMeta.Core`, and any library, or a proxy, can authenticate.

## Differences from Rust

- What is too short inside a token of known length is malformed, not incomplete: more data would not help. Rust says
  "incomplete", and its client finds out at the end of the message.
- Strings keep unpaired surrogates, as SQL Server does, in both directions. Rust replaces them with U+FFFD.
- `SqlValue` is a struct; a `sql_variant` that holds NULL, or another variant, is that value.
- Messages are records, but values in arrays are compared by reference.
- The bytes a code page does not define become what Windows makes of them, as in SQL Server's drivers.
- Connection strings follow SqlClient more closely: an unknown keyword is an error, `Encrypt=Strict` ignores
  `TrustServerCertificate`, keywords that have no effect here (`Enlist`, `Type System Version`...) are accepted, and
  `np:`, `lpc:` and `\\host\pipe\name` name a pipe.
- On Windows, Always Encrypted finds master keys in the certificate store by itself (`MSSQL_CERTIFICATE_STORE`).
