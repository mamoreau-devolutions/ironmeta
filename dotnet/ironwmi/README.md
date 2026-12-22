# ironwmi for .NET

The C# port of [ironwmi](../../ironwmi): WMI over WinRM (WS-Management) and, once the C# port of ironmsrpc has
NDR and DCOM, WMI over DCOM. It is a peer of the Rust code: [PORTING.md](../PORTING.md) has the rules.

| Rust | C# | State |
| --- | --- | --- |
| `ironwmi-wmio` | `Devolutions.IronWmi.Wmio` | done |
| `ironwmi-wsman` | `Devolutions.IronWmi.WsMan` | done |
| `ironwmi-winrm`, `ironwmi-tokio` (WinRM) | `Devolutions.IronWmi` | to do |
| `ironwmi-server` | `Devolutions.IronWmi.Server` | to do |
| `ironwmi-proxy` | `Devolutions.IronWmi.Proxy` | to do |
| `ironwmi-cli` | `Devolutions.IronWmi.Cli` | to do |
| `ironwmi-pdu`, `-connector` (DCOM) | `Devolutions.IronWmi.Pdu`, `.Connector` | waits for ironmsrpc's C# NDR and DCOM |
| `ironwmi-web` | none: the client takes any `Stream` | |

## Design

- **XML** is read with `XmlReader`, with DTDs forbidden, no resolver, and size and depth limits. It is written with
  escaped text that gives the same bytes as Rust. No `XmlSerializer`, `XDocument` or `XmlDocument`.
- **HTTP** is driven over a `Stream`, as in Rust, not through `HttpClient`. WinRM's message encryption seals each
  message with the security context of one authenticated connection, and Devolutions Gateway hands the client a stream.
  `HttpClient` controls neither which connection a request goes over nor the multipart body framing.

## Commands

From `dotnet/`:

```sh
dotnet build ironwmi/Devolutions.IronWmi.slnx --artifacts-path ../target/dotnet/ironwmi
dotnet test  ironwmi/Devolutions.IronWmi.slnx --artifacts-path ../target/dotnet/ironwmi
dotnet format ironwmi/Devolutions.IronWmi.slnx --verify-no-changes
```

## Differences from Rust

WMIO:

- The decoding budget is an object passed down by each public decoder, not a thread-local.
- `PropertyError` is an exception (`UnknownPropertyException`, `PropertyTypeException`). `CimValue.TryConform` gives back
  the original value on failure, where Rust returns a partly converted array.
- `ObjectPath.ToString()` returns the class name when a key value cannot be written in a path; Rust's `Display` fails.
- `Real32` and `Real64` values holding NaN are equal. Properties sort by UTF-16 code units, which differs from Rust only
  for unusual non-ASCII names.

WS-Management:

- A document with a DOCTYPE is refused; Rust ignores the DOCTYPE. `Xml.Parse` also refuses documents over 64 Mi
  characters, which only the HTTP layer bounds in Rust.
- `Encryption` refuses an `OriginalContent` length above `long.MaxValue`.
- `Devolutions.IronWmi.Wmio` and `Devolutions.IronWmi.WsMan` both have a class `Cim`: code that uses both namespaces needs
  an alias.

The envelopes and the encryption framing are tested against expected text derived from the Rust source, not yet against
the output of the Rust code; the interoperability tests of the client and server will do that.
