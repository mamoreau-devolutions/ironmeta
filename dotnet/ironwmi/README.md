# ironwmi for .NET

The C# port of [ironwmi](../../ironwmi): WMI over WinRM (WS-Management) and over DCOM. It is a peer of the Rust code: [PORTING.md](../PORTING.md) has the rules.

| Rust | C# | State |
| --- | --- | --- |
| `ironwmi-wmio` | `Devolutions.IronWmi.Wmio` | done |
| `ironwmi-wsman` | `Devolutions.IronWmi.WsMan` (any resource), `.WsCim` (WMI) | done |
| `ironwmi-winrm`, `ironwmi-tokio` (WinRM) | `Devolutions.IronWmi.WinRm` (the transport), `Devolutions.IronWmi` | done, except CredSSP |
| `ironwmi-server` | `Devolutions.IronWmi.Server` | to do |
| `ironwmi-proxy` | `Devolutions.IronWmi.Proxy` | to do |
| `ironwmi-cli` | `Devolutions.IronWmi.Cli` | to do |
| `ironwmi-pdu`, `-connector` (DCOM) | `Devolutions.IronWmi.Pdu`, `.Connector` | to do |
| `ironwmi-web` | none: the client takes any `Stream` | |

## Design

- **XML** is read with `XmlReader`, with DTDs forbidden, no resolver, and size and depth limits. It is written with
  escaped text that gives the same bytes as Rust. No `XmlSerializer`, `XDocument` or `XmlDocument`.
- **HTTP** is driven over a `Stream`, as in Rust, not through `HttpClient`. WinRM's message encryption seals each
  message with the security context of one authenticated connection, and Devolutions Gateway hands the client a stream.
  `HttpClient` controls neither which connection a request goes over nor the multipart body framing.

- **The transport knows no WMI.** `Devolutions.IronWmi.WsMan` and `Devolutions.IronWmi.WinRm` carry any WS-Management
  message, so that PowerShell remoting can use them too: `WinRmTransport.SendAsync` takes an envelope and returns one.
  What is about WMI is in `Devolutions.IronWmi.WsCim` and above.

## Use

```csharp
await using var client = new WinRmClient(new WinRmOptions
{
    ServerName = "server.example.com",
    Credential = new NetworkCredential("user", password, "EXAMPLE"),
});
await foreach (var service in client.QueryTypedAsync("SELECT Name, State FROM Win32_Service"))
{
    Console.WriteLine($"{service.Get("Name")?.AsString()}: {service.Get("State")?.AsString()}");
}
```

`WinRmOptions` has the rest: HTTPS and its certificate callback, Kerberos and the KDC proxy, the current Windows user, the
`IStreamConnector` of a tunnel or of Devolutions Gateway, timeouts, and the number of connections.

## Commands

From `dotnet/`:

```sh
dotnet build ironwmi/Devolutions.IronWmi.slnx --artifacts-path ../target/dotnet/ironwmi
dotnet test  ironwmi/Devolutions.IronWmi.slnx --artifacts-path ../target/dotnet/ironwmi
dotnet format ironwmi/Devolutions.IronWmi.slnx --verify-no-changes
```

Some tests need more, and are skipped without it:

- Interoperability: `cargo build -p ironwmi-server --all-features --example wmi_test_server`, and
  `IRONWMI_TEST_RUST_SERVER` set to the program, `target/debug/examples/wmi_test_server`.
- Live: `IRONWMI_WINRM_SERVER` (the full name of a Windows host), `IRONWMI_WINRM_HTTPS_SERVER`, `IRONWMI_TEST_USER`
  (`DOMAIN\user`), `IRONWMI_TEST_PASSWORD`, `IRONWMI_TEST_KDC` (`tcp://dc.example.com:88`).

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

WinRM:

- One transport can have several connections and is safe for concurrent use; the Rust client has one connection and takes
  `&mut self`.
- Queries are `IAsyncEnumerable`. When the caller stops before the end, the client releases the enumeration.
- A request is sent again after a lost connection only when that connection had been idle, not when it is new.
- Basic authentication, which only the Rust server has. It needs HTTPS, or `AllowCleartextPassword`.
- An HTTP error without an envelope is a `WinRmException`; Rust tries to read its body as one.
