# Devolutions.IronRdWeb

RemoteApp and desktop feeds (MS-TSWP) in managed C#: a client of RD Web Access, `.rdp` files, the rewriting of both for a
proxy, and a test server. It is the peer of the Rust [`ironrdweb`](../../ironrdweb), whose
[README](../../ironrdweb/README.md) says what is covered and what a server can do to a client, and whose
[ARCHITECTURE](../../ironrdweb/ARCHITECTURE.md) says why.

| Project | Rust | |
| --- | --- | --- |
| `Devolutions.IronRdWeb.Pdu` | `ironrdweb-core` | `Feed`, `RdpFile`, `FeedSession`, `FeedRewriter`, `RdpGatewayRewrite`; no I/O |
| `Devolutions.IronRdWeb` | `ironrdweb-core` (`Client`), `ironrdweb-tokio` | `FeedClient`, `FeedHttpClient` |
| `Devolutions.IronRdWeb.Server` | `ironrdweb-server` | `FeedTestServer`, in memory |
| `Devolutions.IronRdWeb.Cli` | `ironrdweb-cli` | `ironrdweb`: the same commands |

```csharp
using var http = new FeedHttpClient(new FeedHttpOptions { Credential = new("alice", password, "EXAMPLE") });
var client = new FeedClient(http, FeedDiscovery.FeedUrl("rds.example.com"));
var workspace = await client.GetFeedAsync();
foreach (var resource in workspace.Feed.Resources.Where(r => r.RdpFile is not null))
{
    var file = await client.GetRdpFileAsync(workspace, resource.RdpFile!);
    Console.WriteLine($"{resource.Name}: {file.Settings.Host}");
}
```

`FeedHttpClient` logs in with `Devolutions.IronMeta.Security`, as an account or as the current Windows user. For another HTTP
client, implement `IFeedHttp`: its remarks say what it must not do, such as following redirects.

A signature in a `.rdp` file is reported, and **not checked**.

## Differences from Rust

- `FeedHttpClient` is on the HTTP client of .NET, with one handler for each connection, since NTLM logs in a connection.
- Connections come from an `IStreamConnector`, so that they can go through Devolutions Gateway, with the credentials that it
  gives.
- Cookies and tokens are strings, which .NET cannot clear. No `ToString()` and no message has them.
- Feeds do not change: `FeedRewriter` makes a new one, where Rust changes the one it gets.
- A wrong value for a setting or a cookie of the caller is an `ArgumentException`.

## Tests

`dotnet test ironrdweb/Devolutions.IronRdWeb.slnx --artifacts-path ../target/dotnet/ironrdweb`, from `dotnet/`. With
`IRONRDWEB_TEST_RUST_CLI` set to the Rust program (`cargo build -p ironrdweb-cli`), the clients and the servers of both
languages also run against each other.
