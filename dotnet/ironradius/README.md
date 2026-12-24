# Devolutions.IronRadius

RADIUS in managed C#: a client, a listener for servers, a proxy, and a test server. It is the peer of the Rust
[`ironradius`](../../ironradius), whose [README](../../ironradius/README.md) says what is covered, and whose
[ARCHITECTURE](../../ironradius/ARCHITECTURE.md) says why.

| Project | Rust | |
| --- | --- | --- |
| `Devolutions.IronRadius.Pdu` | `ironradius-core` | packets, authenticators, PAP, CHAP, MS-CHAPv2, challenges; no I/O |
| `Devolutions.IronRadius` | `ironradius-tokio` | `RadiusClient`, `RadiusListener`; UDP, TCP and TLS |
| `Devolutions.IronRadius.Proxy` | `ironradius-tokio` (`Proxy`) | `RadiusProxy`, `RadiusPolicy` |
| `Devolutions.IronRadius.Server` | `ironradius-server` | `TestServer`, in memory |
| `Devolutions.IronRadius.Cli` | `ironradius-cli` | `ironradius`: the same commands |

```csharp
await using var client = new RadiusClient(new RadiusClientOptions
{
    Servers = [RadiusServer.OverUdp("radius.example.com", secret)],
});
var outcome = await client.AuthenticateAsync("alice", RadiusCredential.MsChap2(password));
while (outcome is RadiusOutcome.Challenged challenge)
{
    var code = Ask(challenge.Response.ReplyMessage);
    outcome = await client.AnswerAsync(challenge, RadiusCredential.Password(code));
}

var isIn = outcome is RadiusOutcome.Accepted;
```

`Message-Authenticator` is always sent, and required in answers (CVE-2024-3596). For an old server without it, set
`RadiusServer.MessageAuthenticator` to `Optional`, and read there what that gives up.

## Differences from Rust

- What happens to packets goes to the `Log` callbacks, instead of `tracing`, and to the standard error with `--verbose`.
- Connections over TCP and TLS come from an `IStreamConnector`, so that they can go through a tunnel. UDP does not use it.
- Certificates are `X509Certificate2`. On Windows, a private key cannot be only in memory: see
  [Certificates](../README.md#certificates-of-tls-servers-on-windows).
- The listener resumes no TLS sessions: Windows would mix up those of two ports in one process.
- An exception of a handler is no answer, and is logged.
- MD4, which .NET lacks and MS-CHAPv2 needs, is the source file of `Devolutions.IronSspi.Core`, linked. DES is that of .NET,
  which refuses its weak keys: triple DES does the work for these.

## Tests

`dotnet test ironradius/Devolutions.IronRadius.slnx --artifacts-path ../target/dotnet/ironradius`, from `dotnet/`. With
`IRONRADIUS_TEST_RUST_CLI` set to the Rust program (`cargo build -p ironradius-cli`), the client, the proxy and the server of
both languages also run against each other.
