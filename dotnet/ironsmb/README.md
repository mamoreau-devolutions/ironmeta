# ironsmb for .NET

The C# implementation of [ironsmb](../../ironsmb/README.md): SMB 2.0.2 to 3.1.1 ([MS-SMB2]). It follows the Rust crates layer
by layer; see [the porting rules](../PORTING.md) and the Rust [architecture](../../ironsmb/ARCHITECTURE.md), which describes
both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSmb.Pdu` | `ironsmb-core`, `ironsmb-pdu` | done: messages, information classes, DFS, share listing over RPC, compression |
| `Devolutions.IronSmb.Crypto` | `ironsmb-crypto` | done: key derivation, signing, encryption |
| `Devolutions.IronSmb.Connector` | `ironsmb-connector` | done: negotiation, session setup, message protection, options, paths |
| `Devolutions.IronSmb` | `ironsmb-async`, `ironsmb-tokio`, `ironsmb` | the client, with the DFS resolver; not QUIC |
| `Devolutions.IronSmb.Server` | `ironsmb-server` | done: the test server |
| `Devolutions.IronSmb.Tests` | the tests of every crate | follows |

Not started: the proxy, the command-line tool, QUIC.

```csharp
await using var client = await SmbClient.ConnectAsync("fs1.example.com", new SmbClientOptions());
var session = await client.AuthenticateAsync(new SmbCredential(@"EXAMPLE\alice", password));
var tree = await session.ConnectTreeAsync("data");
await foreach (var entry in tree.ListAsync("reports"))
{
    Console.WriteLine(entry.FileName);
}

await using var stream = await tree.OpenStreamAsync("reports/2026.txt", FileMode.Open, FileAccess.Read);
```

`SmbClient.ConnectAsync` also takes any connected `Stream`. A named pipe is a file of the share `IPC$` opened with
`SmbOpenOptions.Pipe`: `SmbFile.TransceiveAsync` writes a message and reads the answer in one request, and
`SmbFile.AsStream` gives a stream.

## Test server

`SmbServer` shares local directories and named pipes, with signing, encryption, compression, leases, durable handles,
multichannel and DFS. It is for tests: see its remarks.

```csharp
using var server = new SmbServer(new SmbServerOptions
{
    SecurityContextFactory = SspiSecurityContextFactory.Instance,
    Accounts = [new NetworkCredential("alice", password)],
    Shares = [new SmbShare("data", directory)],
});
await server.ListenAsync(listener, cancellationToken);
```

`SmbServer.ServeAsync` serves one connection over any `Stream`. A named pipe is an `IPipeHandler`, which `AsyncPipe.Create`
makes from an asynchronous method.

## Tests

```sh
dotnet test ironsmb/Devolutions.IronSmb.slnx --artifacts-path ../target/dotnet/ironsmb
```

Some tests need more, and are skipped without it:

- Against the Rust server: build it with `cargo build -p ironsmb-server --example test_server` and set
  `IRONSMB_TEST_RUST_SERVER` to the program (`target/debug/examples/test_server`). The tests start and stop it.
- The Rust client against the C# server: `cargo build -p ironsmb-cli`, and `IRONSMB_TEST_RUST_CLIENT` names the program
  (`target/debug/ironsmb`).
- Against a live server: `IRONSMB_TEST_SERVER`, `IRONSMB_TEST_SHARE`, `IRONSMB_TEST_USER` and `IRONSMB_TEST_PASSWORD`, as for
  the Rust tests.

## Cryptography

AES-CCM, AES-GCM, HMAC-SHA256 and SHA-512 are .NET's. AES-GMAC is `AesGcm` without a plaintext. AES-CMAC and the SP 800-108
key derivation, which .NET does not have in this form, are written over its AES and HMAC and checked with published vectors.

## Differences from Rust

- Strings keep unpaired surrogates, which Windows allows in file names, in both directions. Rust replaces them with U+FFFD.
- Messages are records, but their buffers and lists are compared by reference.
- Decoded buffers are slices of the received message, not copies.
- A time that .NET cannot represent (after the year 9999) reads as "no date".
- `SecurityPackage.Ntlm` sends NTLM without SPNEGO, which Windows and Samba accept and the Rust test server refuses. In Rust,
  NTLM is SPNEGO that offers only NTLM. The default, `Negotiate`, is the same in both.
- There is no login as the current Windows user, no workstation name, and no certificate authority for the KDC proxy among the
  options. `SmbClientOptions.SecurityContextFactory` takes any other source of `ISecurityContext`.
- A connection attempt times out after 30 seconds unless told otherwise.
- Files are opened with a record, `SmbOpenOptions`, made from a `FileMode` and a `FileAccess`, not with a builder.
- `DfsResolver` reaches the servers that referrals name through `SmbClientOptions.Connector`, which takes the place of Rust's
  address resolver.
- The test server handles one request at a time over all its connections, and has no log: `SmbServerOptions.OnConnectionFailed`
  hears why a connection ended.
