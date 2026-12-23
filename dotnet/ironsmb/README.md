# ironsmb for .NET

The C# implementation of [ironsmb](../../ironsmb/README.md): SMB 2.0.2 to 3.1.1 ([MS-SMB2]). It follows the Rust crates layer
by layer; see [the porting rules](../PORTING.md) and the Rust [architecture](../../ironsmb/ARCHITECTURE.md), which describes
both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSmb.Pdu` | `ironsmb-core`, `ironsmb-pdu` | done: messages, information classes, DFS, share listing over RPC, compression |
| `Devolutions.IronSmb.Crypto` | `ironsmb-crypto` | done: key derivation, signing, encryption |
| `Devolutions.IronSmb.Connector` | `ironsmb-connector` | done: negotiation, session setup, message protection, options, paths |
| `Devolutions.IronSmb` | `ironsmb-async`, `ironsmb-tokio`, `ironsmb` | done: the client, with the DFS resolver and QUIC |
| `Devolutions.IronSmb.Server` | `ironsmb-server` | done: the test server |
| `Devolutions.IronSmb.Proxy` | `ironsmb-proxy` | done: the relay, the terminating proxy, the policy |
| `Devolutions.IronSmb.Cli` | `ironsmb-cli` | done: the `ironsmb` tool |
| `Devolutions.IronSmb.Tests` | the tests of every crate | |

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

Disposing of a client whose requests are not all answered lets the server have those that were written: it ends its sending
half, and waits for the server to close the connection, as long as something moves: five seconds at most without anything,
thirty in all (`Dispose` does that in the background).
Closing a socket at once would reset the connection, and lose them. The proxies and the test server end their connections in
the same way, unless they are cancelled; the relay does not wait for a server that answered every request, which it cannot
tell once the client sent anything encrypted. That needs a `NetworkStream`, a `TlsStream` or a stream of `SmbQuic`: any other
stream is closed at once, but for an `SslStream`, whose peer only gets the time to close the connection by itself.

`SmbCredential.CurrentUser` authenticates as the current Windows user (`new SmbCredential(capturedUser)` as one captured
earlier, which the caller disposes once the sessions are closed), and `SmbCredential.Anonymous` as nobody, on every platform.
A guest is a user name that the server makes one of (`SessionInfo.IsGuest` tells). Nothing signs or encrypts the session of
either: a client that requires that refuses them.

`SmbCredential.Backend` chooses the security library at run time: `Portable` (sspi-rs, with an account and its password),
`System` (the SSPI of Windows, for the current user or for an account with its password), or `Auto`, the default, which is
Windows for the current user and portable for an account. The session keeps the choice for its channels, reauthentications
and reconnections, a `DfsResolver` for the servers that it reaches, and a terminating proxy has that of the session it was
given. Windows finds the KDC itself, so `System` with a `KdcUrl` is an error, as is `Portable` with the current user. An
account or a KDC that a connector gives with its connection is for the portable library. See
[Portable or Windows SSPI](../README.md#portable-or-windows-sspi).

```csharp
var credential = new SmbCredential(@"EXAMPLE\alice", password) { Backend = SecurityBackend.System };
```

A request that the server does not answer fails with a `TimeoutException` after a minute (`SmbClientOptions.RequestTimeout`);
on a slow link, the time starts again as the server answers the requests ahead of it. Locks that wait, change notifications and
what is done with a named pipe have no timeout: cancel them.

### Shares of a server

```csharp
var options = new SmbClientOptions { Port = 4445 }; // 445 when not said.
await using var client = await SmbClient.ConnectAsync("server", options);
await using var session = await client.AuthenticateAsync(new SmbCredential("user", password));
var disks = (await session.ListSharesAsync()).Where(share => share.IsDisk && !share.IsSpecial);
```

An ordinary user may do this. A refusal is an `SmbStatusException` or an `SmbRpcException` whose `IsAccessDenied` is true; a wrong
password is an `SmbStatusException` whose `IsLogonFailure` is true.

### Access control lists

`SmbFile.GetSecurityAsync` and `SetSecurityAsync` read and replace the owner, the group and the lists of a file or directory.
Both work on the bytes of a self-relative security descriptor, which `RawSecurityDescriptor` understands on Windows. The
file has to be open with the rights for it:

```csharp
await using var file = await tree.OpenAsync("a.txt", new() { Access = AccessMask.ReadControl | AccessMask.WriteDac });
var descriptor = await file.GetSecurityAsync();
await file.SetSecurityAsync(SecurityInformation.Dacl, descriptor);
```

The test server keeps them, and does not enforce them.

### Transfers

The library moves files, not folders. What a file explorer adds is in `FileExplorerTests`, made of the public API only:
recursive copies and deletions with `ListAsync`, progress and streaming with `SmbFile.CopyFromAsync` and `CopyToAsync`, and
conflicts with `FileMode.CreateNew`, which fails with `STATUS_OBJECT_NAME_COLLISION` when the file is there.
`SmbTree.CopyFileAsync` copies within a share without the data leaving the server.

SMB over QUIC is a connector, on .NET 9 and later and where `SmbQuicConnector.IsSupported` (on Linux, MsQuic has to be
installed):

```csharp
var options = new SmbClientOptions { Connector = new SmbQuicConnector(), Port = SmbQuic.DefaultPort };
```

## Proxy

`SmbProxy` works on two streams that a gateway has already opened, and asks an `IRequestFilter` about each request.
`SmbPolicy` is one made of settings: shares, pipes, path prefixes, read-only, commands, control codes.

- `RelayAsync` forwards the connection as it is. The client authenticates to the server, so the filter cannot change or answer
  signed requests (refusing one ends the connection) and cannot read encrypted ones.
- `TerminateAsync` injects credentials: the client authenticates to the proxy with an account of the proxy
  (`InboundOptions.Accounts`), and each request is made again on an `SmbSession` that the proxy set up with the real ones. The
  filter sees everything in the clear. With `InboundOptions.KerberosKey`, clients may use Kerberos too: they must be one of
  those accounts, realm included.

```csharp
await using var server = await SmbClient.ConnectAsync("fs1.example.com");
await using var session = await server.AuthenticateAsync(new SmbCredential(@"EXAMPLE\alice", realPassword));
await SmbProxy.TerminateAsync(
    clientStream,
    session,
    new InboundOptions
    {
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        Accounts = [new NetworkCredential("session-1234", temporaryPassword)],
    },
    new SmbPolicy { Shares = ["data"], ReadOnly = true });
```

Over TLS, the streams of a client or a server, here and for `SmbClient.ConnectAsync`, are to be a `TlsStream` of
`Devolutions.IronMeta.Core`, which is made and used like an `SslStream`.

The other overload of `TerminateAsync` takes an `IPipeInterceptor`, asked at the client's first write on each named pipe. It
declines, and the pipe is relayed, or returns a `PipeService` that gets both ends: the client's as messages with backpressure
(`ClientPipe`), and the server's pipe that the client's CREATE opened, of which `SmbSession.Borrow` makes an `SmbFile`. That is
how a proxy ends an RPC association whose own authentication the server would refuse. The filter still sees every request. A
service ends with its client: it must obey its cancellation token.

```csharp
sealed class Interceptor(SmbSession session) : IPipeInterceptor
{
    public PipeService? Intercept(PipeOpen open, ReadOnlySpan<byte> first) => !HasAuthentication(first)
        ? null
        : async (client, server, cancellationToken) =>
        {
            await using var pipe = session.Borrow(server);
            await ServeAsync(client, pipe, cancellationToken);
        };
}
```

## Command-line tool

`dotnet run --project ironsmb/src/Devolutions.IronSmb.Cli -- --help` prints the commands, which are those of the Rust tool. The
current user is `--current-user`, and nobody `--anonymous`: an empty user name is an error. `--sspi` chooses the security
library: `auto` (the default), `sspi-rs` or `system`. There is no `--kdc-ca-only` or `--verbose`.

## Test server

`SmbServer` shares local directories and named pipes, with signing, encryption, compression, leases, durable handles,
multichannel and DFS. Clients use NTLM, and Kerberos when `SmbServerOptions.KerberosKey` is set. It is for tests: see its
remarks.

```csharp
using var server = new SmbServer(new SmbServerOptions
{
    SecurityContextFactory = SspiSecurityContextFactory.Instance,
    Accounts = [new NetworkCredential("alice", password)],
    Shares = [new SmbShare("data", directory)],
});
await server.ListenAsync(listener, cancellationToken);
```

`SmbServer.ServeAsync` serves one connection over any `Stream`; for TLS, a `TlsStream`:

```csharp
await using var tls = new TlsStream(connection.GetStream());
await tls.AuthenticateAsServerAsync(tlsOptions, cancellationToken);
await server.ServeAsync(tls, cancellationToken: cancellationToken);
```

A named pipe is an `IPipeHandler`, which `AsyncPipe.Create`
makes from an asynchronous method. For QUIC, `SmbServer.ListenQuicAsync` makes the listener.

## Tests

```sh
dotnet test ironsmb/Devolutions.IronSmb.slnx --artifacts-path ../target/dotnet/ironsmb
```

Some tests need more, and are skipped without it:

- Against the Rust server: build it with `cargo build -p ironsmb-server --example test_server` and set
  `IRONSMB_TEST_RUST_SERVER` to the program (`target/debug/examples/test_server`). The tests start and stop it. That over
  QUIC needs a server built with `--features quic`.
- The Rust client against the C# server: `cargo build -p ironsmb-cli`, and `IRONSMB_TEST_RUST_CLIENT` names the program
  (`target/debug/ironsmb`).
- Against a live server: `IRONSMB_TEST_SERVER`, `IRONSMB_TEST_SHARE`, `IRONSMB_TEST_USER` and `IRONSMB_TEST_PASSWORD`, as for
  the Rust tests. Those of the SSPI of Windows take a server of a domain, by its DNS name, and an account of the domain.
- The current Windows user, in a process that Windows does not let impersonate (not elevated): start the tests with
  `runas /netonly` as `alice`, the user of the test server, or as that of the live one, and `IRONSMB_TEST_CURRENT_USER=1`.
- Guests and anonymous users: `IRONSMB_TEST_GUEST_SERVER` and `IRONSMB_TEST_GUEST_SHARE`, for which
  `ironsmb/testsuite/docker-compose.yml` has `samba-guest` (`localhost:4447`, share `public`).
- DFS: `IRONSMB_TEST_DFS_PATH` and `IRONSMB_TEST_DFS_DOMAIN_PATH`, as for the Rust tests.
- Kerberos: the `IRONSMB_TEST_KERBEROS_...` variables and `IRONSMB_TEST_KDC_URLS`, as for the Rust tests, except that the
  system must trust the KDC proxy.

## Cryptography

AES-CCM, AES-GCM, HMAC-SHA256 and SHA-512 are .NET's. AES-GMAC is `AesGcm` without a plaintext. AES-CMAC and the SP 800-108
key derivation, which .NET does not have in this form, are written over its AES and HMAC and checked with published vectors.

## Differences from Rust

- Strings keep unpaired surrogates, which Windows allows in file names, in both directions. Rust replaces them with U+FFFD.
- Messages are records, but their buffers and lists are compared by reference.
- Decoded buffers are slices of the received message, not copies.
- A time that .NET cannot represent (after the year 9999) reads as "no date".
- `SecurityPackage.Ntlm` sends NTLM without SPNEGO, which Windows, Samba and the test servers accept. In the Rust client,
  NTLM is SPNEGO that offers only NTLM. The default, `Negotiate`, is the same in both.
- There is no workstation name among the options. `SmbClientOptions.SecurityContextFactory` takes any other source of `ISecurityContext`.
- An empty user name is an error; in Rust it is the current user on Windows.
- Files are opened with a record, `SmbOpenOptions`, made from a `FileMode` and a `FileAccess`, not with a builder.
- `DfsResolver` reaches the servers that referrals name through `SmbClientOptions.Connector`, which takes the place of Rust's
  address resolver.
- The test server handles one request at a time over all its connections, and has no log: `SmbServerOptions.OnConnectionFailed`
  hears why a connection ended.
