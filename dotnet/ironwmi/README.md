# ironwmi for .NET

The C# port of [ironwmi](../../ironwmi): WMI over WinRM (WS-Management) and over DCOM.
It is a peer of the Rust code: [PORTING.md](../PORTING.md) has the rules.

| Rust | C# | State |
| --- | --- | --- |
| `ironwmi-wmio` | `Devolutions.IronWmi.Wmio` | done |
| `ironwmi-wsman` | `Devolutions.IronWmi.WsMan` (any resource), `.WsCim` (WMI) | done |
| `ironwmi-winrm`, `ironwmi-tokio` (WinRM) | `Devolutions.IronWmi.WinRm` (the transport), `Devolutions.IronWmi` | done |
| `ironwmi-pdu`, `ironwmi-connector`, `ironwmi-tokio` (DCOM) | `Devolutions.IronWmi.Pdu`, `.Connector`, `Devolutions.IronWmi` | done, except sinks that the client hosts |
| `ironwmi-server` | `Devolutions.IronWmi.WinRm.Server` (any service), `Devolutions.IronWmi.Server` (WMI) | done, except CredSSP and calls to sinks |
| `ironwmi-proxy` | `Devolutions.IronWmi.Proxy` | done |
| `ironwmi-events` | `Devolutions.IronWmi.Events`: subscriptions to event logs and WMI events that go on after a break | done |
| `ironwmi-sqlserver` | `Devolutions.IronWmi.SqlServer`: the configuration of SQL Server | done |
| `ironwmi-cli` | `Devolutions.IronWmi.Cli` (`ironwmi`) | done |
| `ironwmi-web` | none: the client takes any `Stream` | |

## Planned scope

- Tests of out-of-band management (Intel AMT) on real computers
- Live tests of the classes for inventory, Hyper-V, DNS, Remote Desktop Services, TPM, security products and clusters

## Design

- **XML** is read with `XmlReader`, with DTDs forbidden, no resolver, and size and depth limits. It is written with
  escaped text that gives the same bytes as Rust. No `XmlSerializer`, `XDocument` or `XmlDocument`.
- **HTTP** is driven over a `Stream`, as in Rust, not through `HttpClient`. WinRM's message encryption seals each
  message with the security context of one authenticated connection, and Devolutions Gateway hands the client a stream.
  `HttpClient` controls neither which connection a request goes over nor the multipart body framing.
- **Servers that are not Windows**, such as Intel AMT: `WinRmAuthentication.Digest` (RFC 7616), with `Port = WinRmOptions.AmtPort`.
  The requests then leave out what only Windows has, and the classes `CIM_`, `AMT_` and `IPS_` have the addresses of their
  schemas. The test server and the proxy take Digest too. Tried with the test servers only, not on real computers yet.
- **The transport knows no WMI.** `Devolutions.IronWmi.WsMan` and `Devolutions.IronWmi.WinRm` carry any WS-Management
  message, so that PowerShell remoting can use them too: `WinRmTransport.SendAsync` takes an envelope and returns one.
  What is about WMI is in `Devolutions.IronWmi.WsCim` and above. `Devolutions.IronWmi.WinRm.Server` is its counterpart:
  it authenticates the clients and gives each envelope to an `IWinRmService`. The proxy is one.

## Events that must not be missed

`WatchRowsAsync` ends with its connection. For a program that runs for months, `Devolutions.IronWmi.Events` connects again by
itself, with growing waits; a refused login ends it at the first time.

```csharp
var subscription = new EventLogSubscription(
    token => RpcConnection.ConnectAsync(server, WindowsEventService.Interface, options, token),
    new EventLogSource("System", "*[System[Level=2]]"),
    stored is null ? EventLogStart.Now : EventLogStart.After(EventBookmark.Parse(stored)));
await foreach (var item in subscription.ReadAllAsync(cancellationToken))
{
    switch (item)
    {
        case EventLogItem.Event(var value, var bookmark):
            Handle(value);
            Store(bookmark.ToString());
            break;
        case EventLogItem.Lost lost:
            Warn($"events of {lost.Channel} are missing from {lost.First} on: {lost.Reason}");
            break;
    }
}
```

`WmiEventSubscription` does the same for a WQL event query, over WinRM or DCOM. WMI keeps nothing for a client that is away, so
its `Lost` says for how long there was no subscription. What both promise is in the
[README of the Rust crate](../../ironwmi/crates/ironwmi-events/README.md).

## Use

```csharp
var account = new NetworkCredential("user", password, "EXAMPLE");

// Over DCOM.
await using var client = await WmiClient.ConnectAsync(new WmiClientOptions
{
    ServerName = "server.example.com",
    Credential = account,
});
await foreach (var row in client.QueryRowsAsync("SELECT Name, State FROM Win32_Service"))
{
    Console.WriteLine($"{row["Name"]}: {row["State"]}");
}

// Over WinRM.
await using var winrm = new WinRmClient(new WinRmOptions { ServerName = "server.example.com", Credential = account });
await foreach (var row in winrm.QueryRowsAsync("SELECT * FROM Win32_OperatingSystem"))
{
    Console.WriteLine(row.GetValue<DateTimeOffset>("LastBootUpTime"));
}
```

`WmiQueryClient` uses WinRM or, when the server does not have it, DCOM. It does not try DCOM after a refused password or
certificate:

```csharp
await using var either = await WmiQueryClient.ConnectAsync(
    new WinRmOptions { ServerName = "server.example.com", Credential = account },
    new WmiClientOptions { ServerName = "server.example.com", Credential = account });
await foreach (var row in either.QueryAsync("SELECT * FROM Win32_LogicalDisk"))
{
    Console.WriteLine($"{row["DeviceID"]} {row["FreeSpace"]}");
}
```

It also gets one object by its path, calls methods, follows associations, and creates, changes and deletes objects. The
arguments are .NET values, which get the types that the class declares:

```csharp
const string Service = "Win32_Service.Name=\"W32Time\"";
var output = await either.InvokeAsync(Service, "ChangeStartMode", [("StartMode", "Manual")]);
Console.WriteLine(output["ReturnValue"]);
await foreach (var dependency in either.AssociatorsAsync(Service, new() { ResultClass = "Win32_Service" }))
{
    Console.WriteLine(dependency["Name"]);
}
```

A `WmiRow` has .NET values and is the same with both clients. It tells its server, namespace, class and path, and has the keys
of the object, also when the query selects other properties. The calls take a row in the place of a path, to go on with an
object got earlier, and `GetReference` gives the path in a property that refers to another one:

```csharp
await foreach (var service in either.QueryAsync("SELECT State FROM Win32_Service WHERE Name = 'W32Time'"))
{
    var whole = await either.GetAsync(service);
    await either.InvokeAsync(service, "StartService");
    await foreach (var link in either.ReferencesAsync(service, new() { Role = "Dependent" }))
    {
        var needed = await either.GetAsync(link.GetReference("Antecedent")!);
        Console.WriteLine($"{whole["DisplayName"]} and {needed["DisplayName"]}");
    }
}
```

`QueryAsync`, `QueryTypedAsync` and the other methods give the
values as CIM has them.

`WinRmOptions` and `WmiClientOptions` have the rest: Kerberos and the KDC proxy, the current Windows user, the
`IStreamConnector` of a tunnel or of Devolutions Gateway and timeouts; over WinRM, HTTPS with its certificate callback, and
the number of connections. `WmiClient.WithContext(WbemContext.ForArchitecture(32))` asks for the 32-bit providers.
`WithContext`, of either client, also gives the options that a provider takes for one call, such as the ports of a new
`MSFT_NetFirewallRule`: `new WbemContext().Set("LocalPort", ContextValue.Strings("1433"))`.

WinRM goes through an HTTP proxy, which may have an account of its own, with `HttpProxyConnector`:

```csharp
var options = new WinRmOptions
{
    ServerName = "server.example.com",
    Credential = account,
    Connector = new HttpProxyConnector("proxy.example.com", 8080)
    {
        Credential = proxyAccount,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    },
};
```

What `New-CimSessionOption` of PowerShell sets for a session is here:

| `New-CimSessionOption` | Here |
| --- | --- |
| `UseSsl` | `WinRmOptions.UseTls` |
| `SkipCACheck`, `SkipCNCheck` | `WinRmTlsOptions.CertificateValidationCallback`, which gets what is wrong with the certificate |
| `SkipRevocationCheck` | nothing is checked unless `WinRmTlsOptions.RevocationMode` is `Online` or `Offline` |
| `ProxyAuthentication`, `ProxyCredential` | `HttpProxyConnector`: no password, NTLM, Kerberos, Negotiate, Digest or Basic; over HTTP too, which Windows refuses |
| `ProxyType` | the application gives the address: that of the system is not looked up |
| `ProxyCertificateThumbprint` | none: a proxy that wants a client certificate is not supported |
| `EncodePortInServicePrincipalName` | `WinRmOptions.TargetName`, such as `HTTP/server.example.com:5985` |
| `HttpPrefix` | `WinRmOptions.Path` |
| `MaxEnvelopeSizeKB` | `WinRmClient.MaxEnvelopeSize` |
| `Culture`, `UICulture` | `WinRmOptions.Locale` (`fr-CA`) and `WmiClientOptions.Locale` (`MS_C0C`): one language for both |
| `PacketPrivacy`, `PacketIntegrity` | `WmiClientOptions.AuthenticationLevel`: `PacketPrivacy` by default |
| `Impersonation` | none: always `Impersonate`. WMI refuses the lower levels with an access denied error. `Delegate` needs the user's Kerberos ticket on the server, which the DCOM client does not give; over WinRM, `WinRmAuthentication.CredSsp` lets the server log in elsewhere as the user |
| `NoEncryption` | none: the messages are always encrypted over HTTP, except with Basic and Digest, which have no key for it |
| `Encoding` | none: always UTF-8, which every server reads |

`ShutDownAsync` restarts the server or shuts it down, and `OpenRegistry` reads its registry, over DCOM:

```csharp
var registry = client.OpenRegistry();
foreach (var name in await registry.GetKeysAsync(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft"))
{
    Console.WriteLine(name);
}

await client.ShutDownAsync(WmiShutdown.Restart);
```

`new WmiJobs(client).RunAsync` calls a method and waits for the job that it may give, with its progress; cancelling the call
ends the job. The client is one of either transport, on the namespace of the object, or `WmiQueryClient.InNamespace`.
`HyperVManager` uses it, on the namespace `root\virtualization\v2`, to list virtual machines with their use of
the host (`GetSummariesAsync`), their IP addresses and their screen, to start and stop them, to ask
their systems to shut down or restart, and to make, apply, rename and delete their checkpoints. `WatchAsync` gives
the machines that change their state, and `FailoverCluster.GetAsync` the nodes of a cluster and the machines on them. All of it is
written from the classes of Windows and their documentation, and not tried on virtual machines or a cluster yet.
`ToCimXmlAsync`, of the clients over both transports, gives a row with changes or a new instance as CIM-XML text, which some
methods take; `InstanceType.ToCimXml` does for an instance of DCOM.

What Server Manager shows and does has its own types, for a `WmiQueryClient` over either transport:

```csharp
var overview = await ServerOverview.ReadAsync(client);
var features = await new ServerFeatureManager(client).ListAsync();
foreach (var disk in await new StorageManager(client).GetDisksAsync())
{
    Console.WriteLine($"{disk.Number} {disk.Name} {disk.Size}");
}
```

- `ServerOverview`: the version and uptime, why a restart is pending, the services that should run but do not, the updates.
- `ServerFeatureManager`: the roles and features with their tree, and their addition and removal with progress. It says
  whether a restart is needed, and never restarts.
- `StorageManager`: disks, partitions and volumes. Nothing in it deletes a partition or clears a disk;
  `FormatAndEraseVolumeAsync` is the only call that destroys data.
- `SmbShareManager`: shares, their permissions, sessions and open files.
- `DfsNamespaceManager`: the namespaces of DFS, their servers, folders and targets, and who sees a folder; listed, created,
  changed and removed. `RemoveWithFoldersAsync` says what it takes along; no call touches the files.
- `DfsReplicationManager`: the replication of a server, with its backlog; it can replicate now or pause. Its groups and folders
  are configured in the directory, and WMI only reads them. `DeleteConflictFilesAsync` destroys files.
- `FileResourceManager`: quotas, file screens and storage reports, their templates and file groups; listed, created, changed and
  deleted. The settings of the server too, with `SendTestMailAsync`; file classification and management jobs are only listed.
  It was written from the class definitions of Windows Server, and only ran against the test server.

They were read on a Windows Server, and a share made there; the other changes only ran against the test server. For namespaces,
the RPC protocol (MS-DFSNM) has a few things that WMI does not: see the README of the Rust crates. The features of a
Windows Server are more than the 500 KB that its WinRM gives by default: list them over DCOM, or raise `MaxEnvelopeSizekb` on
the server and `MaxEnvelopeSize` of the client.

`WinRmOptions.Backend` and `WmiClientOptions.Backend` choose the security library at run time, for the login and for the encryption of the messages:
`Portable` (sspi-rs, with an account and its password), `System` (that of Windows, for the current user or an account) or
`Auto` (the default), which is Windows for the current user and portable for an account; `--sspi` of the tool has `sspi-rs`,
`system` and `auto`. [dotnet/README.md](../README.md#portable-or-windows-sspi) tells what each can do. All the connections of a
transport have it, also those of a proxy to its server. CredSSP is portable only: with `System` it is an error.

```csharp
var options = new WinRmOptions
{
    ServerName = "server.example.com",
    Credential = account,
    Backend = SecurityBackend.System,
};
```

With `UseCurrentUser`, a client is of the user of the thread that makes it, also on the connections it opens later.
An application that impersonates a user who may not read its folder loads its assemblies, these ones and those they
reference, before: .NET loads each when code first needs it, as the user of the thread, and keeps a failure for the rest of
the process.
TLS, also that of CredSSP and of the server, runs as the process, since Windows may refuse it to such a user; the callback for
certificates runs as the caller.

`WmiError.HResultOf(exception)` gives the Windows error code of any failure of the clients: the server's own, or the one that
Windows' client gives, such as `0x800706BA` when the server cannot be reached.
`WmiError.StatusOf(exception)` and `WmiError.MessageIdOf(exception)` give the `StatusCode` and `MessageId` of Windows'
`CimException`, such as `CimStatus.InvalidClass` (5) and `HRESULT 0x80041010`. The status is the same over both transports, the
message id is not. For an instance that does not exist, or exists already, the status over WinRM is that of DCOM, where Windows'
client gives 0.

A proxy that lets its clients read, with an account they do not have:

```csharp
var proxy = new WinRmProxy(
    new WinRmOptions
    {
        ServerName = "server.example.com",
        Credential = account,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    },
    new ReadOnlyPolicy());
var server = new WinRmServer(serverOptions, proxy);
await server.ServeAsync(stream, tls, channelBinding, cancellationToken);
```

`HyperVPolicy` in [the tests](src/Devolutions.IronWmi.Tests/Proxy/HyperVPolicyTests.cs) is a sample policy: users see the virtual
machines, and some of them may start and stop them. `ViewerPolicy` in
[the tests](src/Devolutions.IronWmi.Tests/Proxy/ViewerPolicyTests.cs) is one for those who may look at a server but not change it.

`WmiDcomProxy` does the same for DCOM. Its clients open several connections, to port 135 and to the ports that the server
announces, so `ServeAsync` takes the port that each was for. Its policy, an `IDcomPolicy`, gets a `WmiCall`, which for a method
has the path, the name and the arguments, null when they cannot be read. `HyperVPolicy` is a sample for it too.

The clients are asynchronous only. For an application whose calls block, `SynchronousWmi` in
[the tests](src/Devolutions.IronWmi.Tests/Adapter/SynchronousWmi.cs) is a sample to start from: queries, objects and methods
over DCOM, from any thread, also that of a window.

## Commands

From `dotnet/`:

```sh
dotnet build ironwmi/Devolutions.IronWmi.slnx --artifacts-path ../target/dotnet/ironwmi
dotnet test  ironwmi/Devolutions.IronWmi.slnx --artifacts-path ../target/dotnet/ironwmi
dotnet format ironwmi/Devolutions.IronWmi.slnx --verify-no-changes
```

The command-line tool has the commands, options and output of the Rust one; `--help` lists them:

```sh
export IRONWMI_PASSWORD=...
dotnet run --project ironwmi/src/Devolutions.IronWmi.Cli --artifacts-path ../target/dotnet/ironwmi -- \
  query server.example.com "SELECT Name, State FROM Win32_Service" -u 'EXAMPLE\user' -t winrm
```

Some tests need more, and are skipped without it:

- Interoperability: `cargo build -p ironwmi-server --all-features --example wmi_test_server`, and
  `IRONWMI_TEST_RUST_SERVER` set to the program, `target/debug/examples/wmi_test_server`; `cargo build -p ironwmi-cli`,
  and `IRONWMI_TEST_RUST_CLI` set to `target/debug/ironwmi`.
- Live: `IRONWMI_TEST_SERVER` (the full name of a Windows host, for DCOM), `IRONWMI_WINRM_SERVER`,
  `IRONWMI_WINRM_HTTPS_SERVER`, `IRONWMI_WINRM_CREDSSP` (a server that allows CredSSP), `IRONWMI_TEST_DFS=1` (when the first has DFS, which is only read), `IRONWMI_TEST_EVENTS=1` (when the firewall of the first lets the event log service in; writes a few events of its own), `IRONWMI_TEST_USER` (`DOMAIN\user`), `IRONWMI_TEST_PASSWORD`, `IRONWMI_TEST_KDC`
  (`tcp://dc.example.com:88`, or the URL of a KDC proxy). `IRONWMI_SQLSERVER_TEST_HOST` is a server with SQL Server, which the tests of what dbatools uses also read if
  `IRONWMI_SQLSERVER_TEST_DCOM` says that its firewall lets DCOM in; with `IRONWMI_SQLSERVER_TEST_WRITE=1`, one creates an alias there
  and deletes it. On `IRONWMI_SERVICE_TEST_HOST`, one starts and stops the service `RpcLocator`, which does nothing. `IRONWMI_TEST_WINDOWS_CLIENT=1` also runs the CIM cmdlets of
  Windows PowerShell against the C# server and proxy. `IRONWMI_TEST_GATEWAY` (`ws://127.0.0.1:7171`) is a Devolutions
  Gateway that validates no tokens, for the same tests through it, with and without credential injection.
- The current Windows user, where Windows does not let the tests act as another one: start them with `runas /netonly` as
  `EXAMPLE\alice`, password `password`, or as the live user, and `IRONWMI_TEST_CURRENT_USER=1`.
- Kerberos with the SSPI of Windows, on a machine that is not in the domain: `IRONWMI_TEST_USER` has the DNS name of the domain
  (`example.com\user`), and Windows must find the domain through DNS.

## Differences from Rust

WMIO:

- The decoding budget is an object passed down by each public decoder, not a thread-local.
- `PropertyError` is an exception (`UnknownPropertyException`, `PropertyTypeException`). `CimValue.TryConform` gives back
  the original value on failure, where Rust returns a partly converted array.
- `ObjectPath.ToString()` returns the class name when a key value cannot be written in a path; Rust's `Display` fails.
- `Real32` and `Real64` values holding NaN are equal. Properties sort by UTF-16 code units, which differs from Rust only
  for unusual non-ASCII names.

WS-Management:

- A document with a DOCTYPE is refused; Rust ignores the DOCTYPE, except in requests that a proxy checks.
  `Xml.Parse` also refuses documents over 64 Mi characters, which only the HTTP layer bounds in Rust.
- `Encryption` refuses an `OriginalContent` length above `long.MaxValue`.

WinRM:

- `WinRmOptions.RobustConnections` and `WinRmServerOptions.RobustConnections` turn on robust connections (see
  [ARCHITECTURE.md](../../ironwmi/ARCHITECTURE.md)). The connections of one `WinRmTransport` share what they learn of the server,
  and those of one `WinRmServer` the answers that it keeps; in Rust, the clones of a connector and of a `RobustConnections`.
- `WinRmTlsOptions.RevocationMode` asks the authorities if a certificate was revoked; in Rust, the application gives rustls the
  revocation lists.
- One transport can have several connections and is safe for concurrent use; the Rust client has one connection and takes
  `&mut self`.
- Queries are `IAsyncEnumerable`. When the caller stops before the end, the client releases the enumeration.
- Basic authentication, which only the Rust server has. It needs HTTPS, or `AllowCleartextPassword`.
- CredSSP refuses servers older than version 5 of the protocol, whose proof is open to CVE-2018-0886. It also works over HTTPS.
  After NTLM the server gets the password only with `AllowNtlmDelegation` (`allow_ntlm_delegation` in Rust), or over HTTPS
  with a certificate that the client verified, which the Rust client cannot have.
  The tool refuses `--auth ntlm` and `--auth kerberos` with it, which the Rust one ignores: CredSSP always negotiates.

DCOM:

- After a page that timed out, was canceled or could not be read, `WmiQueryResults` refuses to go on, since results may be
  lost; in Rust, the results end after the error.
- `WmiSubscription.NextAsync` asks for one event, then takes the others without waiting: Windows answers only once it has as
  many as asked for.
- The context belongs to a client: `WithContext` gives a copy with another one.
- A `BSTR` whose counts disagree is refused. So is a client without credential, `UseCurrentUser` or connector that gives one.
- The client does not host sinks (`IWbemObjectSink`), so there are no asynchronous calls. Subscriptions and semisynchronous
  calls (`Start...Async`) do the same without a connection from the server to the client.

WinRM server:

- A failed authentication gives 401, where Rust gives 500. What is not one HTTP request gives 400, 413, 431 or 501, and closes
  the connection, as in Rust.
- A client that closes its side of the connection cancels its request, unless that one is of a robust connection.
- A connection that the server closes ends its sending half first, and is read until the client closes it too: a
  slow client gets its last answer. It has five seconds for each sign of life and thirty in all. That
  needs a `NetworkStream` or HTTPS (`WinRmServerTls.Accept`); any other stream is disposed of at once, and has to see to it
  itself, as `WebSocketTunnelStream` does.
- The WinRM server resumes no TLS sessions: Windows would mix them up with those of another server of the process that has the
  same certificate and asks for one of the client. A caller that does TLS itself has to see to it (`AllowTlsResume`).
- A caller that does TLS itself (`WinRmServerTls.Terminated`) passes a `TlsStream` of `Devolutions.IronMeta.Core`. Any other
  `SslStream` cannot end its writing while it reads: its client is not told that nothing more comes, but has the same time to
  close the connection.
- Waiting pulls are told of events, instead of looking for them every 50 ms, and pages of events respect `MaxEnvelopeSize`.
- Method handlers are asynchronous and do not hold the repository.

DCOM server:

- Asynchronous calls, which deliver their results to a sink of the client, answer `WBEM_E_NOT_SUPPORTED`.
- Requests that cannot be read get an RPC fault, not `WBEM_E_INVALID_PARAMETER`.
- A path that matches several instances is refused, with `WBEM_E_INVALID_OBJECT_PATH`.
- `MaxObjects` limits the objects alive, to 10,000 by default.
- Inherited properties keep their declaration order; Rust sorts them by name.

DCOM proxy:

- Only WMI goes through: its two classes, the known operations of its interfaces, and what DCOM needs. Rust lets the other
  interfaces through unless its RPC policy says otherwise.
- Clients must authenticate, and sign their calls at least.
- Every refusal is an access denied fault; `OnDenied` gets the reason.

WinRM proxy:

- `OnFailure` gets the reason when the server failed; Rust logs it.
- The proxy refuses the requests where the policy might read another element than the server: repeated ones, or in another
  namespace. In Rust, `RequestInfo::parse` does; `RequestInfo.Parse` does not.

Command-line tool:

- A KDC proxy may also have a certificate that the system trusts, and `--insecure` does not
  apply to it.
- `--verbose` tells about the connections only; `RUST_LOG` has no effect.
- Ctrl+C ends the subscription on the server before the tool; a second one ends the tool at once.
- `watch --count` prints exactly as many events. When nobody reads the output any more, the tool ends without an error.
- `--ca` takes a self-signed certificate that is marked as an authority; Rust refuses it.
- Some errors are worded differently.
