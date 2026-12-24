# IronPosh for .NET

A C# port of [ironposh](https://github.com/Devolutions/ironposh), PowerShell remoting (MS-PSRP) without PowerShell:
nothing here needs `System.Management.Automation`, except `Devolutions.IronPosh.Automation`, which is for programs that
use it.

| Package | Content |
| --- | --- |
| `Devolutions.IronPosh.Psrp` | messages, CLIXML values, fragmentation, session keys and the out-of-process framing, without I/O |
| `Devolutions.IronPosh` | the client: runspace pools, pipelines, host calls; PowerShell on this computer or behind any stream |
| `Devolutions.IronPosh.WinRm` | its transport for WinRM, over the WinRM packages of [ironwmi](../ironwmi/README.md) |
| `Devolutions.IronPosh.Ssh` | its transport for SSH, over the client of [ironssh](../ironssh/README.md) |
| `Devolutions.IronPosh.Server` | the server side: WinRM shells in front of any session, and a session whose commands are written in .NET |
| `Devolutions.IronPosh.Proxy` | for proxies: checks what a client runs before the server gets it |
| `Devolutions.IronPosh.Automation` | runspaces of PowerShell itself over these transports; .NET 10 only |
| `Devolutions.IronPosh.Cli` | `ironposh`, a command-line client; not a package |

## Usage

```csharp
await using var pool = await RunspacePool.OpenAsync(LocalPowerShell.Start(new()));

// To its end, all at once.
var result = await pool.InvokeAsync(
    PsPipeline.Script("param($Name) Get-Process $Name").AddParameter("Name", "pwsh"));
foreach (var process in result.EnsureNoErrors().Output)
{
    Console.WriteLine(process["Id"]);
}

// Or record by record, in the order of the server.
await using var running = await pool.StartAsync("1..3 | ForEach-Object { $_; Start-Sleep 1 }");
await foreach (var record in running.ReadAllAsync())
{
    // OutputRecord, ErrorRecord, WarningRecord, VerboseRecord, DebugRecord, ProgressRecord, InformationRecord
}
```

Over WinRM, only the transport changes:

```csharp
var transport = new WinRmShellTransport(new()
{
    Connection = new()
    {
        ServerName = "server.example.com",
        Credential = new NetworkCredential("user", password, "EXAMPLE"),
        SecurityContextFactory = SspiSecurityContextFactory.Instance, // of Devolutions.IronMeta.Security
        MaxConnections = 5,
    },
    ConfigurationName = "PowerShell.7", // Windows PowerShell by default
});
await using var pool = await RunspacePool.OpenAsync(transport);
```

Over SSH, PowerShell is a subsystem of the server, or a command (`SshShellOptions.Command`):

```csharp
var options = new SshClientOptions(
    new ClientCredentials("user") { PrivateKeys = [key] }, new HostKeyPolicy.Ask(knownHosts, "server.example.com", 22))
{
    HostKeyCallback = (question, token) => AskTheUserAsync(question, token),
};
await using var pool = await RunspacePool.OpenAsync(new SshShellTransport("server.example.com", 22, options));
```

It also takes an `SshClient` that is connected already, which may have several sessions and goes on after them. A login or a
host key that is refused is a `RunspacePoolException` with the `SshException` in it.

- `LocalPowerShell` runs as this process. For another account, `Enter-PSSession -ComputerName . -Credential` works in it, as
  to any computer, when the pool has `CanEnterSessions`, with PowerShell 7 and where the computer takes WinRM. Windows
  PowerShell refuses it: there, and in general, WinRM to this computer is the simpler way.
- WinRM needs a request that waits for each stream of output. `MaxConnections` is 1 by default, for tunnels that allow a
  single connection: everything works, but sending may wait for up to a second. Otherwise allow two more than the number of
  pipelines that run at the same time.
- `Authentication` is Negotiate by default. With `CredSsp` the server gets the password, so that scripts can sign in to
  other computers as the user: only for servers that are trusted with it. A server that authenticated with NTLM (by address,
  a local account, no KDC within reach) gets it only with `AllowNtlmDelegation`, or over HTTPS with a verified certificate.
- `Connection.Backend` chooses the security library at run time, for the login and the encryption of messages on all
  connections of the session: `Portable` (sspi-rs, for an account with its password), `System` (that of Windows, for the
  current user or an account) or `Auto`, the default: Windows for the current user, portable for an account.
  [dotnet/README.md](../README.md#portable-or-windows-sspi) tells what each can do. It is the same for
  `WinRmConnectionInfo`, and for the server behind a proxy. `CredSsp` is portable only: with `System` it is an error.
- A request that the server refuses is a `WinRmFaultException`, with the code of WinRM.
- Scripts run with the culture in `Locale`, `en-US` by default: it decides how they write numbers and dates.
- Values go in as parameters and arguments, never into the text of a script. A `SecureString` or a `NetworkCredential`
  is encrypted with the key of the session, which is exchanged when it is first needed.
- `OutOfProcessTransport` takes any stream, or pair of streams, to a PowerShell in server mode: `pwsh -s`, or the
  PowerShell subsystem of an SSH server.
- A script that prompts asks the `PsHost` in `RunspacePoolOptions`. Without one, prompts are errors for the script.
- An application may impersonate a Windows user. The host is called as who started the pipeline, and a session of the current
  user is that of who opened it, on all its connections; with a `WinRmShellTransport`, of who created that. A user who may only
  be identified, or the anonymous one, cannot sign in as the current user: that is an error.
  .NET loads assemblies when they are first used, as the user of the thread: open a first session, or load them, before
  impersonating someone who may not read the files of the application.
- `Clear-Host`, the title of the window, colors and `ReadKey` are methods of `PsHost` too. Scripts go on when it has none of
  them, except for `ReadKey`. The contents of the screen cannot be read: PowerShell does not allow it to a script of a session.
- The host is called at once, even when earlier output has not been read yet. A console sets `CallHostInOrder`.
- Canceling, or disposing a running pipeline, stops it on the server. A pipeline may stay silent for as long as it
  wants; opening, closing, starting a pipeline and requests to the pool have time limits.
- With `WinRmShellOptions.RobustConnections`, a pipeline outlives a lost connection to Windows, or to a server that keeps
  its answers: all output comes once, and nothing runs twice. What Windows would run again is not repeated: opening the
  session, stopping a pipeline and closing the session fail with the connection. `WinRmRequestLostException` tells of a
  pipeline that may still run.
- `PipelineFailedException` and `RunspacePoolException` tell a script that failed from a session that is lost.

What went wrong when a session does not open over WinRM:

| Exception | Reason |
| --- | --- |
| `SocketException`, `TimeoutException` | the server is not there, or does not answer |
| `WinRmException` with `AuthenticationFailed`, `SecurityContextException` | the account is refused, by the server or before it |
| `WinRmException` with another error | it is not WinRM, or does not offer the authentication |
| any other `AuthenticationException` | the certificate is refused; `SecurityContextException` derives from it, so look for that first |
| `WinRmFaultException` | the account may not use the configuration, or there is none of that name. A quota that is reached is one only after a few seconds, when it is still not free |
| `RunspacePoolException` | the connection was lost, or PowerShell did not start |

### Command line

```sh
dotnet run --project ironposh/src/Devolutions.IronPosh.Cli -- run 'param($Name) Get-Service $Name' Name=WinRM -c server.example.com -u 'EXAMPLE\user'
```

`file` runs the script in a file, and `shell` takes commands from the standard input. Without `-c`, the PowerShell of the
computer runs them. The password is read from `IRONPOSH_PASSWORD`; `--sspi` takes `auto`, `sspi-rs` or `system`, and `--help`
lists the rest.

### An application with a synchronous client

`SynchronousClient` in [the tests](src/Devolutions.IronPosh.Tests/Samples/SynchronousClient.cs) is a sample: commands with
numbers, output that is asked for again and again, and prompts that are answered later, over a `RunspacePool`. Its tests
run it with a process, WinRM, and a stream that something else opened. `HyperVClient`, next to it, manages virtual
machines with the Hyper-V module of the server, over either of them. `Tunnel` takes the connections of WinRM through
WebSockets, as a gateway does, with a new token for each.

### An application that uses PowerShell itself

`WinRmConnectionInfo` takes the place of PowerShell's `WSManConnectionInfo`: the same runspaces and pools, with our WinRM
client below them, on any system. `TransportConnectionInfo` does the same for any other transport.

```csharp
var info = new WinRmConnectionInfo(new() { Connection = connection });
using var pool = RunspaceFactory.CreateRunspacePool(1, 4, info);
await pool.OpenAsync();
```

- After an `await` of PowerShell's own `BeginOpen`, code runs on the thread that handles what the server sends. There,
  anything that waits for the server, such as `GetAvailableRunspaces`, waits for ever, with `WSManConnectionInfo` as well.
  `OpenAsync` does not have the problem.
- Allow two connections more than the pool has runspaces. With one, a lost session may take half a minute to be noticed.
- Sessions are not disconnected and connected again.
- Without Windows, PowerShell cannot read the objects that `Get-CimInstance` returns, and the pipeline fails:
  `| Select-Object *` on the server makes plain objects of them.
- It needs `Devolutions.PowerShell.SDK.Slim`, which is PowerShell 7.6 with an opening for such transports: Microsoft's
  packages refuse pools over them. With what it needs it is large, 44 MB to download for itself alone, and
  `Microsoft.Management.Infrastructure.Runtime.Win` among it has a license of Microsoft's own.

### Sessions for PowerShell's own commands

`RemoteSession.Open`, in the same package, makes a `PSSession` of any transport: `Enter-PSSession -Session`,
`Invoke-Command -Session` and completion use it as they use their own. This works in the installed `pwsh` too, 7.6 or later,
which loads the assemblies with `Add-Type -Path` or as a module:

```powershell
function Open-Session {
    [CmdletBinding()] param($Transport, $ComputerName)
    [Devolutions.IronPosh.Automation.RemoteSession]::Open($Transport, $ComputerName, $PSCmdlet)
}
$session = Open-Session ([Devolutions.IronPosh.WinRm.WinRmShellTransport]::new($options)) 'server'
Enter-PSSession -Session $session
```

- Through a gateway, the options have a `WebSocketConnector`. It asks the application for an address and a token for each
  connection, on any thread: this has to be compiled code, and not a script block.
- An application with a console of its own implements `IHostSupportsInteractiveSession` for `Enter-PSSession`, or gives the
  runspace of the session to its `PushRunspace` itself.
- PowerShell looks for native libraries in a folder for the platform beside the assembly: put `DevolutionsSspi.dll` into
  `win-x64`, and `libDevolutionsSspi.so` into `linux-x64` as `DevolutionsSspi.so`.
- `Copy-Item -ToSession` and `-FromSession` work; `Disconnect-PSSession` and `Connect-PSSession` do not.
- [Session.ps1](src/Devolutions.IronPosh.Automation.Tests/Session.ps1) does all this for the tests.

## Server

`WinRmShellService` offers sessions in WinRM shells, to be served by ironwmi's `WinRmServer`, which has the accounts, TLS
and the encryption of messages. What runs in a shell is any transport of the client:

```csharp
// PowerShell of this computer, under the account of this process: whoever may sign in can do what it can.
await using var service = new WinRmShellService(() => LocalPowerShell.Start(new()));

// Or commands written in .NET, without PowerShell.
await using var service = new WinRmShellService(() => new SimulatedPowerShell(async (pipeline, cancellationToken) =>
    await pipeline.WriteAsync($"you asked for {pipeline.Text}")));

var server = new WinRmServer(options, service);
await server.ListenAsync(listener, useTls: true, cancellationToken);
```

Clients sign in with NTLM, and with Kerberos when `WinRmServerOptions.KerberosKey` has the account of the service. A
ticket is not enough: the user must also be one of `Accounts`, and an account without a domain is for users of the
service's own realm only.

A session belongs to the user who opened it, on any connection, until it is deleted or idle for too long.
`WinRmShellServiceOptions` limits the sessions, the pipelines of each, and the output that waits for a client: a pipeline
whose client reads nothing is held up, not lost, and a client that goes on sending without reading is refused. A
`SimulatedPowerShell` is a transport itself: tests can give it to a `RunspacePool` without any network. A client waits
while its handler leaves much input unread.

Set `WinRmServerOptions.RobustConnections` for clients that want to outlive a lost connection. Windows' own client,
`Enter-PSSession` and `Invoke-Command`, always does; it needs HTTPS, unless its settings allow more. It also has the streams
compressed: the server reads that, and sends its own data as it is in the same form.

`OutOfProcessServer` offers a session over a stream instead, as `pwsh -s` does: for the `powershell` subsystem of an SSH
server, or a named pipe.

## Proxy

A proxy is a server whose sessions are those of another server, opened with credentials that the client does not have.
`FilteredTransport` checks each pipeline in between:

```csharp
await using var service = new WinRmShellService(async (request, cancellationToken) =>
{
    var target = await FindTargetAsync(request.Client, cancellationToken); // null refuses the client
    return target is null ? null : new FilteredTransport(
        new WinRmShellTransport(target with { ConfigurationName = request.ConfigurationName }),
        new AllowedCommandsPolicy("Get-Service", "Get-EventLog"));
});
```

- A pipeline that the policy refuses never reaches the server: the client gets it back as failed, with the reason.
- The server gets the pipeline that the policy saw, and not the bytes of the client.
- A message of a client has at most 64 MB and a million elements, and all that are incomplete have 128 MB together.
- Secure strings stay encrypted from the client to the server, so a policy cannot read them.
- Either side may be WinRM or a stream, such as an SSH channel.
- Choose the target by `request.Client.Name`, or by the user together with the domain: the user name alone may be that of
  someone else in another domain.
- Kerberos clients ask for a ticket for the name they reach the proxy by: that is the service of its `KerberosKey`.

## Tests

From `dotnet/`:

```sh
dotnet test ironposh/Devolutions.IronPosh.slnx --artifacts-path ../target/dotnet/ironposh
```

The tests of the client run the PowerShell of the computer, `pwsh` and on Windows also `powershell`, and are skipped
where there is none. The package for PowerShell itself has a test project of its own. Those against a server are skipped unless these variables are set:

| Variable | Value |
| --- | --- |
| `IRONPOSH_TEST_SERVER`, `IRONPOSH_TEST_HTTPS_SERVER` | full names of servers with WinRM over HTTP and HTTPS |
| `IRONPOSH_TEST_GATEWAY` | a Devolutions Gateway that validates no tokens (`__debug__.disable_token_validation`), such as `ws://127.0.0.1:7171`: WinRM and SSH through it, and accounts that it injects |
| `IRONPOSH_TEST_SSH_SERVER` | a server with OpenSSH, passwords, and PowerShell 7 as its `powershell` subsystem; some tests need the `ssh` program here |
| `IRONPOSH_TEST_SSH_KEY`, `IRONPOSH_TEST_SSH_COMMAND` | optional: the file of a private key that this server takes, and the command that starts PowerShell there |
| `IRONPOSH_TEST_USER`, `IRONPOSH_TEST_PASSWORD` | an administrator, as `DOMAIN\user` |
| `IRONPOSH_TEST_KDC` | the KDC, `tcp://dc.example.com:88`, or a KDC proxy |
| `IRONPOSH_TEST_KDC_CA` | optional: the file of a certificate to trust for the KDC proxy |
| `IRONPOSH_TEST_CONFIGURATION` | another session configuration of the first server, such as `PowerShell.7` |
| `IRONPOSH_TEST_DNS_SERVER`, `IRONPOSH_TEST_SQL_SERVER` | a DNS server, where zones are made and removed, and a server with an SQL Server |
| `IRONPOSH_TEST_CURRENT_USER` | `1` when the tests run as a current user with an account for the network, see below |
| `IRONPOSH_TEST_SILENCE` | how many seconds a command says nothing; 25 by default |

Windows does not let every process act as another user. Where the tests of the current user are skipped for that, start them
with `runas /netonly` as `EXAMPLE\alice`, password `password`, or as the live user, and `IRONPOSH_TEST_CURRENT_USER=1`. Kerberos
with the security library of Windows, on a computer that is not in the domain, needs the DNS name of the domain in
`IRONPOSH_TEST_USER` (`example.com\user`), and Windows must find the domain through DNS.

`IRONPOSH_TEST_RUST_CLIENT` names the Rust client, `cargo build -p ironposh-client-tokio` in the submodule: the tests run
it against the C# server and proxy. There is no Rust server to test the C# client with.

`IRONPOSH_TEST_WINDOWS_CLIENT` is `powershell` or `pwsh` on Windows, whose own WinRM client then connects to the C# server on
this computer, over HTTPS. That changes no settings.

## Differences from the Rust crates

- There is no connector package without I/O: the state of a session is kept by the asynchronous client.
- Sessions are not disconnected and connected again.
- Strings, and names of properties and types, are escaped as PowerShell does (`_x000A_`), when they are written as well
  as when they are read.
- Properties and dictionary entries keep the order they came in.
- An object that appears twice is written once, and referred to; objects may refer to themselves.
- The numbers of pools and pipelines have the byte order of .NET in message headers, so that both sides see the same.
  The server takes either order.
- Fragments that are repeated, missing or out of order are errors, and so are messages over a size limit.
- The end of the input is a message without data, as PowerShell sends it. Servers drop the session for one with a null.
