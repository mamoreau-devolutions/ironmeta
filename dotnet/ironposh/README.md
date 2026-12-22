# IronPosh for .NET

A C# port of [ironposh](https://github.com/Devolutions/ironposh), PowerShell remoting (MS-PSRP) without PowerShell:
nothing here needs `System.Management.Automation`.

| Package | Content |
| --- | --- |
| `Devolutions.IronPosh.Psrp` | messages, CLIXML values, fragmentation, session keys and the out-of-process framing, without I/O |
| `Devolutions.IronPosh` | the client: runspace pools, pipelines, host calls; PowerShell on this computer or behind any stream |
| `Devolutions.IronPosh.WinRm` | its transport for WinRM, over the WinRM packages of [ironwmi](../ironwmi/README.md) |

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

- WinRM needs a request that waits for each stream of output. `MaxConnections` is 1 by default, for tunnels that allow a
  single connection: everything works, but sending may wait for up to a second. Otherwise allow two more than the number of
  pipelines that run at the same time.
- A request that the server refuses is a `WinRmFaultException`, with the code of WinRM.
- Values go in as parameters and arguments, never into the text of a script. A `SecureString` or a `NetworkCredential`
  is encrypted with the key of the session, which is exchanged when it is first needed.
- `OutOfProcessTransport` takes any stream, or pair of streams, to a PowerShell in server mode: `pwsh -s`, or the
  PowerShell subsystem of an SSH server.
- A script that prompts asks the `PsHost` in `RunspacePoolOptions`. Without one, prompts are errors for the script.
- Canceling, or disposing a running pipeline, stops it on the server. A pipeline may stay silent for as long as it
  wants; opening, closing and requests to the pool have time limits.
- `PipelineFailedException` and `RunspacePoolException` tell a script that failed from a session that is lost.

## Tests

From `dotnet/`:

```sh
dotnet test ironposh/Devolutions.IronPosh.slnx --artifacts-path ../target/dotnet/ironposh
```

The tests of the client run the PowerShell of the computer, `pwsh` and on Windows also `powershell`, and are skipped
where there is none. Those against a server are skipped unless these variables are set:

| Variable | Value |
| --- | --- |
| `IRONPOSH_TEST_SERVER`, `IRONPOSH_TEST_HTTPS_SERVER` | full names of servers with WinRM over HTTP and HTTPS |
| `IRONPOSH_TEST_USER`, `IRONPOSH_TEST_PASSWORD` | an administrator, as `DOMAIN\user` |
| `IRONPOSH_TEST_KDC` | the KDC, `tcp://dc.example.com:88`, or a KDC proxy |

## Differences from the Rust crates

- There is no connector package without I/O: the state of a session is kept by the asynchronous client.
- Sessions are not disconnected and connected again.
- Strings, and names of properties and types, are escaped as PowerShell does (`_x000A_`), when they are written as well
  as when they are read.
- Properties and dictionary entries keep the order they came in.
- An object that appears twice is written once, and referred to; objects may refer to themselves.
- The numbers of pools and pipelines have the byte order of .NET in message headers, so that both sides see the same.
- Fragments that are repeated, missing or out of order are errors, and so are messages over a size limit.
- The end of the input is a message without data, as PowerShell sends it. Servers drop the session for one with a null.
