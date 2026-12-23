# Devolutions.IronWmi.SqlServer

The configuration of SQL Server over WMI, from any system: what SQL Server Configuration Manager shows and changes, and what
the `ManagedComputer` of SQL Server Management Objects gives on Windows. It is the peer of the Rust crate
[ironwmi-sqlserver](../../../../ironwmi/crates/ironwmi-sqlserver), whose README has the classes and what each change does.

```csharp
var account = new NetworkCredential("user", password, "EXAMPLE");
await using var computer = await ManagedComputer.ConnectAsync(
    new WinRmOptions { ServerName = "server.example.com", Credential = account },
    new WmiClientOptions { ServerName = "server.example.com", Credential = account });

foreach (var service in await computer.GetServicesAsync())
{
    Console.WriteLine($"{service.Name} ({service.State}) as {service.Account}");
}

var engine = await computer.GetServiceAsync("MSSQL$SQLEXPRESS");
Console.WriteLine((await computer.GetAdvancedPropertiesAsync(engine)).GetString("REGROOT"));

var instance = await computer.GetInstanceAsync("SQLEXPRESS");
Console.WriteLine(instance.Protocol("Tcp")?.IPAddress("IPAll")?.TcpPort);
```

With both options, `ConnectAsync` uses WinRM or, when the server does not have it, DCOM; with one, that one. A method that
returns another value than 0 throws `SqlServerException`, with its `Code`.

## Tests

From `dotnet/`:

```sh
dotnet test ironwmi/src/Devolutions.IronWmi.SqlServer.Tests --artifacts-path ../target/dotnet/ironwmi
```

They have both transports against the test server. The live ones are skipped without `IRONWMI_SQLSERVER_TEST_HOST` (the full
name of a server), `IRONWMI_TEST_USER` (`DOMAIN\user`) and `IRONWMI_TEST_PASSWORD`; `IRONWMI_SQLSERVER_TEST_DCOM=1` adds DCOM,
and `IRONWMI_SQLSERVER_TEST_WRITE=1` writes values that the server already has. They never stop a service.

## Differences from Rust

- A failure to find something, or of a method, is a `SqlServerException`; a value that cannot be is an `ArgumentException`, and a
  service that is late a `TimeoutException`.
- The value of a property is an `object`: a `string`, a `bool` or a `uint`. A positive `int` is taken for a number.
- The members can be used at the same time; the Rust client takes `&mut self`.
- Over WinRM, the namespaces share the connections; in Rust each has one.
