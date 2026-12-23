# ironwmi-sqlserver

The configuration of SQL Server over WMI, from any system: what SQL Server Configuration Manager shows and changes, and what
the `ManagedComputer` of SQL Server Management Objects gives to .NET on Windows. No connection to SQL Server is needed, and
the server may be stopped.

```rust,ignore
let credentials = Credentials::new("DOMAIN\\user", "password");
let mut computer = ManagedComputer::connect(
    WinRmConnector::http("server.example.com", credentials.clone()),
    DcomClient::new("server.example.com", credentials),
)
.await?;

for service in computer.services().await? {
    println!("{} ({:?}) as {}", service.name, service.state, service.account);
}
let engine = computer.service("MSSQL$SQLEXPRESS").await?;
let properties = computer.advanced_properties(&engine).await?;
println!("{:?}", properties.text("REGROOT"));

let instance = computer.instance("SQLEXPRESS").await?;
for address in instance.protocol("Tcp").iter().flat_map(|tcp| &tcp.ip_addresses) {
    println!("{}: {:?}", address.name, address.tcp_port());
}
```

`connect` takes WinRM or, when the server does not have it, DCOM; `connect_winrm` and `connect_dcom` take one. Each version of
SQL Server has its namespace, `root\Microsoft\SQLServer\ComputerManagementNN`: the client uses the newest that answers, since
an uninstalled version may leave one behind. The account must be an administrator of the server.

| What | Classes | Changes |
| --- | --- | --- |
| Services | `SqlService` | start, stop, pause, resume, start mode, account, password |
| Their advanced properties | `SqlServiceAdvancedProperty` | those that are not read-only, such as `STARTUPPARAMETERS` |
| Instances, protocols, IP addresses | `ServerSettings`, `ServerNetworkProtocol`, `...Property`, `...IPAddress` | enable, disable, values |
| The certificate of an instance | `ServerSettings` | set, remove |
| Client protocols | `ClientNetworkProtocol`, `...Property` | enable, disable, order, values |
| Aliases | `SqlServerAlias` | create, delete |
| Always On availability groups | `HADRServiceSettings` | on, off |
| FILESTREAM | `FilestreamSettings` | level, share |

- A change is made at once: there is no `Alter`. Changes of protocols, startup parameters, the certificate and Always On apply
  when the service starts again.
- A method that returns another value than 0 is `Error::Method`, with its code. For services, the codes are those of
  `Win32_Service`; others are often an `HRESULT`.
- `start_service` and the like return when the server has taken the request; `wait_for_state` waits for the service.
- Passwords go through the encryption of the connection only. `WmiClient` and WinRM encrypt; plain Basic authentication
  over HTTP does not exist in this client.

## Tests

```sh
cargo test -p ironwmi-sqlserver
```

The tests have both transports against `ironwmi-server`. The live ones are skipped without `IRONWMI_SQLSERVER_TEST_HOST` (the full
name of a server), `IRONWMI_TEST_USER` and `IRONWMI_TEST_PASSWORD`; `IRONWMI_SQLSERVER_TEST_DCOM=1` adds DCOM, and
`IRONWMI_SQLSERVER_TEST_WRITE=1` writes values that the server already has. They never stop a service.
