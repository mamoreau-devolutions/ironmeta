# ironwmi

A Rust implementation of WMI remoting: the [MS-WMI] DCOM interfaces with the [MS-WMIO] object encoding, and
CIM over WinRM, following the architecture of [IronRDP]: encoding and the client sequence are sans-I/O, and
the I/O layer is a thin driver on top.

**Status: works against Windows, over DCOM and over WinRM.** `ironwmi-wmio` (the [MS-WMIO] object encoding of
classes and instances) is tested against the examples of [MS-WMIO]. Over DCOM, the client activates
`WbemLevel1Login`, logs in to a namespace with `NTLMLogin`, runs `IWbemServices::ExecQuery` and pages the
results through the network-optimized enumerator (`IWbemWCOSmartEnum`, falling back to
`IEnumWbemClassObject::Next`), decoding each object. It gets classes and instances
(`GetObject`), enumerates classes (`CreateClassEnum`), opens child namespaces (`OpenNamespace`), receives
events (`ExecNotificationQuery`), creates and deletes classes (`PutClass`, `DeleteClass`), calls methods (`ExecMethod`, such as `Win32_Process.Create`), creates, updates and deletes
instances (`PutInstance`, `DeleteInstance`) and enumerates instances (`CreateInstanceEnum`), with an optional
`IWbemContext` on every call, synchronously or semisynchronously (`IWbemCallResult`). A `Refresher`
(`IWbemRefreshingServices`, `IWbemRemoteRefresher`) reads objects and enumerations again with one call, as
`Win32_PerfRawData_*` counters are read on Windows. Asynchronous calls (feature `async-calls` of `ironwmi-tokio`), where the
server calls an `IWbemObjectSink` of the client, work with the test server. Windows as the server wants the client on port 135,
which a client that is itself Windows cannot give: see
[ironwmi-tokio](crates/ironwmi-tokio/README.md). Semisynchronous calls and subscriptions do the same without a connection
back to the client.

```rust,ignore
let client = ironwmi::WmiClient::connect("server", ironwmi::Credentials::new("DOMAIN\\user", "password"), "root\\cimv2").await?;
for os in client.query_instances("SELECT * FROM Win32_OperatingSystem").await? {
    println!("{:?}", os.get("Caption"));
}
```

With the `winrm` feature of `ironwmi-tokio`, `WmiQueryClient` runs queries over WinRM or, when the server does not have
it, over DCOM. Its `Row`s are the same by both, although WinRM leaves out properties without value and writes dates and
references its own way. A row tells its server, namespace, class and path, and has the keys of the object, also when the query
selects other properties.

It also gets one object by its path, calls methods, follows associations, and creates, changes and deletes objects. The
arguments get the types that the class declares:

```rust,ignore
let output = client
    .invoke(r#"Win32_Service.Name="W32Time""#, "ChangeStartMode", &[("StartMode", CimValue::String("Manual".into()))])
    .await?;
println!("{:?}", output.get("ReturnValue"));
```

`Row::path` is what these calls take, for an object got earlier: to read it again, call a method on it or follow it to others.
`Row::reference` gives the path in a property that refers to another object. A path has its namespace, so that one client goes
from object to object whatever their namespaces:

```rust,ignore
for service in client.query("SELECT State FROM Win32_Service WHERE Name = 'W32Time'").await? {
    let Some(path) = service.path() else { continue };
    let whole = client.get(path).await?;
    let needed = AssociationQuery::associators(path).result_class("Win32_Service").role("Dependent");
    for other in client.query_associations(&needed).await? {
        println!("{:?} needs {:?}", whole.get("DisplayName"), other.path());
    }
}
```

`Credentials` have the security library, for DCOM and WinRM: sspi-rs by default, for an account and its password, or that of
Windows with `with_backend(SspiBackend::System)`. The latter also logs in as the current user, without a password:

```rust,ignore
let credentials = Credentials::current_user().with_package(AuthPackage::Negotiate);
let client = WinRmConnector::http("server.example.com", credentials).connect("root\\cimv2").await?;
```

The current user is that of the thread that makes the connector, also on the connections it opens later. Windows finds the KDC by
itself, or asks the KDC proxy of `with_kdc_url`: only an `https://` URL with a path, whose certificate the machine trusts
(`KdcProxyConfig` is for sspi-rs). Outside of the domain, give the account as `user@dns.domain`. CredSSP has sspi-rs only. The
library is the same for a whole client: a failure of one is never tried with the other. `--sspi` of the tool has `auto` (the
default: that of Windows for the current user only), `sspi-rs` and `system`.

What `New-CimSessionOption` of PowerShell sets for a session is here:

| `New-CimSessionOption` | Here |
| --- | --- |
| `UseSsl` | `WinRmConnector::https` |
| `SkipCACheck`, `SkipCNCheck` | the verifier of the `rustls::ClientConfig` given to it |
| `SkipRevocationCheck` | nothing is checked unless the `ClientConfig` has revocation lists (`WebPkiServerVerifier::builder(...).with_crls`): rustls does not fetch them |
| `ProxyAuthentication`, `ProxyCredential` | `WinRmConnector::with_http_proxy`: no password, NTLM, Kerberos, Negotiate, Digest or Basic; over HTTP too, which Windows refuses |
| `ProxyType` | the application gives the address: that of the system is not looked up |
| `ProxyCertificateThumbprint` | none: a proxy that wants a client certificate is not supported |
| `EncodePortInServicePrincipalName` | `WinRmConnector::with_spn("HTTP/server.example.com:5985")` |
| `HttpPrefix` | `WinRmConnector::with_path` |
| `MaxEnvelopeSizeKB` | `WinRmClient::set_max_envelope_size` |
| `Culture`, `UICulture` | `WinRmConnector::with_locale("fr-CA")` and, over DCOM, `Login::locale` (`MS_C0C`), given to `WmiQueryClient::connect_with`: one language for both |
| `PacketPrivacy`, `PacketIntegrity` | `DcomClient::with_auth_level`: `PKT_PRIVACY` by default, or `PKT_INTEGRITY` |
| `Impersonation` | none: always `Impersonate`. WMI refuses the lower levels with an access denied error. `Delegate` needs the user's Kerberos ticket on the server, which neither security library gives over DCOM and WinRM; over WinRM, `WinRmConnector::credssp` lets the server log in elsewhere as the user |
| `NoEncryption` | none: the messages are always encrypted over HTTP |
| `Encoding` | none: always UTF-8, which every server reads |

Live tests run against a Windows server when `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER` (`DOMAIN\user`) and
`IRONWMI_TEST_PASSWORD` are set: `cargo test -p ironwmi-tokio --test live --test query_client`. The latter reads and calls what
dbatools does, also on the SQL Server host of `IRONWMI_SQLSERVER_TEST_HOST` if `IRONWMI_SQLSERVER_TEST_DCOM` says that its
firewall lets DCOM in; with `IRONWMI_SQLSERVER_TEST_WRITE=1`, it creates an alias there and deletes it. On
`IRONWMI_SERVICE_TEST_HOST`, it starts and stops the service `RpcLocator`, which does nothing. The live tests of
`ironwmi-events` need `IRONWMI_TEST_EVENTS=1` too: they start processes and write events of their own to the Application log.

## Scope

- Objects: classes and instances in the [MS-WMIO] encoding, CIM types, qualifiers, embedded objects
- Operations: connect to a namespace, WQL queries, get and enumerate objects, put and delete instances,
  execute methods, follow associations, semisynchronous and asynchronous calls, enumerator paging
- Methods that return a job: wait for it, with its progress and its error, or end it, over DCOM and WinRM
- Hyper-V: the state, use of the host, IP addresses and screen of virtual machines, the shutdown and restart of their systems,
  and their checkpoints, over DCOM and WinRM; events when machines change their state; instances as CIM-XML
  text; the nodes of a failover cluster and the machines on them (written from the classes of Windows and their documentation,
  not tried on virtual machines or a cluster yet)
- What Server Manager shows and does, over DCOM and WinRM: an overview of a server; its roles and features, added and removed
  with progress, never with a restart; disks, partitions and volumes; shares, their permissions, sessions and open files. Read on
  a Windows Server, and a share made there; the other changes were tried with the test server only. The features of a Windows
  Server are more than the 500 KB that its WinRM gives by default (`MaxEnvelopeSizekb`): list them over DCOM, or raise it there
  and in `WinRmConnector::with_max_envelope_size`
- DFS, over DCOM and WinRM: namespaces with their settings, administrators, servers, folders, targets with their priority, and
  the accounts that see a folder, listed, created, changed and removed; the replication of a server, with its groups, folders,
  connections and backlog, replicated now or paused. The groups and folders of replication are configured in the directory: WMI
  only reads them. Read on a domain controller; the changes were tried with the test server only. Not covered is what only the RPC protocol of namespaces ([MS-DFSNM]) has: servers before Windows Server 2012, whose WMI lacks
  these classes; the size of the metadata, the GUID and the security descriptor of a namespace or folder; and letting a server read
  its namespaces again at once
- The resources of a file server, over DCOM and WinRM: quotas with their thresholds, their templates and those that new folders
  get; file groups, file screens, their templates and exceptions; storage reports with their schedule. Listed, created, changed
  and deleted; written from the class definitions of Windows Server and tried with the test server only. The settings of the server (mail, intervals
  between notifications, folders of the reports) are read and changed, with a call that sends a test mail; the rules and
  properties of file classification and the file management jobs are only listed
- Windows: restart and shutdown, and reading the registry in its 64-bit or 32-bit view, over DCOM
- Transports: DCOM ([MS-DCOM] over MS-RPC, with `ironmsrpc-dcom` of [ironmsrpc]) and WS-Management ([MS-WSMV], `ironwmi-wsman`, over HTTP
  with WinRM message encryption)
- Authentication: NTLM, Kerberos and Negotiate through [sspi-rs] or, by choice, the SSPI of Windows, packet privacy
- HTTP Digest (RFC 7616, MD5 and SHA-256) for servers of WS-Management that are not Windows, such as Intel AMT, in
  `ironwmi-tokio`, the test server and the proxy: `WinRmConnector::amt`. Tried with the test server only, not on real
  computers yet. The browser client does not have it
- Robust connections of WinRM ([MS-WSMV] 3.1.4.1.39), an option of `ironwmi-tokio`, the test server and the proxy: the answer
  of a request whose connection was lost comes over another one, and the request runs once. Not in the browser client
- A test server for self-tests, and integration tests against Windows

Next:

- Tests of out-of-band management (Intel AMT) on real computers
- Live tests of the classes for inventory, Hyper-V, DNS, Remote Desktop Services, TPM, security products and clusters

## Crates

| Crate | Purpose |
| --- | --- |
| `ironwmi-core` | byte cursors, encode and decode traits, errors (implemented) |
| `ironwmi-wmio` | [MS-WMIO] classes and instances (implemented) |
| `ironwmi-pdu` | [MS-WMI] identifiers, `WBEMSTATUS`, NDR stubs of the login, query and object calls (implemented) |
| `ironwmi-connector` | sans-I/O login, queries, enumerator paging, object and method calls (implemented) |
| `ironwmi-wsman` | sans-I/O [MS-WSMV] messages: envelopes, enumeration, faults, CIM instance XML (implemented) |
| `ironwmi-cli` | `ironwmi` command-line client: query, get, call and watch, and what a server is and has, as text or JSON, over DCOM, WinRM, HTTPS or CredSSP (implemented) |
| `ironwmi-fuzzing` | fuzzing oracles (objects, DCOM and WS-Man responses, the test server), run on stable in CI; cargo-fuzz targets in `fuzz/` |
| `ironwmi-server` | in-memory WMI server for tests, over WinRM (NTLM with message encryption, transfer, enumeration with WQL, methods, events) and, with `dcom`, over DCOM (implemented) |
| `ironwmi-proxy` | WinRM proxy building blocks: terminate, inspect and filter each request (`Policy`), forward with injected credentials (implemented; the client logs in with NTLM, Kerberos, CredSSP, Digest or, if allowed, Basic) |
| `ironwmi-winrm` | runtime-agnostic WinRM client over any `futures` stream (no spawning, timers or blocking), a WebSocket transport as Devolutions Gateway's `/jet/fwd` routes carry it (implemented; builds for wasm32) |
| `ironwmi-async` | runtime-agnostic WMI client over DCOM on `ironmsrpc-async` (JMUX through the gateway, or any `Connect`); the same API as `ironwmi-tokio`'s `WmiClient`, with jobs and Hyper-V, without rows, shutdown and registry (implemented; builds for wasm32) |
| `ironwmi-web` | WMI from the browser (wasm-bindgen) through the gateway: WinRM over `/jet/fwd/tcp` or `/jet/fwd/tls`, DCOM over `/jet/jmux`, with Hyper-V; Kerberos through a KDC proxy with `fetch` (implemented) |
| `ironwmi-tokio` | Tokio client over DCOM (implemented) and over WinRM (feature `winrm`: NTLM, Kerberos, Negotiate or CredSSP with `winrm-credssp`; HTTP with message encryption or HTTPS with `winrm-tls`;
queries, `Get` / `Put` / `Create` / `Delete`, methods) |
| `ironwmi-sqlserver` | the configuration of SQL Server over WMI: services, network protocols, aliases and advanced properties, on either transport (implemented; see its [README](crates/ironwmi-sqlserver/README.md)) |
| `ironwmi-events` | subscriptions to event logs and WMI events that go on after a break, without a silent loss (implemented; see its [README](crates/ironwmi-events/README.md)) |
| `ironwmi` | meta crate: re-exports `ironwmi-tokio` |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
[MS-DFSNM]: https://learn.microsoft.com/openspecs/windows_protocols/ms-dfsnm/
[MS-WSMV]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[ironmsrpc]: ../ironmsrpc
