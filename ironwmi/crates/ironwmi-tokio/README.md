# ironwmi-tokio

Tokio driver for IronWMI: WMI over DCOM ([MS-WMI]), through the DCOM client of `ironmsrpc-tokio`
(activation, OXID resolution, pinging) and the sans-I/O sequence of `ironwmi-connector`.

```rust,ignore
let client = WmiClient::connect("server", Credentials::new("DOMAIN\\user", "password"), "root\\cimv2").await?;
for os in client.query_instances("SELECT * FROM Win32_OperatingSystem").await? {
    println!("{:?}", os.get("Caption"));
}
client.close().await?;
```

`WmiClient::exec_query` (and `instance_enum`) returns a `QueryResults` to read page by page, through the
network-optimized enumerator (`IWbemWCOSmartEnum`) when the server offers it (`QueryResults::is_smart`;
`WmiClient::set_smart_enum(false)` turns it off), else through `IEnumWbemClassObject::Next`. Objects:
`get_object`, `get_class`, `get_instance`, `instances`, `put_instance`, `delete_instance`, `put_class`,
`delete_class`, `classes` / `class_enum`, `open_namespace` (a client for a child namespace on the same
connection), `exec_notification_query` (an `EventSubscription` whose `next_events` waits for events), and
`exec_method`:

```rust,ignore
// By name: the class is fetched once per client and the input parameters filled from `args`.
let output = client
    .call_method("Win32_Process", "Create", [("CommandLine", CimValue::String("notepad.exe".into()))])
    .await?;

// Or step by step:
let class = client.get_class("Win32_Process").await?;
let mut input = class.method("Create").and_then(|m| m.input_parameters()).expect("Create");
input.set("CommandLine", CimValue::String("notepad.exe".into()))?;
let output = client.exec_method("Win32_Process", "Create", Some(input)).await?;
```
 WinRM (WS-Management) is the `winrm` feature, below.

Semisynchronous calls (`get_object_semisync`, `exec_method_semisync`, `put_instance_semisync`,
`delete_instance_semisync`) return a `PendingCall` (an `IWbemCallResult`) whose `object`, `string` and
`status` wait up to a timeout for the result; `open_namespace_semisync` returns a `PendingNamespace`, whose
`client` waits for the `WmiClient` of the namespace.

`query_object_sink` returns the server's `IWbemObjectSink` (`ObjectSink::indicate`, `set_status`), through
which a client raises events in the namespace. `Login::with_client_info(machine, process_id)` sends `IWbemLoginClientID::SetClientInfo` before the login, as
Windows clients do (the server only logs it; a failure is ignored). `WmiBackupRestore` activates
`WbemBackupRestore`: `backup` and `restore` (with `WBEM_FLAG_BACKUP_RESTORE_FORCE_SHUTDOWN`, which ends every
client's connection) take a path on the server, and `pause` / `resume` (`IWbemBackupRestoreEx`, when
`is_extended`) hold the repository in a consistent state while it is copied. They need an administrator.

Asynchronous calls (feature `async-calls`): `call_async` starts any `*Async` method of `IWbemServices`
(`ironwmi_pdu::AsyncCall`), `exec_query_async` a query, with an `IWbemObjectSink` the client hosts. The server
calls the sink back with the results (`Indicate`) and the final status (`SetStatus`); the `AsyncOperation`
returns them as `SinkEvent`s (`next`), all at once (`finish`, an error status as an error), or stops the call
(`cancel`, `CancelAsyncCall`). `QueryResults::next_async` and `EventSubscription::next_async`
(`IEnumWbemClassObject::NextAsync`) deliver the next page of an enumeration to a sink the same way. The sinks live on a callback server of the client (ironmsrpc-server, object
resolver and exporter) that accepts unauthenticated calls only, on the local address that reaches the server
(`set_callback_address`) and a free port (`set_callback_port`). Windows (Server 2025) fails such a call at once
with `RPC_S_SERVER_UNAVAILABLE` (0x800706BA) when the address of the sink has a port, without a connection, and connects to port
135 when it has none ([MS-DCOM] 3.2.4.1.2.2). So against Windows, `set_callback_port(135)` is needed, on a client that is not
Windows (whose RPCSS holds 135 on all addresses) and that the server reaches through the firewalls. The server must also accept
to call back without authentication: `AllowAnonymousCallback` = 1 and `UnsecAppAccessControlDefault` = 0 in its
`HKLM\SOFTWARE\Microsoft\WBEM\CIMOM`, otherwise it calls back only as its machine account.

```rust,ignore
let (objects, status) = client.exec_query_async("SELECT * FROM Win32_Service").await?.finish().await?;
```

`WmiClient::set_context` sets the `IWbemContext` sent with every call whose request has none, for example
`__ProviderArchitecture` 32 to reach the 32-bit view of the registry through `StdRegProv`.

With the `winrm` feature, `WinRmClient` talks WS-Management on port 5985 with message encryption,
authenticated with NTLM, Kerberos or Negotiate (the package of the `Credentials`; Kerberos needs the server's
FQDN). `connect_https` (feature `winrm-tls`) uses port 5986 with a `rustls::ClientConfig` you supply, and
`connect_credssp` (feature `winrm-credssp`) authenticates with CredSSP, delegating the credentials to a server that
authenticated with Kerberos; `WinRmConnector::allow_ntlm_delegation` allows NTLM too, which does not prove the name of the
server. Besides
`query`, the client does `get`, `put`, `create`, `delete` and `invoke`, `subscribe` / `next_events` / `unsubscribe` receive events, and `query_typed` / `invoke_typed`
type values with the class definition (`class_schema`). `set_options` sends options with every request, such as
the WMI context as `wmi:` options (`WsOption::wmi_int("__ProviderArchitecture", 32)` selects the 32-bit
provider, as an `IWbemContext` does over DCOM). For one call, `with_context` of either client takes a `WbemContext`, with
arrays as Windows sends them: `client.with_context(Some(&new_context().with("LocalPort", vec!["1433"].into()))).create(..)`.

```rust,ignore
let mut client = WinRmClient::connect("server", Credentials::new(user, password), "root\\cimv2").await?;
for os in client.query("SELECT * FROM Win32_OperatingSystem").await? {
    println!("{:?}", os.text("Caption"));
}
```

Kerberos reaches the KDC given by the `kdc_url` of the `Credentials`: `tcp://` or `udp://`, or a KDC proxy
([MS-KKDCP], `https://gateway.example.com/KdcProxy` or `http://`) over DCOM and on every WinRM path
(Negotiate, Kerberos, CredSSP); `WmiClient::connect_with_kdc_proxy` takes the same settings for DCOM. `WinRmConnector` sets how the proxy is reached (`KdcProxyConfig`: the CA certificate to trust it
through, a timeout, a response size cap); over HTTPS the WinRM TLS settings are used by default. System roots
are not loaded; `https://` proxies need the `winrm-tls` feature. With `SspiBackend::System`, Windows asks the KDC or the proxy
itself: it takes the `https://` URL of a proxy whose certificate the machine trusts, no other, and none of these settings.

```rust,ignore
let credentials = Credentials { kdc_url: Some("https://gateway/KdcProxy".into()), ..credentials };
let client = WinRmConnector::http("server.example.com", credentials)
    .with_kdc_proxy(KdcProxyConfig { ca_certificate: Some(ca), ..KdcProxyConfig::default() })
    .connect("root\\cimv2")
    .await?;
```

[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

Connecting takes at most 30 s and each DCOM call 60 s: `connect_with_timeouts` and `set_request_timeout` change that.
`Error::hresult` gives the Windows error code of any failure, such as `0x800706BA` for a server that cannot be reached.
`Error::cim_status` and `Error::message_id` give the `StatusCode` and `MessageId` of Windows' `CimException`, such as
`CimStatus::INVALID_CLASS` (5) and `HRESULT 0x80041010`. The status is the same over both transports, the message id is not. For
an instance that does not exist, or exists already, the status over WinRM is that of DCOM, where Windows' client gives 0.

Its live test runs with `--features winrm` when `IRONWMI_WINRM_SERVER`, `IRONWMI_TEST_USER` and
`IRONWMI_TEST_PASSWORD` are set; the Kerberos test also needs `IRONWMI_TEST_KDC` (`tcp://kdc:88`) and an FQDN (it also goes through an in-test KDC proxy relaying to that
KDC, over HTTP and HTTPS; a real KDC proxy such as KPSSVC with `IRONWMI_TEST_KDC_PROXY`
(`https://server/KdcProxy`) and `IRONWMI_TEST_KDC_PROXY_CA`, its CA certificate file), the HTTPS test
(`--features winrm-tls`) `IRONWMI_WINRM_HTTPS_SERVER`, and the CredSSP test (`--features winrm-credssp`, CredSSP
enabled on the server) `IRONWMI_WINRM_CREDSSP=1`.

The `winrm_wql` example (`--features winrm`) runs a query over WinRM.

The `wql` example runs a query and prints each instance with its properties:

```sh
IRONWMI_SERVER=host IRONWMI_USER='DOMAIN\user' IRONWMI_PASSWORD=... \
    cargo run -p ironwmi-tokio --example wql -- "SELECT * FROM Win32_OperatingSystem"
```

Live tests (`tests/live.rs`: a query, paging, `Win32_Process.Create` and `Terminate`, `PutInstance` and
`DeleteInstance` of a system environment variable, `CreateInstanceEnum`, the smart enumerator, a context
selecting the 32-bit registry provider, semisynchronous calls, `PutClass` / `DeleteClass` in a
throwaway namespace, `OpenNamespace` with `CreateClassEnum`, a process creation event, relative paths
with concurrent calls on one client, and `call_method`) run when `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER` and `IRONWMI_TEST_PASSWORD`
are set.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
