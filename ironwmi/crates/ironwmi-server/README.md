# ironwmi-server

A minimal in-memory WinRM (WS-Management) server for WMI, to test WMI clients end to end without a Windows
machine. It is not a WMI implementation: it serves the instances, methods and events a test puts in its
`Repository`.

- HTTP with NTLM (`Negotiate` scheme, through sspi-rs) and WinRM message encryption; Kerberos with `ServerConfig::with_kerberos(KerberosService::new(&["HTTP", host], key))`: the server
  decrypts service tickets with the principal's long-term key (`KerberosService::aes256_key(password, salt)`),
  over SPNEGO or the `Kerberos` scheme, and authorizes the client principal against `users`
  (`HTTP-SPNEGO-session-encrypted`); unencrypted messages are refused. `KerberosService::from_config` takes an
  sspi-rs `KerberosServerConfig` as it is (re-exported as `ironwmi_server::sspi`), such as one with several
  service keys and a synthetic KDC.
- HTTP Basic, off by default as in WinRM: `ServerConfig::allow_basic` accepts it against `users` (`user`,
  `DOMAIN\user`, `.\user`; the password compared in constant time) over HTTPS, and over HTTP only with
  `allow_unencrypted`, the messages then in clear. Each request carries the credentials.
- CredSSP, off by default as in WinRM: `ServerConfig::with_credssp(CredSspService::new(chain, pkcs8_key))` runs
  the TLS 1.2 session of the `CredSSP` scheme with that certificate (clients do not check it against a CA,
  self-signed is what Windows uses; AES-GCM suites), SPNEGO with NTLM inside it, or raw NTLM as the Windows
  client sends it, then takes the client's delegated credentials, which must be those of one of `users`;
  messages are then sealed with the TLS session (`HTTP-CredSSP-session-encrypted`, in 16 KiB parts), or in
  clear over HTTPS. What the Windows client does is served: its first message, encrypted, in the request that
  delegates the credentials; a record sequence number skipped before it (records are opened by the sequence
  number their explicit nonce gives); envelopes in UTF-16. Checked live with `winrm enumerate` and the CIM
  cmdlets of a Windows 11 client (the proxy's `credssp_standin` example).
- Kerberos inside CredSSP, with `with_kerberos` as well: a client whose SPNEGO token offers Kerberos is
  authenticated by its ticket (sspi-rs authorizes nothing, `CredSspServer::authorizing_kerberos_externally`);
  its principal must name one of `users`, as for HTTP Kerberos, and its delegated credentials (those of its own
  domain account) are not checked. The identity is `AuthMethod::CredSspKerberos`, `user@REALM`. Windows and
  sspi-rs CredSSP clients ask for user-to-user: the acceptor then needs the account of its principal
  (`ServerProperties::user`, so `KerberosService::from_config`), a KDC URL, and
  `KerberosService::with_kdc_client(network_client)` to get its own ticket-granting ticket. Windows asks for
  `WSMAN/<host>` (sspi-rs clients for `HTTP/<host>`): give the configuration both names, in any order (the
  others with `ServerProperties::add_service_key`). Checked live: a Windows 11 client's CIM cmdlets through the
  proxy, with `HTTP/<host>` first and with the gateway's shape (a first name no client asks for),
  and the proxy's `credssp` test (an sspi-rs client, real KDC).
- Resource URIs of the DMTF CIM schema (`http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/<class>`, the
  namespace in the `__cimnamespace` selector), which the CIM cmdlets send, are those of the WMI class.
- The verified client reaches the `Service` as a `ClientIdentity` (`user`, `domain` or Kerberos realm, and
  `method`: `AuthMethod::Basic`, `Ntlm`, `Kerberos`, `CredSsp` or `CredSspKerberos`) through `Service::session_for`, which by default calls
  `Service::session` with `ClientIdentity::name()` (`DOMAIN\user`, `user` or `user@REALM`).
- HTTPS (`WinRmServer::start_tls`, rustls with aws-lc-rs): NTLM bound to the certificate (the server checks the
  client's `tls-server-end-point` channel binding hash), messages in clear inside TLS.
  `ServerConfig::requiring_channel_binding` also refuses NTLM without a binding, as Windows with
  `CbtHardeningLevel` `Strict`.
- WS-Transfer `Get`, `Put`, `Create` and `Delete`, selected by matching selectors against properties
  (`Repository::set_keys` gives the selectors of the reference `Create` returns).
- WS-Enumeration `Enumerate` (plain, or with a WQL filter: `SELECT * | props FROM Class [WHERE condition]`, the
  projection as `w:XmlFragment`), optimized or not, `Pull` and `Release`. Conditions: `OR`, `AND`, `NOT`,
  parentheses, `= <> != < <= > >=` (numbers compared as numbers when both sides are, text case-insensitively),
  `[NOT] LIKE` with `%`, `_` and `[sets]`, `IS [NOT] NULL`, `ISA`, paths into embedded instances, string,
  number, `TRUE`, `FALSE` and `NULL` literals; an invalid query is `WBEM_E_INVALID_QUERY`. The server does not
  know property types: a numeric-looking string property compares as a number, where WMI compares strings.
- Class definitions: `Get` on the `cim-xml` schema resource returns the CIM-XML `<CLASS>` given to
  `Repository::add_class`, so that clients can type values (and its key qualifiers declare the keys), with
  the properties and methods it inherits from the superclasses the repository defines (`PROPAGATED="true"`,
  each member naming its `CLASSORIGIN`), as WinRM gives them (`Repository::class_definition`).
- Association queries (DSP0227 8.2 filter): instances with reference properties are associations; the
  server answers associators (filtered by association class, role, result class and result role) and
  references (by result class and role) of the object in the filter.
- `EnumerateObjectAndEPR` / `EnumerateEPR` enumeration modes for WQL queries: endpoint references from the
  class keys (reference keys as nested endpoint references).
- `Identify`: unauthenticated with the `WSMANIDENTIFY: unauthenticated` header (no security profiles), and on
  authenticated connections (with them), as WinRM.
- Lost connections, for client tests: `ServerConfig::idle_timeout` closes idle connections (as HTTP.sys,
  after 2 minutes by default),
  `requests_per_connection` answers with `Connection: close` and closes after that many requests.
  A connection that the server closes ends its sending half first, and is read until the client closes it too, for five
  seconds at most: closed at once, a socket would be reset, and a slow client lose the last answer.
- Methods (`{resource URI}/{method}` actions) through `Repository::on_method` handlers.
- WS-Eventing `Subscribe` with pull delivery: events queued with `Repository::raise_event` go to the
  subscriptions whose query selects them (`TargetInstance ISA 'Class'` and conditions on `TargetInstance.Prop`
  included); a `Pull` with no
  event answers `w:TimedOut` at once. `Unsubscribe` takes the identifier in reference properties, as WinRM.

```rust,ignore
let mut repository = Repository::new();
repository.add("root\\cimv2", Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("Test OS".into())));
let server = WinRmServer::start(ServerConfig::with_user("alice", "secret"), repository).await?;
let client = WinRmClient::connect_ntlm(&server.address().to_string(), credentials, "root\\cimv2").await?;
```

`Responder` is the sans-I/O part: request envelope in, response envelope out.

With the `dcom` feature, `WmiDcomServer` serves the same repository over DCOM ([MS-WMI]) on a local port
(ironmsrpc-server, NTLM): `NTLMLogin` to a namespace that holds instances or classes, then `IWbemServices`
`GetObject` (instances by path, classes from `add_class` with their method signatures), `ExecQuery` (the same
WQL, associations, `__NAMESPACE`), `CreateInstanceEnum`, `CreateClassEnum`, `ExecMethod` (the `on_method`
handlers, output typed by the class; `on_method_with_context` handlers also get the properties of the call's
`IWbemContext` as text, as a provider reads `__ProviderArchitecture`; over WinRM, the `wmi:` and `wmiarray:`
options of the request, as Windows makes its context of them), `PutInstance` (`WBEM_FLAG_CREATE_ONLY` / `UPDATE_ONLY`),
`DeleteInstance`, `PutClass`, `DeleteClass`, `OpenNamespace` and `ExecNotificationQuery` (the `raise_event`
events of the namespace; `Next` answers `WBEM_S_TIMEDOUT` at once when there is none), synchronously or with
`IWbemCallResult` (whose `GetResultString` gives the path of the instance a `PutInstance` wrote, and
`WBEM_E_INVALID_OPERATION` after another call; `PutInstanceAsync` sends that path with its final `SetStatus`).
Enumerators page through `Next` or the network-optimized `IWbemWCOSmartEnum`, and support
`Skip`, `Reset` and `Clone` (not on forward-only enumerations, as WMI). Class and instance enumerations are
deep unless `WBEM_FLAG_SHALLOW`. `IWbemRefreshingServices` adds objects and enumerations to a refresher:
the classes `add_class` defines are refreshed by `IWbemRemoteRefresher::RemoteRefresh`, the others are left
to the client (`WBEM_REFRESH_TYPE_NON_HIPERF`). The asynchronous forms of the calls (`ExecQueryAsync`,
`GetObjectAsync`, ...) run at once and a task delivers their results to the client's `IWbemObjectSink`
(`Indicate` in batches of 16, then `SetStatus`), calling it back without authentication at the resolver
address and port its OBJREF names; `ExecNotificationQueryAsync` delivers events until `CancelAsyncCall`. `IEnumWbemClassObject::NextAsync`
delivers the next page to the sink (`WBEM_S_FALSE` when the enumeration ends first; an event enumerator waits
for the count). `QueryObjectSink`
returns a sink whose indicated instances are raised as events of the namespace. The login object answers
`EstablishPosition` (`LocaleVersion` 1), `RequestChallenge` and `WBEMLogin` (`WBEM_E_NOT_SUPPORTED`) as the
spec says, records `IWbemLoginClientID::SetClientInfo` (`WmiDcomServer::client_infos`) and answers
`IWbemLoginHelper::SetEvent`; `WbemBackupRestore` keeps backups in memory by file name (`backups`), restores
them (only with `WBEM_FLAG_BACKUP_RESTORE_FORCE_SHUTDOWN`; the `IWbemServices` of earlier logins then fault
with `WBEM_E_INVALID_NAMESPACE`), and pauses (`is_paused`; a second `Pause` or `Resume` is
`WBEM_E_INVALID_OPERATION`). Clients
reach the object resolver on the server's port rather than 135. `wmi_dcom_server` gives the `DcomServer` alone,
for a caller's own RPC server.

```rust,ignore
let server = WmiDcomServer::start(ServerConfig::with_user("alice", "secret"), repository).await?;
let dcom = DcomClient::new("127.0.0.1", credentials).with_resolver_port(server.address().port());
let client = WmiClient::connect_with(dcom, Login::new("root\\cimv2")).await?;
```

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

`KdcProxyServer` is a KDC proxy ([MS-KKDCP]) for tests: it takes `KDC-PROXY-MESSAGE`s POSTed over HTTP or
HTTPS (`start_tls` with a certificate chain), relays the Kerberos message inside to a KDC over TCP, and counts
what it relayed, so a test can check that a client went through it.

[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

`serve_connection` serves one connection on any Tokio byte stream, for a server or proxy fed by something else
than its own listener (a WebSocket that a gateway accepted, say); `compat::{TokioIo, FuturesIo}` adapt
streams between Tokio and `futures`. `JetForwarder` stands in for Devolutions Gateway's `/jet/fwd/tcp` route:
a WebSocket server that checks the association token, dials the target and copies bytes both ways.
`JmuxForwarder` (feature `dcom`) stands in for `/jet/jmux`: it serves the JMUX protocol on the WebSocket, with
flow control both ways, and sends every channel to one host name, whatever the port, to a `WmiDcomServer`
(which answers as both the object resolver and the object exporter); `JmuxInMemory` is the same without a port, for
tests. The `gateway_standin` example runs both
servers behind both stand-ins for clients in other processes, such as ironwmi-web's tests in Node.js
(`cargo run -p ironwmi-server --features dcom --example gateway_standin`).
