# Architecture

ironwmi follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. Both transports are implemented: DCOM (full) and
WS-Management over HTTP (queries, `Get`, method calls; behind the `winrm` feature of `ironwmi-tokio`).

```text
ironwmi (meta) ──► ironwmi-tokio ──► ironwmi-connector ──► ironwmi-pdu ──► ironwmi-wmio ──► ironwmi-core
                         │                   │                   │
                         │                   └───────────────────┴──► ironmsrpc-dcom ──► ironmsrpc-ndr
                         ├──► ironmsrpc-tokio (DCOM)
                         └──► ironwmi-wsman (WS-Management, feature `winrm`) ──► ironwmi-wmio
```

- `ironwmi-wsman`: sans-I/O WS-Management messages ([MS-WSMV]): SOAP envelopes, WS-Transfer, WS-Enumeration
  with the WQL dialect, method calls, faults, CIM instance XML mapped to `CimValue`, and the
  `multipart/encrypted` framing of WinRM message encryption. XML through `quick-xml`.
- `ironwmi-core`: `ReadCursor` / `WriteBuf`, the encode and decode traits and their errors.
- `ironwmi-wmio`: the [MS-WMIO] encoding: class and instance parts, heaps, qualifier sets, CIM values.
  It has no dependency on DCOM, so it was built first.
- `ironwmi-pdu`: the [MS-WMI] CLSIDs, IIDs, opnums and flags, `WbemStatus`, `BSTR`, and the request and
  response stubs (after the ORPC headers of `ironmsrpc-dcom`) of `IWbemLevel1Login::NTLMLogin`,
  `IWbemServices::ExecQuery` and `IEnumWbemClassObject::Next`, and of the synchronous object calls
  (`GetObject`, `ExecMethod`, `PutInstance`, `DeleteInstance`, `CreateInstanceEnum`, `CreateClassEnum`):
  `[in, out]` object pointers sent as a pointer to a NULL pointer, `ppCallResult` NULL unless the call is
  semisynchronous (`RETURN_IMMEDIATELY`), and `pCtx` an optional `WbemContext` (IWbemContextBuffer custom
  marshaling, [MS-WMI] 2.2.13). Also the `IWbemCallResult` calls, `PutClass` / `DeleteClass`, and the smart
  enumerator: `GetSmartEnum`, `IWbemWCOSmartEnum::Next` and `ObjectArrayDecoder`, which keeps the class parts
  of an enumeration by class ID to complete `WBEMOBJECT_INSTANCE_NOCLASS` objects of later pages. `IWbemClassObject` pointers are custom
  OBJREFs (unmarshaler CLSID `4590F812-...`) whose object data is an [MS-WMIO] `EncodingUnit`:
  `class_object_from_interface` decodes it.
- `ironwmi-connector`: the sans-I/O steps of a session, each a request builder and a response parser that
  maps `WBEMSTATUS` failures to `Error::Wbem`: `Login` (namespace to `//./root/...`, returns the
  `IWbemServices` OBJREF), `Query` (WQL, `WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY`, returns
  the enumerator OBJREF) and `QueryEnumeration` (paging state: `WBEM_S_FALSE` ends it, `WBEM_S_TIMEDOUT`
  continues it), and `GetObject`, `ExecMethod`, `PutInstance`, `DeleteInstance` and `InstanceEnum`. It
  never touches a socket or a COM object.
- `ironwmi-tokio`: `WmiClient` drives those steps over the `DcomClient` and `ComObject` of
  `ironmsrpc-tokio`: activation, then `ComObject::call` with each stub, and `ComObject::unmarshal` of each
  returned OBJREF (the objects share the connection of the login). It releases the login object after
  `NTLMLogin`, the enumerator after its last page, and `IWbemServices` in `close`. Enumerations query
`IWbemFetchSmartEnum` on the enumerator and page through `IWbemWCOSmartEnum` when the server offers it,
falling back to `IEnumWbemClassObject::Next`; `QueryResults::{reset, skip, try_clone}` call the enumerator's
`Reset`, `Skip` and `Clone` (which WMI refuses on forward-only enumerations). `WmiClient::refresher` queries
`IWbemRefreshingServices` on `IWbemServices`: a `Refresher` adds objects (by path or template) and
enumerations, keeps the class of each template (`ironwmi_connector::RefresherState`), and reads the entries the
server refreshes with one `IWbemRemoteRefresher::RemoteRefresh`, decoding each `RefreshedSingleInstance` with
that class (`InstancePart::decode_refreshed`). Windows sends it as an instance part without its length, flags
and class name, but with the `InstPropQualSetFlag` and a heap with its `HeapLength`, which the list of [MS-WMI]
2.2.19 leaves out. Entries the server cannot refresh (`WBEM_REFRESH_TYPE_NON_HIPERF`) are read with `GetObject`
and `CreateInstanceEnum`. Windows serves the remote refresher from `WmiPrvSE.exe`, on a dynamic port of its own:
a firewall must let it in, as it lets `winmgmt` in. Semisynchronous calls return a `PendingCall` wrapping the
`IWbemCallResult`; `open_namespace_semisync` returns a `PendingNamespace`, whose `client` reads
`GetResultServices` into the `WmiClient` of the namespace. `WinRmClient` (feature `winrm`) is the WS-Management
  transport (see WinRM below).
- `ironwmi-sqlserver`: the classes of `root\Microsoft\SQLServer\ComputerManagementNN`, on top of `ironwmi-tokio` and its two
  transports. It has no protocol of its own.
- `ironwmi-events`: subscriptions that connect again after a break, over `ironmsrpc-even6` for the event logs and over the two
  transports of `ironwmi-tokio` for WMI. It is a crate of its own so that `ironwmi-tokio` does not bring the event log. The
  position in a log is that of the last event that the caller got, with its time. The server is asked to go on after it
  without the strict flag, which starts at the oldest event when that one is gone; the subscription then reads the record of
  the position again, and the oldest one, to say what is missing.

## ironwmi-wmio

The encoding is a resolved object model, not a mirror of the wire layout:

- `object`: `EncodingUnit`, `ObjectBlock` (flags, decoration, `Encoding::Class` / `Encoding::Instance`),
  `InstanceNoClass`. Embedded objects (object values, method signatures) recurse through
  `ObjectBlock::decode_embedded`, with a depth limit (`MAX_DEPTH`).
- `budget`: heap references can share strings, arrays, qualifier sets and embedded objects, so what an object
  decodes to is bounded (`MAX_DECODED_BYTES`), and so is what all the objects of a message do (`PageBudget`).
- `class`: `ClassPart` (header, derivation list, qualifier set, PropertyLookupTable, NdTable, ValueTable,
  class heap), `Property`, `NdFlags`, and the methods part (`Method`, method heap).
- `instance`: `InstancePart` (NdTable, values, instance qualifier set, per-property qualifier sets, instance
  heap), decoded against the class part that precedes it.
- `qualifier`: `Qualifier`, `QualifierFlavor` and qualifier sets.
- `cim`: `CimType` / `CimValue`, and the EncodedValue codec shared by ValueTables, qualifiers and arrays.
- `heap`: `HeapReader` resolves `HeapRef`s, dictionary references and NULL references; `HeapBuilder` packs
  items in the order Windows uses (class name, class qualifiers, each property's name, PropertyInfo and
  qualifier items, then default values; instance class name, values, qualifiers; per method: name,
  signatures, qualifier set). Items that contain references (PropertyInfo, heap qualifier sets, arrays) are
  reserved, then patched once the items they reference are pushed.
- `string`: Encoded-String (compressed or UTF-16) and the string dictionary.

A decoded `ClassPart` keeps its octets, its ValueTable layout and a copy of itself; encoding compares the
class with that copy and writes the octets back when they are equal. Windows accepts an instance from a
client only if its class part matches its own encoding of the class (with the zero slack at the end of its
heap), which this makes the default for instances spawned from a class received from the server.

On decoding, ValueTable entries are read at the offsets of the PropertyInfo blocks; on encoding, values are
packed in declaration order, which is also the index of the NdTable. Instance values follow the
PropertyLookupTable order of their class. Known vectors are the examples of [MS-WMIO] 3, 3.1 and 3.2
(`tests/vectors`).

## DCOM

DCOM itself ([MS-DCOM]: activation, OXID resolution, `IRemUnknown`, pinging) lives in ironmsrpc as
`ironmsrpc-dcom`, so that other DCOM interfaces can use it too.

## WinRM

`WinRmClient` (feature `winrm` of `ironwmi-tokio`) keeps one HTTP/1.1 connection to port 5985. It
authenticates on empty POSTs with the package of the credentials: NTLM (raw tokens under the `Negotiate`
scheme), Kerberos (`Kerberos` scheme, SPN `HTTP/fqdn`) or SPNEGO (`Negotiate`), through its own context of
sspi-rs, or of Windows' SSPI (`HttpSecurity` of `ironwmi-winrm`: no DCE style, unlike RPC), and completes mutual authentication with the token of the
final response. It then sends every envelope sealed with that context in a `multipart/encrypted` body
(`application/HTTP-SPNEGO-session-encrypted`, or `HTTP-Kerberos-session-encrypted` for raw Kerberos), as WinRM requires when unencrypted traffic is not allowed.
Queries use `Enumerate` with `w:OptimizeEnumeration` and then `Pull` until `EndOfSequence`. Values arrive as
text; `Value::to_cim` types them from a `CimType`, and date-times are converted to the DMTF form that DCOM
returns.

`connect_https` (feature `winrm-tls`, rustls with aws-lc-rs) uses port 5986 with a caller-supplied
`rustls::ClientConfig`; TLS then protects the messages and they are sent as plain SOAP after authentication. The authentication
carries the `tls-server-end-point` channel binding of the server certificate (SHA-256, or the SHA-384 / SHA-512
of its signature algorithm), as WinRM's `CbtHardeningLevel` `Strict` requires.
The client also does WS-Transfer `Create`, `Put` and `Delete`.

`class_schema` fetches a class definition in CIM-XML ([MS-WSMV] 3.1.4.1.38) once per client;
`query_typed` and `invoke_typed` use it to type values (one-element arrays included), as DCOM does from the
class part.

Embedded instances in input parameters are written as DSP0230 says (`xsi:type="q:Class_Type"` with the
properties in the namespace of the class's resource URI), and method calls carry the
`msftwinrm:UsePreciseArrays` option that PowerShell's CIM cmdlets send: without it, WMI answers "invalid
parameter" (21) for any embedded instance. This was found by comparing with the CIM cmdlets' requests in the
WinRM analytic log; MS-WSMV does not document the option.

`associators` and `references` enumerate with the association filter of the WS-Management CIM binding
(DSP0227 8.2, `b:AssociatedInstances` / `b:AssociationInstances` around the object's endpoint reference),
which WinRM supports on CIM resource URIs ([MS-WSMV] 3.1.4.1.13) and which `Get-CimAssociatedInstance` uses.
WinRM's WQL dialect also accepts `ASSOCIATORS OF` and `REFERENCES OF` queries; the filter needs no object
path quoting.

A client keeps how it connected (`Connector`: server, port, credentials, transport), so it can open and
authenticate a new connection: before a request when the last one failed, timed out, got `Connection: close`, more
octets than its answer or an encrypted answer that cannot be read, and when the server closed the connection since (HTTP.sys drops idle connections after
2 minutes), which a read that does not wait tells before each request. One that is idle for 100 s
(`WinRmConnector::with_idle_timeout`) is replaced too, so that no request crosses such an end. A request that was sent whole is never
sent again: a connection that closes before the response may have carried one that the server processed, and a
method must not run twice. Requests wait at most the operation timeout plus 30 s (`set_timeout`), TCP
connections and TLS handshakes 30 s.

`WinRmConnector::with_robust_connections` gets the answer of a request whose connection was lost ([MS-WSMV] 3.1.4.1.39,
`ironwmi_wsman::robust`). Each request then has an `OperationID`; a server that can do this puts it in its answers,
which the clients of a connector learn, for WMI and for shells apart. When the connection is lost after a request was
sent, the client closes it (Windows holds the answer back while the old connection is open), and sends the same request
with the same `OperationID`, now with `mustUnderstand="true"`, over another connection, until 185 s after the first
time. Windows keeps an answer for 195 s after the connection is lost, and runs a request that it does not know, so
asking later could run it twice. A connection that brought such an answer is not used again: with the next request on
it the server would forget the `OperationID`, and run the lost request if that arrives later. Without an answer, the
request fails with the first error. As seen on Windows Server, the answers of WMI requests and of a shell's `Command`,
`Send` and `Receive` are kept; creating a shell, `Signal`, `Delete` and `Release` run again. The client asks again only
for the former (`Repeatable`), and never while it does not know that the server can do it.
Two limits: the connection must break, as one that only goes silent makes the request time out; and a request that was not
sent yet, because its connection cannot be opened, fails at once.

Texts cross WinRM as Windows writes them, not as XML has it: CR, LF and tab as they are, both ways. Windows reads no
character reference: `&#13;` would be five characters of the value (checked on Windows). A proxy
refuses requests with one, as its policy would judge another text than the one that Windows gets.

`query_with_references` asks for `EnumerateObjectAndEPR` (DSP0226 8.7, [MS-WSMV] 3.1.4.1.17): WMI gives
each instance's endpoint reference, also for projections and singletons, so object paths need no class
definition. A reference-valued key comes as a nested endpoint reference (DSP0226 5.1.2.2); the selectors
of `Reference` are text, so it is kept as the object path it names (`xml::parse` refuses references nested
deeper than 4 levels, as each doubles the escapes of the path).

`identify` (no credentials, `WSMANIDENTIFY: unauthenticated`) and `WinRmClient::identify` send the DSP0226
`Identify` request; WinRM answers the first with its stack version only, and the second with its OS
version and the enabled security profiles ([MS-WSMV] 3.1.4.1.23).

Event queries use WS-Eventing with pull delivery (`subscribe`, `next_events`, `unsubscribe`): WinRM returns
the subscription manager's `Identifier` in WS-Addressing reference properties, without a resource URI, so
`Unsubscribe` goes to the subscription's own resource URI with that identifier as a header.

`connect_credssp` (feature `winrm-credssp`) runs CredSSP ([MS-CSSP]): a TLS 1.2 session driven through
memory buffers (rustls) whose records travel base64 in `CredSSP` authorization headers, the CredSSP exchange
of sspi-rs inside it (SPNEGO, `pubKeyAuth` with the server certificate's public key, then the delegated
credentials), and then message encryption with that TLS session (`HTTP-CredSSP-session-encrypted`, parts of at
most 16 KiB, `multipart/x-multi-encrypted` when there are several). The certificate is not checked against a CA:
the `pubKeyAuth` binding ties it to the server that authenticated, as for RDP. With Kerberos, that server also proved its
name; with NTLM it did not, so the credentials are delegated after NTLM only with `allow_ntlm_delegation`. Its key is 1024-bit RSA, which only PKCS #1 v1.5
verifies, so the client offers PKCS #1 and ECDSA signature schemes only.

CredSSP stays on TLS 1.2, so it has no post-quantum key exchange (TLS 1.2 has no ML-KEM groups). Windows'
CredSSP answers TLS 1.2 even to a client offering TLS 1.3 (seen on a Windows 11 host whose HTTPS listener
does negotiate TLS 1.3), and the `HTTP-CredSSP-session-encrypted` framing takes the 16-octet AEAD tag of a
TLS 1.2 record as the message's signature: a TLS 1.3 record's trailer is 17 octets (the inner content type),
which no Windows peer would agree on. HTTPS (`connect_https`, and the server's and proxy's `start_tls` /
`bind_tls`) uses rustls' aws-lc-rs defaults: TLS 1.3 with the hybrid X25519MLKEM768 group first, falling back
to classical groups and to TLS 1.2 with peers that lack them.

[IronRDP]: https://github.com/Devolutions/IronRDP
[MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
[MS-CSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/

### KDC proxy

sspi-rs asks its network client for every KDC exchange (Windows' SSPI does its own, also with a KDC proxy: `system-sspi`). For `http(s)://` KDC URLs it hands over a
`KDC-PROXY-MESSAGE` ([MS-KKDCP]) to POST. `kdc::KdcNetwork` makes that POST on a thread of its own with a
current-thread runtime, since sspi-rs calls it synchronously from inside an authentication step that runs on the
caller's runtime (which may be a current-thread one); `tcp://` and `udp://` go to ironmsrpc's `KdcClient`.
The connector keeps the `KdcProxyConfig`, so reconnects use it too; for DCOM the same client is given to
ironmsrpc's `DcomClient::with_network_client`, which uses it for every RPC bind. Over HTTPS without an explicit CA the
WinRM TLS settings are reused, as the proxy is often the same gateway. No system roots are loaded, so that no
new dependency is needed; the in-test `KdcProxyServer` of ironwmi-server relays to a real KDC for live tests.

[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

### Test server

`ironwmi-server` serves an in-memory `Repository` over WinRM, so that `WinRmClient` is tested end to end in CI
(`ironwmi-tokio/tests/winrm_server.rs`) without Windows. The sans-I/O `Responder` turns request envelopes into
response envelopes (WS-Transfer, WS-Enumeration with a WQL subset, methods through handlers, pull-mode
WS-Eventing); the tokio part does HTTP, the `Negotiate` exchange and message encryption with sspi-rs. WinRM
clients send raw NTLM under the `Negotiate` scheme, so the acceptor is raw NTLM when the first token is an NTLM
message and SPNEGO otherwise. sspi-rs checks the NTLMv2 response with the user name and domain of its
credentials handle, so before the AUTHENTICATE message the server puts there those of the message (with the
password of the matching account). Over HTTPS the acceptor gets the `tls-server-end-point` bindings of the
server certificate, so the NTLM check of the client's channel binding hash is tested too. sspi-rs refuses
only a wrong hash; with `ServerConfig::require_channel_binding` the server also refuses an NTLM
AUTHENTICATE message without one (`MsvAvChannelBindings` absent or zero), as Windows does when
`CbtHardeningLevel` is `Strict`. sspi-rs also checks the `Bnd` field of a Kerberos authenticator checksum
against the same bindings and refuses a wrong one, or a missing one when the client announced channel binding
(`KERB_AP_OPTIONS_CBT`); `require_channel_binding` does not yet refuse a Kerberos authenticator without any.

The HTTP and authentication layer answers through a `Service` / `Session` pair: the repository's `Responder` is
one session per connection, and `WinRmServer::bind_service` puts anything else behind the same layer.

With `ServerConfig::robust`, that layer keeps the requests that have an `OperationID` (see WinRM above) in a
`RobustConnections` table, by the authenticated client and the id. The request runs in a task of its own, which goes on
when its connection is lost, and its answer is kept for 195 s from then on, for at most 64 lost requests of a client. A
client that comes back gets, in chunks, an `Acknowledge` at once and then the answer. As in Windows, the last
connection that asks gets it, and the next request over a connection tells that the client has the answer of the one
before. From then on the server keeps only the `OperationID`, for 195 s and at most 16384 in all: a request that was on
its way when its connection was lost, and arrives now, is refused, unless it says that it is repeated. The server sends
no `Keepalive` in between. Without the option, a request with `mustUnderstand="true"` is refused: it may have run. The
service never sees an `OperationID`, and one in its answer is removed, with or without the option: a proxy does this
with its client and with its server apart, each side when it is turned on (`ServerConfig::with_robust_connections`,
`WinRmConnector::with_robust_connections`).

With the `dcom` feature the same repository is served over DCOM ([MS-WMI]), so that the DCOM clients
(`ironwmi-tokio/tests/dcom_server.rs`, `ironwmi-async/tests/dcom_server.rs`) and the WMI filter of
ironwmi-proxy on ironmsrpc-proxy's relay are tested without Windows too. `WmiDcomServer` is an ironmsrpc-server
`Server` (object resolver, NTLM through `SspiAuthenticator`) whose `DcomServer` has one class,
`WbemLevel1Login`; every other object is exported by the call that returns it (`DcomServer::export` from inside
`ComObject::call`): `NTLMLogin` and `OpenNamespace` export an `IWbemServices` of the namespace, queries and
enumerations an `IEnumWbemClassObject` holding their results (or, for `ExecNotificationQuery`, taking the
namespace's events as `Next` is called), semisynchronous calls an `IWbemCallResult` holding the finished result.
Those interfaces are declared to the `DcomServer`, or clients could not alter their context to them. Objects
are built as WMIO from the repository: typed by the CIM-XML class when there is one (methods carry their
`__PARAMETERS` signatures, so `call_method` works), strings otherwise; input objects go back through
`ironwmi_wsman::Value::from_cim_in`. WQL, associations, keys, method handlers and events are the WinRM side's.
Every enumerator also implements `IWbemFetchSmartEnum`: its `IWbemWCOSmartEnum` shares the enumerator's
position and encodes pages with `ironwmi_pdu::ObjectArrayEncoder` (each class whole once, then instances
without it). Enumerations keep their objects, so `Skip`, and `Reset` and `Clone` when not forward-only, are
positions in that list. `PutClass` turns the WMIO class back into CIM-XML (types, keys, `CIMTYPE` classes of
references and embedded objects, method parameters with `In` / `Out`) for `Repository::add_class`, and
`DeleteClass` removes the class, its subclasses and their instances. `CreateClassEnum` and `CreateInstanceEnum`
are deep unless `WBEM_FLAG_SHALLOW`, and queries select the instances of subclasses, as WMI does; classes carry
their `__DERIVATION` and, over DCOM, the properties and methods they inherit (flagged inherited, with their
class of origin, the parent part holding the superclass), as Windows encodes them. Every `IWbemServices` also implements `IWbemRefreshingServices`: the classes the
repository defines are refreshed by one `IWbemRemoteRefresher` per refresher id (exported again for each answer,
so that releasing one reference keeps the others), and the others are `WBEM_REFRESH_TYPE_NON_HIPERF`.

Asynchronous calls ([MS-WMI] 3.1.1.1.3) turn the roles around: the client hosts an `IWbemObjectSink` and the
server calls it. `ironwmi-tokio`'s `async-calls` feature runs an ironmsrpc-server `DcomServer` on the client (an
object resolver and exporter on one port, no authenticator) and exports each sink there, its OBJREF's
`saResAddr` naming that address and port; the `*Async` request carries the OBJREF, and the sink forwards
`Indicate` and `SetStatus` to the `AsyncOperation` through a channel; `IEnumWbemClassObject::NextAsync`
pages an enumeration to a sink the same way. The test server's `*Async` methods compute
their result as the synchronous ones and a spawned task calls the sink back with ironmsrpc-tokio's
`DcomClient::unauthenticated` (it unmarshals the sink with `ResolveOxid2` on the named resolver, calls it on
the exporter and releases it). Windows calls back as its machine account first, which the client cannot accept, and without
authentication only when its registry allows it. It resolves on 135,
the resolver's well-known endpoint ([MS-DCOM] 3.2.4.1.2.2). Seen on Windows Server 2025: with a port in `saResAddr`, the
`*Async` call fails at once with `RPC_S_SERVER_UNAVAILABLE` and no connection is tried; without one, the RPCSS of the server
connects to 135 of that address before the call returns. A client on Windows cannot host sinks for it, as its own RPCSS listens
on 135 of all addresses and lets nobody share it. The callbacks themselves, after the resolution, are untested against Windows:
that takes a client that is not Windows, whose port 135 the server reaches.
A proxy inspects the `*Async` calls as their synchronous forms (same leading parameters), so the class and
read-only policies apply to them; `CancelAsyncCall` names no target.

`IWbemLoginClientID::SetClientInfo` goes on the login object before `NTLMLogin` when the `Login` carries client
information, and its failure does not stop the login (the interface is optional). `WmiBackupRestore` (tokio and
runtime-agnostic) is a separate activation of `WbemBackupRestore`. The proxy reads its calls (`WmiCall::Backup`,
`Restore`, `PauseServer`) and none is read-only: a backup writes a file on the server, a restore replaces the
repository and a pause holds it. Nor is `WmiCall::QueryObjectSink`, whose sink lets the client raise events;
`WmiCall::Indicate` then gives the classes of those events (and of an asynchronous call's results), so a class
policy refuses events of a denied class.
Against Windows 11 (build 26100), an `Indicate` on that sink, with an instance of a temporary
`__ExtrinsicEvent` subclass that no event provider registers, ended the WMI service (an unhandled C++
exception); the live test that does it is opt-in (`IRONWMI_TEST_OBJECT_SINK`). The test server snapshots
its repository for a backup and counts restores, so that the `IWbemServices` of earlier logins fail as the
spec's deleted namespace connections do.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

## Gateway and browser

WinRM is the browser path ([docs/gateway-and-wasm.md](../docs/gateway-and-wasm.md)): a WebSocket to the
gateway's `/jet/fwd/tcp/{id}` (port 5985: HTTP with WinRM message encryption) or `/jet/fwd/tls/{id}` (port
5986: the gateway does TLS, so the client speaks plain HTTP without message encryption). On `/jet/fwd/tls` the
client never sees the certificate, so `Target::end_point_hash` gives the binding instead: the
`tls-server-end-point` hash, which for a certificate signed with SHA-256, SHA-1 or MD5 is its SHA-256
thumbprint, the `cert_thumb256` the gateway token pins. A certificate signed with SHA-384 or SHA-512 needs that
hash, which the thumbprint cannot give. Without it, a server whose `CbtHardeningLevel` is `Strict` refuses the
authentication; tested live against Windows set to `Strict`, with NTLM and with Kerberos through a KDC proxy.

- `ironwmi-winrm` is a second WinRM client, generic over a `futures` `AsyncRead + AsyncWrite` stream that the
  caller opens. Nothing in it spawns, sleeps or blocks; timeouts and reconnection are the caller's. Its
  authentication drives sspi-rs's generator itself and sends each KDC request through a `KdcSender` that may
  await (`fetch` in a browser; `Blocking` wraps a native `NetworkClient`). Its `websocket` module frames a
  byte stream in binary WebSocket messages as the gateway does (pings answered, Close as EOF), with client
  and server handshakes, for native clients and for a gateway stand-in.
- `ironwmi-web` (wasm-bindgen) opens the WebSocket with `gloo-net`, whose stream implements the `futures`
  traits, and runs `ironwmi-winrm` over it. Kerberos goes only through a KDC proxy (the gateway's
  `/jet/KdcProxy/{token}`); `tcp://`/`udp://` KDC URLs are refused. It enables getrandom's `wasm_js`
  backends for sspi-rs and picky; the wasm tree has no aws-lc-rs, ring or Tokio (ironwmi-tokio stays out).
- `ironwmi_server::JetForwarder` stands in for `/jet/fwd/tcp` in tests: it checks the token before the
  upgrade, dials the target and copies bytes both ways.

`ironwmi-tokio`'s `WinRmClient` keeps TLS, CredSSP, timeouts and reconnection on Tokio, and shares
`ironwmi-winrm`'s HTTP security context (NTLM, Kerberos, Negotiate, channel bindings, sealing).

DCOM takes the same path through `ironmsrpc-async`: `ironwmi-async`'s `WmiClient` is `ironwmi-tokio`'s DCOM
client made generic over a `Connect` (which opens the object resolver's port 135 and the object exporter's
dynamic port) and driven by `ironwmi-connector`'s sans-I/O calls. In a browser, `ironwmi-web`'s
`WmiDcomSession` opens one JMUX WebSocket to the gateway (`/jet/jmux`) and each port is a channel of it; the
JMUX driver runs with `spawn_local`, and the caller pings (`DcomClient::ping`) to keep the objects alive.
Natively, a `Connect` over TCP, or through ironmsrpc-proxy's relay with `ironwmi-proxy`'s `WmiFilter`, runs
the same client (the live tests of `ironwmi-async`).

## Proxy

WinRM protects its messages (message encryption over HTTP, TLS over HTTPS), so a proxy that inspects requests
terminates both sides. The pieces are separate so that a gateway can take only those it needs:

- `ironwmi_wsman::inspect` (sans-I/O): `RequestInfo::parse` reads the operation, resource URI (namespace and
  class), selectors, WQL text or association filter, method name and arguments of a request envelope;
  `fault_envelope` / `access_denied` build the refusal; `replace_text` rewrites a text element in place
  (the rest of the envelope is forwarded byte for byte).
- `WinRmClient::forward` sends an envelope as it is and returns the response as it is, faults included, with
  the client's reconnects.
- `ironwmi-proxy`: a `Session` per client connection that checks each request with a `Policy`
  (`Allow` / `Deny` / `Rewrite`, and a look at each response), rewrites `a:To`, and forwards on a
  `WinRmClient` that `Upstream` builds for the authenticated user, with the proxy's credentials for the
  server (credential injection). The server connection opens at the first request, so a refused first request
  costs no upstream authentication.

Over DCOM, `ironwmi_pdu::inspect::WmiCall::decode` is the counterpart of `RequestInfo` for an RPC relay that
sees the stubs in the clear (ironmsrpc-proxy's terminate-and-reoriginate mode): from the interface, the
opnum and the request stub it reads the login namespace, the WQL text, the object path and method name, or the
class of an enumeration or of the object put. A DCOM proxy also has to follow activation and OXID resolution
across connections, which belongs to ironmsrpc. `ironwmi-proxy`'s `dcom::WmiFilter` (feature `dcom`) plugs it into
ironmsrpc-proxy as a `Filter` with a `WmiPolicy`; sealed calls, which it cannot read, are denied unless allowed
explicitly.

`ProxyHandler` is the proxy without a listener: `serve(stream)` takes any Tokio byte stream, such as the
WebSocket of a client that Devolutions Gateway accepted (`ironwmi_server::compat::FuturesIo` adapts a
`futures` stream), as `ironwmi_server::serve_connection` does for any `Service`. `serve_over(stream, cb, upstream)` and
`serve_dialing(stream, cb, dial)` also take the upstream from the caller (a connection it opened, or a dialer of
`UpstreamStream`s), so that a gateway routes it through its own connection to the target it selected; the proxy
authenticates over it as over its own (`WinRmConnector::connect_over`), and never dials the connector's port.

Client-side authentication is ironwmi-server's acceptor: NTLM against the accounts of the `ServerConfig`, and
Kerberos with a `KerberosService` (the service principal's name and long-term key, the way the gateway's
synthetic KDC or a domain account with the SPN issues tickets): a raw Kerberos token (`Kerberos` scheme,
`HTTP-Kerberos-session-encrypted` bodies) or SPNEGO offering Kerberos, authorized from the ticket's client
principal against the configured users, with one replay cache for all connections. A user without a domain, or with a
NetBIOS one (that of the `ServerConfig`), is a client of the service's own realm (`KerberosService::with_realm`, or the account of the sspi-rs
configuration): the same name in a trusted realm is someone else. The `kdc` crate of sspi-rs
issues only `TERMSRV/<host>` tickets, so a synthetic KDC for WinRM's `HTTP/<host>` needs a change there; the
tests use a domain account with the SPN.

