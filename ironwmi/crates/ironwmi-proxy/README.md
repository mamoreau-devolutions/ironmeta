# ironwmi-proxy

Building blocks for a WinRM (WS-Management) proxy that sits between WMI clients and Windows servers and decides
what goes through, such as a gateway that gives users WMI access to servers without giving them the servers'
credentials.

WinRM protects its messages (message encryption over HTTP, TLS over HTTPS), so a proxy that inspects them
terminates both sides: it authenticates the client as a server would, reads the request, and sends it on a
connection of its own, authenticated with the credentials it holds for that server (credential injection).

- `ironwmi_wsman::inspect::RequestInfo` reads what a request asks: the operation (`Get`, `Enumerate`, a
  method call by name, `Subscribe`, ...), the resource URI with its namespace and class, the selectors, the
  WQL text or association filter, the method arguments, and the options with the WMI context Windows makes of
  them (`RequestInfo::wmi_context`: `__ProviderArchitecture`, a provider's options). `fault_envelope` and `access_denied` answer a
  refused request; `replace_text` rewrites one at a path of element names (the WQL text, the `a:To` address), the element
  `RequestInfo` read, never a decoy in a comment.
- `ironwmi_tokio::WinRmClient::forward` sends an envelope as it is and returns the response as it is.
- `WinRmProxy` puts them together over the HTTP and NTLM layer of
  [ironwmi-server](../ironwmi-server): a `Policy` decides on each request (`Allow`, `Deny` with a reason,
  `Rewrite`) and may change each response, and an `Upstream` gives the server and credentials for each
  authenticated user. Each client connection gets its own server connection, which reconnects as
  `WinRmClient` does.

```rust,ignore
use ironwmi_proxy::{Decision, WinRmProxy};
use ironwmi_wsman::inspect::Operation;

let upstream = WinRmConnector::http("server.example.com", server_credentials);
let read_only = |user: &str, request: &RequestInfo, _envelope: &str| {
    if request.operation.is_read_only() {
        Decision::Allow
    } else {
        Decision::Deny(format!("{user} may only read"))
    }
};
let proxy = WinRmProxy::bind(address, ServerConfig::with_user("alice", "proxy password"), upstream, read_only).await?;
```

The client side authenticates with NTLM against the accounts of the `ServerConfig` (ironwmi-server's
acceptor), over HTTP with message encryption or over HTTPS (`bind_tls`, NTLM bound to the proxy's
certificate), Kerberos with a `KerberosService` in the `ServerConfig` (the proxy's SPN and long-term key, or
`KerberosService::from_config` with an sspi-rs `KerberosServerConfig`; the `kerberos` test gets a ticket from a
real KDC for a domain account's `HTTP/` SPN and runs both, and the configuration Devolutions Gateway builds:
several service keys, an acceptor identity and an in-process KDC URL the acceptor never calls), and Basic when `ServerConfig::allow_basic` is set
(over HTTPS, or HTTP with `allow_unencrypted`), and CredSSP with `ServerConfig::with_credssp` (the `credssp`
test: a CredSSP client through the proxy, with responses of several sealed parts; the `credssp_standin` example
for a Windows client, checked live with `winrm enumerate` and `New-CimSession -Authentication CredSsp`; Kerberos
inside CredSSP with `with_kerberos` too, live in the `credssp` test and with a Windows client through the example). The upstream side is a full `WinRmClient`: HTTP with NTLM,
Kerberos or Negotiate (a KDC proxy included) and its own message encryption, HTTPS (feature `tls`) or CredSSP
(feature `credssp`): each side's messages are decrypted and encrypted with that side's security context.

The proxy hands the identity it verified to the `Upstream` as a `ClientIdentity` (re-exported with
`AuthMethod` and `KerberosService`): `Upstream::connector_for(&identity)` picks the server and the credentials
to inject for that account, domain or realm, and method; by default it calls `Upstream::connector` with
`identity.name()`. Policies get the same name. The `identity` test checks the identities of NTLM (with and
without a domain) and Basic clients, and that Basic is refused when not enabled or over HTTP without
`allow_unencrypted`.

The tests run a client through the proxy to [ironwmi-server](../ironwmi-server), and, when
`IRONWMI_WINRM_SERVER`, `IRONWMI_TEST_USER` and `IRONWMI_TEST_PASSWORD` are set, through the proxy to a
Windows server.

`ProxyHandler` is the same proxy without a listener: `handler.serve(stream, None)` serves a connection on any
Tokio byte stream, such as a client WebSocket that Devolutions Gateway accepted (adapt a `futures` stream with
`ironwmi_server::compat::FuturesIo`). The `gateway` test runs `ironwmi-winrm`'s client over a WebSocket into
a `ProxyHandler` and on to ironwmi-server.

When the caller routes the upstream itself (Devolutions Gateway's `/jet/cleanpath`: the target it selected, its
agent tunnels, its audit), the proxy does not dial:

- `handler.serve_over(client, None, upstream)` forwards over `upstream`, a connection to the server the caller
  opened. `UpstreamStream::plain(tcp)` is a TCP-level stream, over which the proxy runs what the connector says
  (plain HTTP with message encryption, the TLS handshake of `WinRmConnector::https`, or CredSSP);
  `UpstreamStream::tls(stream, Some(certificate))` is one the caller already ran TLS on (port 5986), to whose
  certificate the proxy binds the authentication. A supplied connection that is lost is replaced only by the
  connector's dialer (`WinRmConnector::with_dialer`), never by a TCP connection of the proxy's own.
- `handler.serve_dialing(client, None, dial)` takes every connection from `dial`, a closure returning a future of
  an `UpstreamStream`: the first, at the client's first request, and those replacing a lost one (the server
  closes idle connections).

The connector the `Upstream` gives still names the server (SPN `HTTP/server`, TLS server name) and holds the
credentials the proxy authenticates with (NTLM or Kerberos with a KDC proxy URL, CredSSP); its port is not
dialed. `WinRmConnector::connect_over` and `with_dialer` do the same for a client. The `streams` test covers
plain and TLS streams, TLS run by either side, a lost stream, and a dialer that replaces one.

[tests/hyperv_policy.rs](tests/hyperv_policy.rs) is a sample policy for Hyper-V over WinRM: users see the virtual machines, and
some of them may start and stop them. [tests/server_manager_policy.rs](tests/server_manager_policy.rs) is one, over WinRM and
DCOM, for those who may look at a server but not change it: `ReadOnly` with the methods that only read.

With the `dcom` feature, `dcom::WmiFilter` is an `ironmsrpc_proxy::Filter` for DCOM relays: it reads each WMI
call (`ironwmi_pdu::inspect::WmiCall`: login namespace, WQL, object path, method and its arguments, class) and asks a
`WmiPolicy` (a closure, or `ReadOnly`). It reads the calls of `IWbemLevel1Login`, `IWbemServices`,
`IWbemRefreshingServices` (whose targets a class policy must see too), `IWbemBackupRestore(Ex)` (none
read-only) and `IWbemObjectSink::Indicate` (the classes of the objects delivered: events raised through the
sink of `QueryObjectSink`, which is not read-only, or the results of an asynchronous call). It sees parameters only when stubs are
in the clear: in ironmsrpc-proxy's terminate-and-reoriginate mode, or below packet privacy. Sealed WMI calls
are denied unless `allow_sealed()` is set. The filter also reads the call's `IWbemContext`
(`ironwmi_pdu::inspect::call_context`) and asks `WmiPolicy::call_in_context`, which by default asks `call`:
a policy that decides on `__ProviderArchitecture` or a provider's options implements it. The arguments of a method are those
that the client gives, with the types that it says, and `None` when they cannot be read: a policy lets through the ones it
knows. [ironwmi-async/tests/hyperv.rs](../ironwmi-async/tests/hyperv.rs) has the sample policy for Hyper-V over DCOM.

`ReadOnly` and `DeniedClasses` are policies for both transports (`Policy` and `WmiPolicy`), and a pair of
policies is a policy (the first refusal wins): `(ReadOnly, DeniedClasses::new(["Win32_Process"]))` lets only
reads through and refuses every request that names `Win32_Process`, as its resource, in an object path, in its
WQL (`FROM`, `ISA`, `ASSOCIATORS OF`) or as a refresher target (`RequestInfo::classes`, `WmiCall::classes`). A
request whose class the proxy cannot read (an object it cannot decode, a resource URI that is not a WMI class's,
a query it cannot parse) is refused by a `DeniedClasses` that denies any class, and the refusal logged; with no
class denied, everything goes through.
