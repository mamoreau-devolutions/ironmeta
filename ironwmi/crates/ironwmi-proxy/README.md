# ironwmi-proxy

Building blocks for a WinRM (WS-Management) proxy that sits between WMI clients and Windows servers and decides
what goes through, such as a gateway that gives users WMI access to servers without giving them the servers'
credentials.

WinRM protects its messages (message encryption over HTTP, TLS over HTTPS), so a proxy that inspects them
terminates both sides: it authenticates the client as a server would, reads the request, and sends it on a
connection of its own, authenticated with the credentials it holds for that server (credential injection).

- `ironwmi_wsman::inspect::RequestInfo` reads what a request asks: the operation (`Get`, `Enumerate`, a
  method call by name, `Subscribe`, ...), the resource URI with its namespace and class, the selectors, the
  WQL text or association filter, and the method arguments. `fault_envelope` and `access_denied` answer a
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
certificate), and Kerberos with a `KerberosService` in the `ServerConfig` (the proxy's SPN and long-term key;
the `kerberos` test gets a ticket from a real KDC for a domain account's `HTTP/` SPN). The upstream side is a
full `WinRmClient`: HTTP with NTLM, Kerberos or Negotiate (a KDC proxy included), HTTPS (feature `tls`) or
CredSSP (feature `credssp`).

The tests run a client through the proxy to [ironwmi-server](../ironwmi-server), and, when
`IRONWMI_WINRM_SERVER`, `IRONWMI_TEST_USER` and `IRONWMI_TEST_PASSWORD` are set, through the proxy to a
Windows server.

`ProxyHandler` is the same proxy without a listener: `handler.serve(stream, None)` serves a connection on any
Tokio byte stream, such as a client WebSocket that Devolutions Gateway accepted (adapt a `futures` stream with
`ironwmi_server::compat::FuturesIo`). The `gateway` test runs `ironwmi-winrm`'s client over a WebSocket into
a `ProxyHandler` and on to ironwmi-server.

With the `dcom` feature, `dcom::WmiFilter` is an `ironmsrpc_proxy::Filter` for DCOM relays: it reads each WMI
call (`ironwmi_pdu::inspect::WmiCall`: login namespace, WQL, object path and method, class) and asks a
`WmiPolicy` (a closure, or `ReadOnly`). It sees parameters only when stubs are in the clear: in
ironmsrpc-proxy's terminate-and-reoriginate mode, or below packet privacy. Sealed WMI calls are denied
unless `allow_sealed()` is set.
