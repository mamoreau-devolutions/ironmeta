# ironmsrpc-tokio

The Tokio driver of IronMSRPC, on top of `ironmsrpc-connector` and `ironmsrpc-dcom`:

- `TcpTransport` (`ncacn_ip_tcp`), `PipeTransport` (`ncacn_np`, SMB named pipes through ironsmb-tokio,
  feature `smb`, on by default) and `http::HttpTransport` (`ncacn_http`, RPC over HTTP v2 through an RPC proxy
  or straight to the server's endpoint), and the server side of `ncacn_http` for test servers and proxies:
  `http::HttpChannels` pairs the IN and OUT connections of v2 virtual connections into an `HttpServerTransport`,
  `http::accept_v1` serves v1, and `http::RpcProxyChannels` is an RPC proxy's side of the client's channels
  (with HTTP authentication through an `http::HttpAuthenticator`); `http::ProxyAuth` authenticates the client to
  a proxy with NTLM, SPNEGO or Kerberos, and `HttpTransport::connect_proxy` recycles the channels of
  long-lived virtual connections;
- `RpcClient`: bind (with sspi-rs, or Windows' own SSPI by choice, on a blocking thread), alter_context, calls,
  and streaming calls (`start_call`) whose request and response go fragment by fragment, for pipes;
- `epm`: endpoint resolution through the endpoint mapper;
- `dcom::DcomClient`: activation, ORPC calls, `QueryInterface`, `RemRelease`, and a background task that pings
  the live objects; `DcomClient::unauthenticated` (or `with_auth_level(AuthLevel::NONE)`) binds without
  authentication, for servers and object sinks that allow it; `DcomClient::with_connector` opens its connections
  with a `Connector`, such as a tunnel or a server in memory, instead of TCP;
- `smb_credentials` (feature `smb`): the credentials of an RPC connection for the SMB session of its named pipe, with
  the same choice of security library;
- `kdc_proxy` (feature `kdc-proxy`, on by default): Kerberos through a KDC proxy ([MS-KKDCP]). A KDC URL such as
  `https://gateway.example.com/KdcProxy` in `Credentials::kdc_url` works for every bind (`sspi_binder`,
  `DcomClient`): `KdcNetworkClient` POSTs the `KDC-PROXY-MESSAGE`s sspi-rs makes on the Tokio runtime, over
  rustls with the aws-lc-rs provider, checking the proxy against the system's roots and an optional extra CA,
  with a time-out and a cap on the response size (`KdcProxyOptions`; pass a client with
  `sspi_binder_with` or `DcomClient::with_network_client`). `tcp://` and `udp://` URLs still go straight to the
  KDC. With `smb`, the feature also turns on ironsmb's KDC proxy support for the SMB session of named pipes
  (ironsmb's own client, with the system's roots).

`KdcNetworkClient` is also an `AsyncNetworkClient`, for the asynchronous binds of `ironmsrpc-async` on a Tokio
runtime: KDC proxy requests are awaited, direct KDC requests run on a blocking thread.

`tests/kdc_proxy.rs` runs an MS-KKDCP proxy in the test that forwards to a KDC over TCP: an HTTPS round trip
with a test CA everywhere, and against a Windows server a Kerberos bind with the KDC reached only through the
proxy, over HTTP and HTTPS (`IRONMSRPC_TEST_KDC` names the KDC, by default the server). With `IRONMSRPC_TEST_KDC_PROXY` and
`IRONMSRPC_TEST_KDC_PROXY_CA`, it also binds through a real KDC proxy (the Windows KDC Proxy service), trusting
only the given root (`KdcProxyOptions::exclude_system_roots`), and checks that the bind fails without it.

```rust,ignore
use ironmsrpc_tokio::connector::Credentials;
use ironmsrpc_tokio::dcom::DcomClient;

let dcom = DcomClient::new("server", Credentials::new("DOMAIN\\user", "password"));
let object = dcom.activate(clsid, iid).await?;
let stub = ironmsrpc_tokio::dcom_pdu::orpc_request(&ironmsrpc_tokio::dcom::orpc_this(), |e| {
    e.write_value(&argument)
})?;
let response = object.call(opnum, &stub).await?;
object.release().await?;
```

[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
[MS-RPCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpch/
