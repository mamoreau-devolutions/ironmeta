# ironmsrpc-tokio

The Tokio driver of IronMSRPC, on top of `ironmsrpc-connector` and `ironmsrpc-dcom`:

- `TcpTransport` (`ncacn_ip_tcp`), `PipeTransport` (`ncacn_np`, SMB named pipes through ironsmb-tokio,
  feature `smb`, on by default) and `http::HttpTransport` (`ncacn_http`, RPC over HTTP v2 through an RPC proxy
  or straight to the server's endpoint);
- `RpcClient`: bind (with sspi-rs authentication, Kerberos steps on a blocking thread), alter_context, calls;
- `epm`: endpoint resolution through the endpoint mapper;
- `dcom::DcomClient`: activation, ORPC calls, `QueryInterface`, `RemRelease`, and a background task that pings
  the live objects.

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

[MS-RPCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpch/
