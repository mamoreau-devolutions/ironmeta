# ironmsrpc-server

An MS-RPC server for testing clients without a Windows machine ([C706], [MS-RPCE]), connection-oriented
(`ncacn_ip_tcp`, `ncacn_http`, or any byte stream such as a named pipe):

- `ServerConnection`, sans I/O: the bind (presentation contexts in NDR20 and NDR64, bind time feature
  negotiation, fragment sizes, association groups), the legs of the authentication (bind, then auth3 for NTLM or
  alter_context for SPNEGO), alter_context to add interfaces, request reassembly, packet integrity and privacy
  with or without header signing, responses split into fragments, faults, bind_nak;
- `SspiAuthenticator`: NTLM (`RPC_C_AUTHN_WINNT`) and SPNEGO with NTLM (`RPC_C_AUTHN_GSS_NEGOTIATE`) for a list
  of users, with sspi-rs; other security packages plug in through `Authenticator`;
- `KerberosService` (a service principal and its AES256 key, given or derived from the account's password):
  with `SspiAuthenticator::with_kerberos`, Kerberos (`RPC_C_AUTHN_GSS_KERBEROS`) and SPNEGO whose client offers
  Kerberos first are accepted. A ticket is not enough: the client, named `user@REALM`, must be one of the users. A user
  without a domain is of the service's own realm only: the same name in a realm that it trusts is someone else. Name
  the realm with `with_realm` when the key is given. SPNEGO clients that start with NTLM still get NTLM;
- `Service`: the server side of an interface, one call at a time on the request stub; `Services` dispatches by
  interface. Operations with pipes can stream instead (`streams`, `call_streaming`, with the Tokio driver):
  they read the request's stub data as it arrives (`StubInput`, decoded with `ironmsrpc_ndr::StreamDecoder`)
  and write the response's as it is produced (`StubOutput`), each side waiting when the other lags;
- `epm::EndpointMapper`: `ept_map` for the endpoints registered with it;
- `PipeEndpoint` and `PipeServer`: the server end of a named pipe, sans I/O. An SMB server hands each open's
  `PipeServer` what the client wrote (whole PDUs or pieces of them) and sends back its messages, one per PDU;
  ironsmb-server's `PipeHandler` has that shape. With the `tokio` feature, streaming operations run on a thread
  of their own as their request is written, and the write of the request's last fragment returns once the
  whole response is queued (a pipe READ that waits is answered only after a write);
- `dcom::DcomServer`: a DCOM object resolver and object exporter on the same server. It activates the
  `ComClass`es registered with it (`RemoteCreateInstance`), answers `ResolveOxid2`, `SimplePing`, `ComplexPing`
  and `ServerAlive`, `IRemUnknown` and `IRemUnknown2` (`RemQueryInterface`, `RemAddRef`, `RemRelease`), and
  dispatches ORPC calls by IPID to the `ComObject`s, past the `ORPCTHIS` and before the `ORPCTHAT`. Objects live
  until their last reference is released, or until no client pings them: a ping set not pinged for three ping
  periods (`PING_TIMEOUT`, 6 minutes, or `set_ping_timeout`) is dropped, and the objects no set holds and not
  called in that time are reclaimed, on the next DCOM call or `collect_unpinged` ([MS-DCOM] 3.1.2.6);
- `Server` (feature `tokio`, on by default): serves TCP connections (`spawn_local`, `serve_tcp`), RPC over HTTP v2
  virtual connections (`spawn_local_http`, `serve_http`), RPC over HTTP through itself as the RPC proxy
  (`spawn_local_rpc_proxy`, `serve_rpc_proxy`, authenticating the HTTP connections with an `RpcProxyChannels`
  that `SspiAuthenticator` can back: it offers `Negotiate` and `NTLM`), any byte stream or any ironmsrpc-tokio
  transport; or a test's own connections in memory (`connect_in_memory`, `connect_http_in_memory`,
  `connect_rpc_proxy_in_memory`).

```rust,ignore
let services = Services::new(vec![Arc::new(EndpointMapper::new()), Arc::new(MyService)]);
let authenticator = SspiAuthenticator::new("SERVER", vec![User::new("alice", "EXAMPLE", "password")]);
let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
let (address, _task) = Server::new(services, config).spawn_local().await?;
```


[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
