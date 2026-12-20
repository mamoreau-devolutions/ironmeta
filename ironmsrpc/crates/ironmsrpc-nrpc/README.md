# ironmsrpc-nrpc

The Netlogon Remote Protocol ([MS-NRPC], interface `logon` v1.0) methods that need no Netlogon secure channel,
on top of IronMSRPC: `DsrGetDcNameEx2` (the DC locator), `DsrGetSiteName` and `DsrEnumerateDomainTrusts`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `NetlogonClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\netlogon`
named pipe of a domain member or controller.

```rust,ignore
let netlogon = NetlogonClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![NETLOGON]))?).await?);
let dc = netlogon.get_dc_name(None, None, dc_flags::DIRECTORY_SERVICE_REQUIRED | dc_flags::RETURN_DNS_NAME).await?;
println!("{} at {} in {}", dc.name, dc.address, dc.dc_site_name);
```

[MS-NRPC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/
