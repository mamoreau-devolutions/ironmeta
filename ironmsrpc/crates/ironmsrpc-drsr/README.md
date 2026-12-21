# ironmsrpc-drsr

The calls of the Directory Replication Service Remote Protocol ([MS-DRSR], interface `drsuapi` v4.0) that do
not replicate, on top of IronMSRPC: `IDL_DRSBind` and `IDL_DRSUnbind`, `IDL_DRSCrackNames` (translate names
between distinguished, `DOMAIN\user`, UPN, canonical, GUID and SID forms) and `IDL_DRSDomainControllerInfo`
(the domain controllers of a domain, their sites and roles).

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `DrsClient` makes the calls on an `ironmsrpc-tokio` connection. Domain controllers serve `drsuapi` on
a dynamic TCP port, found through the endpoint mapper, and require an authenticated binding.

```rust,ignore
let rpc = epm::connect_tcp_mapped(dc, DRSUAPI, sspi_binder(BindConfig::new(vec![DRSUAPI]), &credentials, &format!("host/{dc}"))?).await?;
let drs = DrsClient::new(rpc);
let binding = drs.bind().await?;
let dn = drs.crack_names(&binding, name_format::NT4_ACCOUNT, name_format::FQDN_1779, &[r"CONTOSO\alice"]).await?;
let dcs = drs.domain_controllers(&binding, "contoso.com").await?;
drs.unbind(&binding).await?;
```

`READ_ONLY_OPNUMS` lists the `drsuapi` methods that only read and do not replicate, for a gateway's policy
(ironmsrpc-proxy's `Policy::allow_operations`): `IDL_DRSGetNCChanges` (`OPNUM_GET_NC_CHANGES`) is left out with
everything that starts or changes replication and every write.

[MS-DRSR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/
