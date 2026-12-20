# ironmsrpc-dssp

The Directory Services Setup Remote Protocol ([MS-DSSP], interface `dssetup` v0.0) on top of IronMSRPC:
`DsRolerGetPrimaryDomainInformation`, which tells the role of a machine (standalone or member workstation or
server, domain controller), whether Active Directory runs on it, and its domain's NetBIOS, DNS and forest names
and GUID.

The stub is a sans-I/O function of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `DsRoleClient` makes the call on an `ironmsrpc-tokio` connection, usually the `\PIPE\lsarpc` named
pipe.

```rust,ignore
let ds = DsRoleClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![DSSETUP]))?).await?);
let role = ds.domain_role().await?;
println!("{:?} of {:?}", role.machine_role, role.domain_name_dns);
```

[MS-DSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dssp/
