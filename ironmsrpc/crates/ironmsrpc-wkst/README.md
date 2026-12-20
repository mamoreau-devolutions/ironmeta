# ironmsrpc-wkst

Read-only calls of the Workstation Service Remote Protocol ([MS-WKST], interface `wkssvc` v1.0) on top of
IronMSRPC: `NetrWkstaGetInfo` (level 100) `NetrWkstaUserEnum` (level 1, the logged-on users),
`NetrWkstaTransportEnum` (level 0) and `NetrGetJoinInformation` (the domain or workgroup joined).

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `WkstClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\wkssvc` named
pipe.

```rust,ignore
let wkst = WkstClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![WKSSVC]))?).await?);
let info = wkst.info().await?;
for user in wkst.logged_on_users().await? {
    println!("{}\\{}", user.logon_domain, user.user_name);
}
```

[MS-WKST]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wkst/
