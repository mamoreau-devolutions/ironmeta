# ironmsrpc-srvs

Calls of the Server Service Remote Protocol ([MS-SRVS], interface `srvsvc` v3.0) on top of IronMSRPC:
`NetrShareEnum` and `NetrShareGetInfo` (levels 1 and 2), `NetrServerGetInfo` (level 101), `NetrRemoteTOD`, and,
for administrators, `NetrSessionEnum` (levels 10 and 502: who is connected, from where, for how long),
`NetrConnectionEnum` (level 1: the tree connections to a share or of a client) and `NetrFileEnum` (level 3: the
open files and pipes), `NetrFileClose` and `NetrSessionDel` to close them, and to manage shares `NetrShareAdd` (level 2), `NetrShareSetInfo` (level 1004, the
remark) and `NetrShareDel`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `SrvsClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\srvsvc` named pipe.

```rust,ignore
let srvs = SrvsClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![SRVSVC]))?).await?);
for share in srvs.enum_shares(1).await? {
    println!("{} {:#x} {}", share.name, share.share_type, share.remark);
}
```

[MS-SRVS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/
