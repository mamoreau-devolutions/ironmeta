# ironmsrpc-srvs

Calls of the Server Service Remote Protocol ([MS-SRVS], interface `srvsvc` v3.0) on top of IronMSRPC: `NetrShareEnum`
and `NetrShareGetInfo` (levels 1, 2 and 502, which has the security descriptor), `NetrServerGetInfo` (level 101),
`NetrRemoteTOD`, and, for administrators, `NetrSessionEnum` (levels 10 and 502: who is connected, from where, for how
long), `NetrConnectionEnum` (level 1: the tree connections to a share or of a client) and `NetrFileEnum` (level 3: the
open files and pipes), `NetrFileClose` and `NetrSessionDel` to close them, and to manage shares `NetrShareAdd` (level 2,
or 502 with a security descriptor and a limit of users), `NetrShareSetInfo` (levels 1004, 1006 and 1501: the remark, the
limit of users, the security descriptor) and `NetrShareDel`.

`disk_shares` lists only the shared directories, and leaves out printers and `IPC$`. A server that refuses the list
gives an `Error::Status` with `error::ACCESS_DENIED`.

`SRVSVC_READS` and `SRVSVC_ACTIONS` have the opnums that read and those that act, for the `Policy` of `ironmsrpc-proxy`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `SrvsClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\srvsvc` named pipe.

```rust,ignore
let srvs = SrvsClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![SRVSVC]))?).await?);
for share in srvs.enum_shares(1).await? {
    println!("{} {:#x} {}", share.name, share.share_type, share.remark);
}
```

[MS-SRVS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/
