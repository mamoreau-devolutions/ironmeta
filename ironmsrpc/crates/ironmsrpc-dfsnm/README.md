# ironmsrpc-dfsnm

Calls of the Distributed File System Namespace Management Protocol ([MS-DFSNM], interface `netdfs` v3.0) on top of
IronMSRPC: the namespaces of a server or a domain, their folders (links), and the targets behind each, with state, time to
live, priority, properties, GUID and security descriptor. It is for servers without the WMI classes of DFS (before Windows
Server 2012), and for what those leave out.

The messages are sans-I/O structures that encode and decode in the transfer syntax (NDR20 or NDR64), for both sides;
with the `tokio` feature (on by default), `DfsClient` makes the calls on an `ironmsrpc-tokio` connection.

```rust,ignore
let ipc = session.tree_connect("IPC$").await?;
let binder = Binder::new(BindConfig::new(vec![NETDFS]))?;
let dfs = DfsClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await?);
for root in dfs.roots(host).collect().await? {
    for entry in dfs.entries(&root.path, Detail::Full).collect().await? {
        println!("{} {:?} {:?}", entry.path, entry.state, entry.targets);
    }
}
```

## Connecting

The service is only at the named pipe `\PIPE\netdfs`, and takes the account of the SMB session. Windows Server refuses a
bind with RPC authentication, so bind without it, and require the encryption of SMB for privacy.

Connect to a server that hosts the namespace. `domain_namespaces` lists those of a domain, and wants a domain controller; the
servers that host one are the targets of its root.

## Reading

`roots`, `domain_namespaces` and `entries` give `Pages`: one call for each page, or all of them with `collect`. A server
whose pages do not advance, or that never ends, gives an error. When there is nothing at all, the server may answer with
`error::NOT_FOUND`.

`Detail` is the level of a call. `Detail::Full` has all but the security descriptor, for which a domain-based namespace must
be in Windows Server 2008 mode (`namespace_version` is 2). What a level does not have is `None` in the `Entry`.

`generation` is another GUID after each change of a domain-based namespace, to see whether reading it again is worth it.

## Changing

Each change is a call of its own; the server makes it in the namespace at once, and there is no way back. The shared folders
themselves always stay.

- Folders: `create_folder` with a first target, `add_target`, `remove_target` (a folder goes with its last one),
  `remove_folder`, and `move_folder`, for one folder or all those below a path.
- `change` a root or a folder, with a `Change`: comment, state, time to live, properties, security descriptor, or all of them
  together. `change_target` with a `TargetChange`: whether clients get it, and its priority.
- Stand-alone namespaces: `create_standalone_namespace` and `remove_standalone_namespace`, on the server that hosts it, with a
  share that is there.
- Domain-based namespaces, since Windows Server 2008: `create_domain_namespace`, `add_root_target` and `remove_root_target`, on
  the server of the target. The object of the namespace in the directory, and who may write to it, is for the caller, over LDAP.
  For older servers there are the messages `AddFtRoot` and `RemoveFtRoot`, which `call` sends: they return the other targets
  of the root that have to know.

The reading calls were tried with Windows. The changes only have been with the test server of this crate.

## Windows and the specification

Tried with a domain controller of Windows Server that hosts a domain-based namespace, reading only:

- `NetrDfsGetSupportedNamespaceVersion` refuses the origin for what server and domain have in common. `supported_versions`
  asks for both and combines them.
- The bind refuses NTLM with `authentication_type_not_recognized`.

## Not here

- `NetrDfsEnum`, which is for one namespace on each server: Windows Server 2003 and later have `NetrDfsEnumEx`.
- `NetrDfsAdd2`, `NetrDfsRemove2` and `NetrDfsSetInfo2`, with which a client names the domain controller to use, and what tells
  servers to read a namespace again or to use another domain controller.
- What clients of a namespace ask to find its targets: that is a referral over SMB ([MS-DFSC]), in IronSMB.

## Filtering

`NETDFS_READS` has the opnums that only read, for the `Policy` of `ironmsrpc-proxy`:

```rust,ignore
let read_only = Policy::new().allow_operations(NETDFS, NETDFS_READS.iter().copied());
```

[MS-DFSNM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsnm/
[MS-DFSC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsc/
