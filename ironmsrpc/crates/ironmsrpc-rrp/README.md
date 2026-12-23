# ironmsrpc-rrp

The Windows Remote Registry Protocol ([MS-RRP], interface `winreg` v1.0) on top of IronMSRPC: `OpenLocalMachine`,
`OpenUsers`, `OpenClassesRoot`, `OpenCurrentUser`, `OpenCurrentConfig`, `BaseRegOpenKey`, `BaseRegCloseKey`,
`BaseRegQueryInfoKey`, `BaseRegEnumKey`, `BaseRegEnumValue`, `BaseRegQueryValue`, `BaseRegGetKeySecurity` (the
self-relative security descriptor, as bytes) and `BaseRegGetVersion`, and to change the registry `BaseRegCreateKey`
(volatile or not), `BaseRegSetValue`, `BaseRegDeleteValue`, `BaseRegDeleteKey` and `BaseRegFlushKey`, with `RegValue`
for the common value types.

`delete_tree` deletes a key with its subkeys, and `rename_value` renames a value: the protocol has neither, so they are
several calls, and another client may see what is between them. The protocol cannot delete a symbolic link:
`delete_tree` neither follows nor changes one, and fails with its path; the keys deleted before it stay deleted. To open
a link itself, `open_key_with_options` takes `key_options::OPEN_LINK`.

`WINREG_READS` and `WINREG_ACTIONS` have the opnums that read and those that act, for the `Policy` of `ironmsrpc-proxy`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `RegistryClient` makes the calls on an `ironmsrpc-tokio` connection over the `\PIPE\winreg` named
pipe, which the RemoteRegistry service serves (it starts on demand on Windows Server).

```rust,ignore
let reg = RegistryClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![WINREG]))?).await?);
let hklm = reg.open_local_machine(access::MAXIMUM_ALLOWED).await?;
let key = reg.open_key(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", access::KEY_READ).await?;
println!("{:?}", reg.query_value(&key, "ProductName").await?);
```

[MS-RRP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/
