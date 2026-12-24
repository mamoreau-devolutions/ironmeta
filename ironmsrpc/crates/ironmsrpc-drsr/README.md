# ironmsrpc-drsr

The calls of the Directory Replication Service Remote Protocol ([MS-DRSR], interface `drsuapi` v4.0) that do
not hand out the directory, on top of IronMSRPC: `IDL_DRSBind` and `IDL_DRSUnbind`, `IDL_DRSCrackNames` (translate names
between distinguished, `DOMAIN\user`, UPN, canonical, GUID and SID forms) and `IDL_DRSDomainControllerInfo`
(the domain controllers of a domain, their sites and roles), `IDL_DRSGetReplInfo` (the state of the replication) and
`IDL_DRSReplicaSync` (replicate now).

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

The state of the replication of the domain controller that answers:

| Call | What it reads |
| --- | --- |
| `replication_partners`, `notified_partners` | the partners it replicates from, with the result of the last attempt, and those it notifies |
| `replication_failures` | the domain controllers it could not connect to or replicate from |
| `replication_queue` | the operation that runs and those that wait |
| `replication_cursors` | how far it is up to date with the changes of each domain controller |
| `attribute_changes`, `value_changes` | when and where the attributes of an object, or the members of a group, changed last |

`replicate` makes it replicate a naming context from one partner now. It changes what the server has, so it is a call of its
own and not in the read-only list below. The sites, site links and subnets themselves are objects in the configuration
naming context: read them over LDAP.

`READ_ONLY_OPNUMS` lists the `drsuapi` methods that only read and do not replicate, for a gateway's policy
(ironmsrpc-proxy's `Policy::allow_operations`): `IDL_DRSGetNCChanges` (`OPNUM_GET_NC_CHANGES`) is left out with
everything that starts or changes replication and every write.

[MS-DRSR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/
