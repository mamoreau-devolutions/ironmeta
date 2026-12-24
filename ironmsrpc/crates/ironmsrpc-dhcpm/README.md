# ironmsrpc-dhcpm

Calls of the DHCP Server Management Protocol ([MS-DHCPM], interfaces `dhcpsrv` v1.0 and `dhcpsrv2` v1.0) on top of
IronMSRPC, for a DHCP console: scopes with their ranges, exclusions, reservations and superscopes, leases, options with
their definitions, the settings and statistics of the server, link-layer filters and policies, scopes, leases and
reservations for DHCPv6, and failover relationships, which this crate only reads.

The messages are sans-I/O structures that encode and decode in the transfer syntax (NDR20 or NDR64), for both sides;
with the `tokio` feature (on by default), `DhcpClient` makes the calls on an `ironmsrpc-tokio` connection. A Windows
server has both interfaces at the TCP port that the endpoint mapper gives, and older and newer versions than Windows
Server 2008 also at `\PIPE\DHCPSERVER`. One connection carries both: bind it to `DHCPSRV` and `DHCPSRV2`. The server
refuses anonymous callers, and Windows Server 2008 and later want packet privacy, the default of `BindConfig`. Reading
takes a member of *DHCP Users*, and changing one of *DHCP Administrators*.

```rust,ignore
let port = epm::map_tcp(host, DHCPSRV).await?;
let binder = sspi_binder(BindConfig::new(vec![DHCPSRV, DHCPSRV2]), &credentials, &format!("host/{host}"))?;
let dhcp = DhcpClient::new(RpcClient::connect_tcp(host, port, binder).await?);
for scope in dhcp.scopes().await? {
    let mut pages = dhcp.leases(Some(scope.address));
    while let Some(leases) = pages.next().await? {
        for lease in leases {
            println!("{} {} {:?} {:?}", lease.address, lease.client, lease.name, lease.ends);
        }
    }
}
```

## Scopes

`NewScope` describes a scope, which is not active until `active()` or `set_scope_active`. A Windows server has one range
for each scope: `set_range` changes it, and the new range must contain the old one or be inside it.

## Leases

`leases` gives `Pages`: one call for each page, or all of them with `collect`. A server whose pages do not advance, or
that never ends, gives an error. A lease has its end as `LeaseEnd`, and its client as `ClientId`, which finds the
hardware address in the forms that servers give. Reservations without a lease are in there too, with an end of
`Inactive`. `leases` needs Windows Server 2012; `leases_v5` is for older ones.

`add_reservation` takes the address and the client. The server keeps the name of a reservation with the lease, so give
it with `describe_client` afterwards.

## Options

An option has a definition, with its type, and a value at some levels: the server, a scope or a reservation
(`OptionLevel`). `options` gives those of one level and not those that it gets from the levels around it. `OptionSetting`
makes and reads the common ones: routers, DNS, NTP and WINS servers, domain name, lease time, boot server and file, and
classless routes (`ClasslessRoute`). `class_options` and `set_class_option` are for user and vendor classes.

## Versions

A call that the server does not have gives `Error::Fault`. The calls name the version that they need, as the
specification gives it. All others work from Windows Server 2008 on.

This crate has been tested only against its own server in memory, and not yet against a Windows server.
`tests/live.rs` does so, reading only.

## Not here

- The list of the servers that are authorized in the directory. It is in LDAP and not in this protocol:
  `attribute(attribute_id::IS_ROGUE)` tells whether the server that answers is authorized.
- Multicast scopes, changes to failover relationships, changes to policies other than creating and deleting them, backup
  and restore, and the older variants of the calls. `DhcpClient::call` takes any type with the `Method` trait.
- Codes that the specification gives two names, in `error`.

## Filtering

`DHCPSRV_READS` and `DHCPSRV2_READS` have the opnums that only read, and `DHCPSRV_ACTIONS` and `DHCPSRV2_ACTIONS` those
that act, for the `Policy` of `ironmsrpc-proxy`. `DHCPSRV2_SECRETS` are three that read failover relationships: an
administrator gets the shared secret of the partners in the answer, so they are in neither list. `FailoverRelationship`
leaves the secret out, and the debug output does not show it.

```rust,ignore
let read_only = Policy::new()
    .require_auth_level(AuthLevel::PKT_PRIVACY)
    .allow_operations(DHCPSRV, DHCPSRV_READS.iter().copied())
    .allow_operations(DHCPSRV2, DHCPSRV2_READS.iter().copied());
let full = Policy::new()
    .require_auth_level(AuthLevel::PKT_PRIVACY)
    .allow_interface(DHCPSRV)
    .allow_interface(DHCPSRV2);
```

[MS-DHCPM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dhcpm/
