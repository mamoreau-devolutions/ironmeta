# ironmsrpc-dnsp

Calls of the DNS Server Management Protocol ([MS-DNSP], interface `DnsServer` v5.0) on top of IronMSRPC, for a DNS
console: `R_DnssrvOperation2` (create, delete, pause, resume and reload zones, delete nodes and record sets),
`R_DnssrvQuery2` (properties of a zone or of the server), `R_DnssrvComplexOperation2` (lists of zones, trust points and
trust anchors), `R_DnssrvEnumRecords2` and `R_DnssrvUpdateRecord2`, all with the structures of Windows Server 2008 and
later. The older methods (opnums 0 to 4) have only their numbers.

The messages are sans-I/O structures that encode and decode in the transfer syntax (NDR20 or NDR64), for both sides;
with the `tokio` feature (on by default), `DnsClient` makes the calls on an `ironmsrpc-tokio` connection. Windows Server
2008 and later serve the interface over TCP, at the port that the endpoint mapper gives, and older versions also over
`\PIPE\DNSSERVER`. The server refuses anonymous callers.

```rust,ignore
let port = epm::map_tcp(host, DNSSERVER).await?;
let dns = DnsClient::new(RpcClient::connect_tcp(host, port, binder).await?);
for zone in dns.list_zones(ZoneFilter::new(zone_filter::CONFIGURED)).await? {
    println!("{} {}", zone.name(), zone.zone_type);
}
dns.add_record("example.com", "host1", &DnsRecord::a(3600, "192.0.2.1".parse()?)).await?;
```

## Records

`record_pages` reads a node, a node with its children, or all below it, one call for each page; `records` collects the
pages. A server whose pages do not advance gives an error.

`RecordData` has a typed value for each type of the specification. Everything else is `Raw`: other types, data in the
wire format, and data that does not have the layout of its type. A server finds the record to delete by its contents,
so decoding and encoding a record always give the same bytes, and `delete_record` and `replace_record` take the record
as it was read. Names are `DnsText`, which keeps the bytes and shows them as text. A label with a dot in it stays as the
server wrote it, and this crate does not add an escape: the specification has none.

The calls take a node by its name relative to the zone, by its absolute name with a dot at the end, or as `@` for the
root of the zone.

## Zones

`NewZone` describes a primary, secondary or stub zone in a file or in the directory. `delete_zone` asks where the zone
is first: `DeleteZone` on a zone in the directory leaves the copy there.

`delete_node` without `subtree` does nothing to a node that has children, and the server reports success.

## Errors

A call that the server refuses gives an `Error::Status`; `error` has the codes (9000 to 9999 are those of DNS) and
`error::name` their names.

## Filtering

`DNSSERVER_READS` and `DNSSERVER_ACTIONS` have the opnums that read and those that act, for the `Policy` of
`ironmsrpc-proxy`. `DNSSERVER_COMPLEX` are the methods that do both, by the name of the operation in the stub. A console
needs one of them (opnum 7) to list zones. `complex_operation_name` reads the name from the stub, and
`is_reading_complex_operation` tells whether it only reads. `Policy` does not look there: a proxy that lets clients
only read needs a `Filter` that asks for the stub of opnum 7 (`wants_stub`) and refuses the other names. It sees the
stub only when the client does not seal it, or when the proxy terminates the authentication.

[MS-DNSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dnsp/
