# ironmsrpc-even6

The EventLog Remoting Protocol Version 6.0 ([MS-EVEN6]) on top of IronMSRPC: the event logs since Windows Vista, with
their channels, queries and the messages that the server renders. `ironmsrpc-even` is the older protocol, for the classic
logs only and without messages.

It reads: queries and subscriptions that the client pulls, seeks, what a log holds, the channels and their configuration,
the publishers with their levels, tasks, opcodes and keywords, and messages. It clears logs and exports them to files of
the server. It does not configure logs, and has no subscription that the server pushes and no metadata of events.

The server sends events as BinXml, templates with their values. `parse_binxml` makes an `XmlElement` of one, whose
`to_string` is the XML text that Windows shows; `EventSystem` has the typed fields of its `System` element.

```rust,ignore
let binder = sspi_binder(BindConfig::new(vec![EVENT_SERVICE]), &credentials, "host/server")?;
let service = EventServiceClient::connect_tcp("server", binder).await?;
let query = service.query(Some("System"), "*[System[Level<=2]]", query_flags::NEWEST_FIRST).await?;
loop {
    let records = service.next(&query, 100, 5000).await?;
    if records.is_empty() {
        break;
    }
    for record in records {
        let event = parse_binxml(&record.binxml)?;
        let system = EventSystem::new(&event).ok_or("no System")?;
        let publisher = service.open_publisher(&system.provider, 1033).await?;
        println!("{} {}", system.event_id, service.event_message(&publisher, &event).await?);
        service.close_publisher(publisher).await?;
    }
}
service.close_query(query).await?;
```

```rust,ignore
service.export_log(Some("System"), "*[System[Level<=2]]", r"C:\Logs\errors.evtx", query_flags::CHANNEL_PATH).await?;
service.clear_log("Contoso/Operational", Some(r"C:\Logs\contoso.evtx")).await?;
```

`EVENT_SERVICE_READS` and `EVENT_SERVICE_ACTIONS` have the opnums that read and those that act, for the `Policy` of
`ironmsrpc-proxy`.

Windows refuses to query the analytic and debug channels that are off, with the status 50 (not supported). The language of a publisher must be a real one, such as 1033, for its messages to be rendered.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); `EventServiceClient` needs the `tokio` feature
(on by default). The service is on a dynamic TCP port, wants an authenticated binding, and the firewall of Windows blocks
it unless its rules "Remote Event Log Management" are enabled.

[MS-EVEN6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/
