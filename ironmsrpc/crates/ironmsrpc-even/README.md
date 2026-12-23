# ironmsrpc-even

Reading, writing and clearing classic event logs with the EventLog Remoting Protocol ([MS-EVEN], interface `eventlog`
v0.0) on top of IronMSRPC: `ElfrOpenELW`, `ElfrCloseEL`, `ElfrNumberOfRecords`, `ElfrOldestRecord`,
`ElfrGetLogInformation` (whether the log is full), `ElfrReadELW`, `ElfrRegisterEventSourceW`, `ElfrReportEventW`
(Windows reports no record number), `ElfrDeregisterEventSource` and `ElfrClearELFW`, with a parser for `EVENTLOGRECORD`
(source, computer, user SID, insertion strings and data).

`clear` empties a log, and may first save it in a file of the server. `EVENTLOG_READS` and `EVENTLOG_ACTIONS` have the
opnums that read and those that act, for the `Policy` of `ironmsrpc-proxy`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `EventLogClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\eventlog`
named pipe. Windows refuses these calls on an unauthenticated binding: bind with `sspi_binder` (NTLM or
Kerberos, packet privacy) even over the pipe. The log's messages are not rendered: that needs the message files of the event sources.

```rust,ignore
let log = EventLogClient::new(RpcClient::connect_pipe(&ipc, PIPE, sspi_binder(BindConfig::new(vec![EVENTLOG]), &credentials, "host/server")?).await?);
let system = log.open("System").await?;
for record in log.read(&system, read_flags::SEQUENTIAL | read_flags::BACKWARDS, 0).await? {
    println!("{} {} {}", record.record_number, record.source_name, record.event_code());
}
```

[MS-EVEN]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even/
