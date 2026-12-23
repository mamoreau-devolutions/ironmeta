# ironmsrpc-rprn

Part of the Print System Remote Protocol ([MS-RPRN], interface `winspool` v1.0, the `\PIPE\spoolss` named pipe)
on top of IronMSRPC: `RpcEnumPrinters` (levels 1 and 2 parsed, any level raw), `RpcOpenPrinter`, `RpcGetPrinter`
(level 2 parsed, any level raw), `RpcClosePrinter`, `RpcEnumPrinterDrivers` (levels 2 and 6: version, date and
publisher), `RpcEnumPorts` (levels 1 and 2: monitor and description), and for jobs `RpcEnumJobs` (levels 1 and 4),
`RpcGetJob` (level 4), `RpcStartDocPrinter` and `RpcAbortPrinter`. `RpcSetJob` and `RpcSetPrinter` only give commands:
`control_job` pauses, resumes, restarts or deletes a job, and `control` pauses, resumes or purges a printer. The
custom-marshaled `PRINTER_INFO` buffers are parsed by offset; device modes and security descriptors are left out.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `PrintClient` makes the calls on an `ironmsrpc-tokio` connection. Use TCP (the endpoint mapper gives
the port) with an authenticated binding: Windows requires packet privacy on winspool, and opens the
`\PIPE\spoolss` named pipe to remote clients only when the "Allow Print Spooler to accept client connections"
policy is on. Printers with a v4 driver or a prompting port, such as Microsoft Print to PDF, refuse a document
started remotely (`ERROR_NOT_SUPPORTED`); the live test starts and aborts one on each printer that accepts it,
so it needs a printer with a v3 driver (`Add-Printer -Name ironmsrpc-test -DriverName 'Generic / Text Only'
-PortName 'NUL:'`) to test jobs.

```rust,ignore
let binder = ironmsrpc_tokio::sspi_binder(BindConfig::new(vec![SPOOLSS]), &credentials, "host/server")?;
let print = PrintClient::new(ironmsrpc_tokio::epm::connect_tcp_mapped("server", SPOOLSS, binder).await?);
for printer in print.enum_printers_detailed(enum_flags::LOCAL, None).await? {
    println!("{:?} on {:?} ({} jobs)", printer.printer_name, printer.port_name, printer.jobs);
}
```

`SPOOLSS_READS` and `SPOOLSS_ACTIONS` have the operations that read and those that act, for the policy of a proxy. The
change notifications are among those that act: they have the server connect to a computer that the client names.

[MS-RPRN]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rprn/
