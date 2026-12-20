# ironmsrpc-rprn

Part of the Print System Remote Protocol ([MS-RPRN], interface `winspool` v1.0, the `\PIPE\spoolss` named pipe)
on top of IronMSRPC: `RpcEnumPrinters` (levels 1 and 2 parsed, any level raw), `RpcOpenPrinter`, `RpcGetPrinter`
(level 2 parsed, any level raw), `RpcClosePrinter`, `RpcEnumPrinterDrivers` (level 2) and `RpcEnumPorts` (level
1). The custom-marshaled `PRINTER_INFO` buffers are parsed by offset; device modes and security descriptors are
left out.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `PrintClient` makes the calls on an `ironmsrpc-tokio` connection. Use TCP (the endpoint mapper gives
the port) with an authenticated binding: Windows requires packet privacy on winspool, and opens the
`\PIPE\spoolss` named pipe to remote clients only when the "Allow Print Spooler to accept client connections"
policy is on.

```rust,ignore
let binder = ironmsrpc_tokio::sspi_binder(BindConfig::new(vec![SPOOLSS]), &credentials, "host/server")?;
let print = PrintClient::new(ironmsrpc_tokio::epm::connect_tcp_mapped("server", SPOOLSS, binder).await?);
for printer in print.enum_printers_detailed(enum_flags::LOCAL, None).await? {
    println!("{:?} on {:?} ({} jobs)", printer.printer_name, printer.port_name, printer.jobs);
}
```

[MS-RPRN]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rprn/
