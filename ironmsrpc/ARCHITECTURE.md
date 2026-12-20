# Architecture

ironmsrpc follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. Nothing is implemented yet; this is the planned layering.

```text
ironmsrpc (meta) ──► ironmsrpc-tokio ──► ironmsrpc-dcom ──► ironmsrpc-connector ──► ironmsrpc-pdu ──► ironmsrpc-ndr ──► ironmsrpc-core
                            │                                        │
                            └──► ironsmb (named pipes)               └──► sspi-rs
```

- `ironmsrpc-core`: `ReadCursor` / `WriteBuf`, the encode and decode traits and their errors.
- `ironmsrpc-ndr`: NDR20 and NDR64 transfer syntaxes. Interface crates (for example the SAMR, LSA or
  service control manager interfaces) build their stubs on it.
- `ironmsrpc-pdu`: the connection-oriented PDUs, presentation contexts and `sec_trailer`.
- `ironmsrpc-connector`: a sans-I/O state machine for the association: bind (with multiple presentation
  contexts and bind time feature negotiation), the SSPI exchange, signing and sealing of request and response
  bodies, fragmentation and reassembly, call ID tracking.
- `ironmsrpc-dcom`: [MS-DCOM] on top of the association: the `ORPCTHIS` / `ORPCTHAT` headers that start
  every DCOM call, object references, and sans-I/O sequences for activation (`IRemoteSCMActivator` on the
  endpoint mapper port), OXID resolution (`IObjectExporter`), `IRemUnknown` (QueryInterface, reference
  counting) and pinging. DCOM interface crates (the WMI interfaces of ironwmi, for example) use it.
- `ironmsrpc-tokio`: transports and the endpoint mapper, and the DCOM client: connections to the object
  exporters that activation returns, and the background pings that keep remote objects alive.

[IronRDP]: https://github.com/Devolutions/IronRDP
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
