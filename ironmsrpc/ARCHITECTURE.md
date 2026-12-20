# Architecture

ironmsrpc follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. Nothing is implemented yet; this is the planned layering.

```text
ironmsrpc (meta) ──► ironmsrpc-tokio ──► ironmsrpc-connector ──► ironmsrpc-pdu ──► ironmsrpc-ndr ──► ironmsrpc-core
                            │                    │
                            └──► ironsmb         └──► sspi-rs
                                 (named pipes)
```

- `ironmsrpc-core`: `ReadCursor` / `WriteBuf`, the encode and decode traits and their errors.
- `ironmsrpc-ndr`: NDR20 and NDR64 transfer syntaxes. Interface crates (for example the SAMR, LSA or
  service control manager interfaces) build their stubs on it.
- `ironmsrpc-pdu`: the connection-oriented PDUs, presentation contexts and `sec_trailer`.
- `ironmsrpc-connector`: a sans-I/O state machine for the association: bind (with multiple presentation
  contexts and bind time feature negotiation), the SSPI exchange, signing and sealing of request and response
  bodies, fragmentation and reassembly, call ID tracking.
- `ironmsrpc-tokio`: transports and the endpoint mapper.

[IronRDP]: https://github.com/Devolutions/IronRDP
