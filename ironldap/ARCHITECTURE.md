# Architecture

ironldap follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. Nothing is implemented yet; this is the planned layering.

```text
ironldap (meta) ──► ironldap-tokio ──► ironldap-connector ──► ironldap-pdu ──► ironldap-core
                                              │
                                              └──► sspi-rs
```

- `ironldap-core`: `ReadCursor` / `WriteBuf`, BER tag, length and value primitives, decode and encode errors.
- `ironldap-pdu`: `LDAPMessage` and its protocol operations, search filters, controls, extended operations.
- `ironldap-connector`: a sans-I/O state machine for the bind sequence (simple, SASL through sspi-rs),
  StartTLS, and the SASL security layer (signing and sealing) once bound.
- `ironldap-tokio`: transports (TCP, TLS, StartTLS upgrade), message ID multiplexing, search result streaming.

[IronRDP]: https://github.com/Devolutions/IronRDP
