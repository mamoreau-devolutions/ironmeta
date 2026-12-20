# Architecture

ironssh follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. Nothing is implemented yet; this is the planned layering.

```text
ironssh (meta) ──► ironssh-tokio ──► ironssh-connector ──► ironssh-crypto ──► ironssh-pdu ──► ironssh-core
                                            │                    │
                                            └──► sspi-rs         └──► picky, RustCrypto
```

- `ironssh-core`: `ReadCursor` / `WriteBuf` and the SSH data types.
- `ironssh-pdu`: the messages of the three SSH layers, and the binary packet framing (length, padding).
- `ironssh-crypto`: key exchange methods, host key and user key algorithms (with picky), packet ciphers and
  MACs, and the key derivation of [RFC 4253] section 7.2.
- `ironssh-connector`: a sans-I/O state machine for the transport (algorithm negotiation, key exchange,
  rekeying), user authentication, and the connection layer (channel IDs, windows, requests).
- `ironssh-tokio`: the TCP transport and the session API.

[IronRDP]: https://github.com/Devolutions/IronRDP
[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
