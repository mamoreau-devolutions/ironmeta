# Architecture

ironssh follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. `ironssh-core` and `ironssh-pdu` are implemented; the layers above
are planned.

```text
ironssh (meta) ──► ironssh-tokio ──► ironssh-connector ──► ironssh-crypto ──► ironssh-pdu ──► ironssh-core
                                            │                    │
                                            └──► sspi-rs         └──► picky, RustCrypto
```

- `ironssh-core`: `ReadCursor` / `WriteBuf` (big-endian), the `Encode` / `Decode` traits, and the SSH data
  types of RFC 4251: `NameList` (validated, with the RFC 4253 negotiation rule) and `Mpint` (minimal two's
  complement, no arithmetic).
- `ironssh-pdu`: the messages of the three SSH layers, the version exchange, and the binary packet framing
  (length, padding, MAC bytes).
- `ironssh-crypto`: key exchange methods, host key and user key algorithms (with picky), packet ciphers and
  MACs, and the key derivation of [RFC 4253] section 7.2.
- `ironssh-connector`: a sans-I/O state machine for the transport (algorithm negotiation, key exchange,
  rekeying), user authentication, and the connection layer (channel IDs, windows, requests).
- `ironssh-tokio`: the TCP transport and the session API.

## ironssh-pdu

- Every message is a struct implementing `Encode` and `Decode`, including its message number byte; most are
  declared with the crate-private `ssh_message!` macro from their fields' wire types. `Message` dispatches on
  the number.
- Numbers 30 to 49 and 60 to 79 change meaning with the negotiated key exchange method and the current
  authentication method. `Message` cannot know which, so it returns them as `RawMessage`, and the connector
  decodes them with the type it expects (`KexEcdhReply`, `UserauthPkOk`, ...). The key exchange messages with
  the `Q_C` / `K_S, Q_S, signature` layout cover ECDH, curve25519 and the ML-KEM hybrids.
- Requests and channel types the crate does not know (`gssapi-with-mic`, `keepalive@openssh.com`,
  `auth-agent@openssh.com`, ...) keep their name and undecoded data, so they round-trip and can be handled
  above.
- `packet` frames plaintext packets: `Framing` holds the block size, MAC length and whether `packet_length`
  counts towards the alignment (not with AEAD ciphers and EtM MACs). The caller supplies the random padding,
  so the crate needs no random number generator; the crypto layer encrypts, decrypts and checks the MAC around
  it. `decode_packet` reports an incomplete packet as a "not enough bytes" error, for streaming.
- The exchange hash covers the identification lines and the `KEXINIT` payloads exactly as sent: keep the raw
  bytes rather than re-encoding the decoded structures.
- Text fields are `String` and must be UTF-8; binary fields (keys, signatures, data) are `Vec<u8>`. Decoding
  copies into owned values.

[IronRDP]: https://github.com/Devolutions/IronRDP
[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
