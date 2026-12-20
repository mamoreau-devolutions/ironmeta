# ironldap-core

Common traits and types shared by the IronLDAP crates:

- `ReadCursor` and `WriteBuf`, bounds-checked byte cursors;
- the `ber` module: BER ([X.690]) identifiers (`Tag`, `TagClass`), definite-form lengths, and the
  `BOOLEAN`, `INTEGER`/`ENUMERATED`, `OCTET STRING`, `NULL` and constructed element readers and writers,
  restricted as [RFC 4511] section 5.1 requires;
- `frame_len`, which reads an element's header to tell a stream reader how many bytes to wait for;
- the `Encode` / `Decode` traits and the decode and encode errors.

A truncated input yields a "not enough bytes" error (`DecodeError::is_incomplete`), so a streaming decoder
can read more and retry.

This crate performs no I/O.

[X.690]: https://www.itu.int/rec/T-REC-X.690
[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-5.1
