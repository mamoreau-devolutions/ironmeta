# ironssh-core

Common traits and types shared by the IronSSH crates: byte cursors, the SSH data types of [RFC 4251]
section 5 (`byte`, `boolean`, `uint32`, `uint64`, `string`, `mpint`, `name-list`), the `Encode` and `Decode`
traits and the associated error types.

- `ReadCursor` and `WriteBuf` read and write the big-endian SSH encoding; `string` reads borrow from the input.
- `NameList` validates names (non-empty US-ASCII, no comma) when decoded and when encoded, and implements the
  algorithm negotiation rule of [RFC 4253] section 7.1 (`first_match`).
- `Mpint` keeps the minimal two's complement form; decoding rejects redundant leading bytes. It does no
  arithmetic: the crypto layer converts it to its own big integers.

This crate performs no I/O.

[RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251
[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
