# Architecture

ironldap follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. `ironldap-core` and `ironldap-pdu` are implemented; the connector,
the Tokio driver and the meta crate are planned.

```text
ironldap (meta) ──► ironldap-tokio ──► ironldap-connector ──► ironldap-pdu ──► ironldap-core
                                              │
                                              └──► sspi-rs
```

- `ironldap-core`: `ReadCursor` / `WriteBuf`, BER tag, length and value primitives, `frame_len`, the
  `Encode` / `Decode` traits, decode and encode errors.
- `ironldap-pdu`: `LdapMessage` and its protocol operations, search filters, controls (standard and Active
  Directory), extended operations.
- `ironldap-connector` (planned): a sans-I/O state machine for the bind sequence (simple, SASL through
  sspi-rs, Sicily), StartTLS, and the SASL security layer (signing and sealing) once bound.
- `ironldap-tokio` (planned): transports (TCP, TLS, StartTLS upgrade), message ID multiplexing, search result
  streaming.

## BER in `ironldap-core`

LDAP is encoded with BER, restricted by [RFC 4511] section 5.1: definite lengths only, primitive
`OCTET STRING`s, `0xFF` for a true `BOOLEAN`, and absent `DEFAULT` values. The repository's rule is that ASN.1
comes from picky, but `picky-asn1-der` decodes DER, and LDAP peers send BER that is not DER: Active Directory
writes every length on four bytes (`84 00 00 00 nn`), and BER allows non-minimal integers. LDAP also needs to
tell a truncated message (wait for more bytes) from a malformed one, which a serde-based DER decoder does not
report. `ironldap-core` therefore has a small hand-written BER layer: a reader and writer for identifiers,
lengths, and the five universal types LDAP uses, as methods of `ReadCursor` and `WriteBuf` in the `ber`
module. Everything else (`Tag::application`, `Tag::context`, implicit tagging) is expressed with them.

- Decoding is lenient where BER allows it (long-form lengths, redundant integer octets, any non-zero boolean)
  and strict where RFC 4511 is (indefinite lengths, constructed strings, primitive/constructed mismatches).
- Encoding is minimal: short-form lengths below 128, minimal integers. `WriteBuf::write_constructed` writes a
  one-byte length placeholder and patches it after the contents, shifting them only for contents of 128 bytes
  or more.
- `DecodeError::is_incomplete` is true only when the input ended early. `LdapMessage::decode` reads the outer
  `SEQUENCE` first; once it is complete, an inner element overrunning it is turned into an invalid-length
  error (`DecodeError::into_truncated`), so a stream reader never waits for bytes that will not come.
  `message_len` / `ber::frame_len` read a header alone, so the reader can enforce a size limit before
  buffering.

## Messages in `ironldap-pdu`

- `LdapMessage { message_id, protocol_op, controls }` implements `Encode` and `Decode`; `ProtocolOp` is the
  `protocolOp` CHOICE, one variant per operation. The six responses that are a bare `LDAPResult` carry
  `LdapResult` directly.
- Types are owned (`String` for `LDAPString` and DNs, `Vec<u8>` for values), which keeps the API simple and
  lets messages outlive the receive buffer. Attribute values stay bytes: many Active Directory attributes are
  binary (`objectSid`, `objectGUID`, `nTSecurityDescriptor`).
- `ResultCode` is a newtype with constants rather than an enum, so codes from extensions round-trip.
- Unknown trailing components of a `SEQUENCE` are ignored, as RFC 4511 section 4 asks for extensibility.
- `Authentication::Simple` hides the password from `Debug`.
- `Filter` decoding, encoding and string parsing stop at `MAX_FILTER_DEPTH` nested filters, bounding recursion
  on hostile input. The string form follows [RFC 4515]; `Display` writes it back, escaping the special
  characters and any byte that is not printable UTF-8.

### Controls

`Control` is the raw control (OID, criticality, value bytes). Each known control is a type implementing
`ControlValue` (its OID, `encode_value`, `decode_value`); `Control::from_value`, `Control::value_as` and
`find_control` convert between the two. Unknown controls stay raw. Controls sent without a value are declared
with the `marker_control!` macro.

The standard controls are in `controls`, the [MS-ADTS] 3.1.1.3.4.1 controls in `ad`, with the constant names
of the specification. Some Active Directory values are not BER: `LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID` (raw
UTF-8), `LDAP_SERVER_SET_CORRELATION_ID_OID` (16 raw bytes), `LDAP_SERVER_GET_STATS_OID` (a raw 32-bit
integer, written little-endian as Windows lays it out), and `LDAP_SERVER_VERIFY_NAME_OID`'s server name is
UTF-16LE inside BER. 32-bit flag fields (`LDAP_DIRSYNC_INCREMENTAL_VALUES` is `0x80000000`) are encoded as the
signed 32-bit `INTEGER` Windows sends, and either form is accepted.

### Extended operations

`ExtendedRequest`, `ExtendedResponse` and `IntermediateResponse` are raw (name, value). The `extended` module
holds the OIDs of the well-known operations, constructors for their requests (`start_tls`, `who_am_i`,
`fast_bind`, `cancel`, `ttl_refresh`, `password_modify`, `batch`) and decoders for their response values.

[IronRDP]: https://github.com/Devolutions/IronRDP
[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-5.1
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
