# ironmsrpc-pdu

Connection-oriented DCE/RPC PDUs ([C706] chapter 12, [MS-RPCE] 2.2.2): bind, bind_ack, bind_nak, alter_context
and alter_context_resp, request, response, fault, auth3, shutdown, co_cancel and orphaned, with their
presentation contexts, bind time feature negotiation and security trailers.

This crate performs no I/O. A `Pdu` encodes to one fragment (`frag_length` bytes) and decodes from the start of
a buffer; `frame_len` reads the length of the next fragment from its header. Fragmentation, call tracking and
packet protection belong to `ironmsrpc-connector`.

- `Bind` / `BindAck` carry the presentation contexts (`ContextElement`, `ContextResult`), including the extra
  context of bind time feature negotiation (`ContextElement::bind_time_feature_negotiation`,
  `BindAck::bind_time_features`).
- `AuthVerifier` is the `sec_trailer` and the token. It sits at `frag_length - auth_length - 8`; in request,
  response and fault PDUs the authentication padding in front of it is part of `stub_data`, because packet
  protection covers it (`Pdu::stub_data` strips it).
- `BindNak` decodes the extended error information signature of [MS-RPCE] 2.2.2.9.
- `status` names the `nca_s_*` fault codes.
- `VerificationTrailer` ([MS-RPCE] 2.2.2.13) is the trailer a request's stub may end with: the header signing
  offer, the presentation context and the request header restated under the packet protection.
  `append_to` writes it, `find` searches a stub for it.

Only the little-endian data representation is supported; a big-endian PDU fails to decode.

[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
