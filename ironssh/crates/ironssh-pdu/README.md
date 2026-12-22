# ironssh-pdu

SSH-2 messages and framing:

- `version`: the identification line of the version exchange ([RFC 4253] section 4.2), with the lines a
  server may send before it.
- `packet`: the binary packet protocol ([RFC 4253] section 6): `packet_length`, `padding_length`, payload,
  padding and MAC bytes, with the alignment rules of the classic, encrypt-then-MAC and AEAD modes
  (`Framing`). It works on plaintext; encryption and the MAC belong to `ironssh-crypto`.
- Transport ([RFC 4253]): disconnect, ignore, unimplemented, debug, service request and accept, `KEXINIT`,
  `NEWKEYS`, the Diffie-Hellman and ECDH-shaped key exchange messages (also used by curve25519 and the
  post-quantum hybrids), and the strict key exchange and ext-info pseudo-algorithm names.
- Extension negotiation ([RFC 8308]): `SSH_MSG_EXT_INFO` (with `server-sig-algs`) and `SSH_MSG_NEWCOMPRESS`.
- User authentication ([RFC 4252], [RFC 4256]): requests for the `none`, `password`, `publickey`,
  `hostbased` and `keyboard-interactive` methods (others kept raw, such as `gssapi-with-mic`), the data a
  `publickey` signature covers, and the replies. `Debug` redacts passwords and keyboard-interactive
  responses.
- Connection ([RFC 4254]): global requests (`tcpip-forward`), channel open (`session`, `x11`,
  `direct-tcpip`, `forwarded-tcpip`), confirmation and failure, window adjust, data, extended data, EOF,
  close, and channel requests (`pty-req` with encoded terminal modes, `exec`, `shell`, `subsystem`, `env`,
  `window-change`, `signal`, `exit-status`, `exit-signal`, ...).

`Message` decodes any payload. Numbers 30 to 49 and 60 to 79 depend on the negotiated key exchange or the
current authentication method: they decode as `Message::KexMethod` and `Message::UserauthMethod`, and
`RawMessage::decode_as` then decodes them with the type the connector expects. Unknown numbers decode as
`Message::Unknown`, so the caller can answer `SSH_MSG_UNIMPLEMENTED`.

This crate performs no I/O and no cryptography.

[RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252
[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
[RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254
[RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256
[RFC 8308]: https://www.rfc-editor.org/rfc/rfc8308
