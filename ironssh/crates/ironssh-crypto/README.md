# ironssh-crypto

SSH key exchange, host keys and key derivation. Implemented so far:

- `curve25519-sha256` (and `curve25519-sha256@libssh.org`), [RFC 8731]: `Curve25519` holds the ephemeral
  X25519 key pair, rejects malformed and low-order peer keys, and drives either side
  (`client_finish` checks the server's `SSH_MSG_KEX_ECDH_REPLY`, `server_reply` builds one).
- The exchange hash of the ECDH-shaped methods (`Transcript::ecdh_exchange_hash`) and the shared secret `K`
  in its wire encoding (`SharedSecret`, zeroed on drop).
- The key derivation of [RFC 4253] section 7.2 (`derive_key`, `SessionKeys`).
- Host keys and the signature of the exchange hash: `ssh-ed25519` ([RFC 8709]) and `rsa-sha2-256` /
  `rsa-sha2-512` ([RFC 8332]); SHA-1 `ssh-rsa` signatures and RSA moduli under 1024 bits are refused.

Planned: `mlkem768x25519-sha256`, ECDH on the NIST curves, ECDSA host keys, user key signatures, the packet
ciphers (`chacha20-poly1305@openssh.com`, AES-GCM, AES-CTR) and MACs.

Hashes, keys and signature checks come from [picky]. picky exposes no X25519 key agreement, so it comes from
`x25519-dalek`, the version picky builds on. This crate performs no I/O.

[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
[RFC 8332]: https://www.rfc-editor.org/rfc/rfc8332
[RFC 8709]: https://www.rfc-editor.org/rfc/rfc8709
[RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731
[picky]: https://github.com/Devolutions/picky-rs
