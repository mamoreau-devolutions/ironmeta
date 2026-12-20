# ironssh-crypto

Key exchange (`mlkem768x25519-sha256`, `curve25519-sha256`, ECDH), host key and user key algorithms
(Ed25519, ECDSA, `rsa-sha2-256/512`), ciphers (`chacha20-poly1305`, AES-GCM, AES-CTR) and MACs. Keys and
signatures come from [picky]; the rest from the RustCrypto crates picky builds on.

This crate performs no I/O.

[picky]: https://github.com/Devolutions/picky-rs

Not implemented yet.
