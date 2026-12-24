# ironssh-crypto

SSH key exchange, host keys, key derivation and packet protection, for both sides of a connection:

- `curve25519-sha256` (and `curve25519-sha256@libssh.org`), [RFC 8731]: `Curve25519` holds the ephemeral
  X25519 key pair, rejects malformed and low-order peer keys, and drives either side
  (`client_finish` checks the server's `SSH_MSG_KEX_ECDH_REPLY`, `server_reply` builds one).
- `mlkem768x25519-sha256` (RFC 10042, OpenSSH 9.9), first in the preference order:
  ML-KEM-768 from RustCrypto's `ml-kem` (pure Rust) combined with X25519. The client's init is its
  encapsulation key and X25519 key, the server's reply the ciphertext and its X25519 key, and
  `K = SHA-256(K_PQ || K_CL)` travels as a `string`. Encapsulation keys with unreduced coefficients are
  refused; both sides are implemented and checked against OpenSSH 10.6's client.
- `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` (RFC 10042 as well), next in the preference order:
  the same with P-256, and with ML-KEM-1024, P-384 and SHA-384. The first is checked against OpenSSH 10.6's
  client, which has it off by default; the second only against itself. `KexMethod::NAMES` lists every
  post-quantum hybrid before every classical method, for the client and the server.
- `sntrup761x25519-sha512` and its older name `sntrup761x25519-sha512@openssh.com` (OpenSSH 8.5 and later),
  after the ML-KEM hybrids: Streamlined NTRU Prime 761 combined with X25519, `K = SHA-512(K_PQ || K_CL)`. It
  is the post-quantum method of OpenSSH before 9.9, checked against the clients of 9.6 and 10.6 (our server) and GitHub's server (our client). **It comes
  from RustCrypto's `sntrup-kem`, which is a pre-release (0.1.0-rc.1) and has had no security audit.** Because
  the method combines it with X25519, a flaw in it leaves the exchange as strong as `curve25519-sha256`. The
  version is pinned exactly until there is a stable release. To leave the method out, remove both names
  from `Algorithms::kex`.
- `ecdh-sha2-nistp256`, `-nistp384` and `-nistp521` ([RFC 5656] section 4): `NistEcdh` holds
  the ephemeral key (RustCrypto `p256` / `p384` / `p521`, the versions picky builds on, with their `ecdh`
  feature) and rejects peer points off the curve. `EcdhExchange` picks either family from the negotiated
  method.
- `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512` and `diffie-hellman-group18-sha512`
  ([RFC 8268], the MODP groups of [RFC 3526]): `FiniteFieldDh`, with a 512-bit private exponent
  and crypto-bigint's constant-time Montgomery exponentiation; `f` outside `[2, p - 2]` is refused. Their
  `mpint` values travel in the ECDH message fields, whose wire form is the same.
- The exchange hash of the ECDH-shaped methods (`Transcript::ecdh_exchange_hash`) and the shared secret `K`
  in its wire encoding (`SharedSecret`, zeroed on drop).
- The key derivation of [RFC 4253] section 7.2 (`derive_key`, `SessionKeys`).
- Packet protection (`PacketSealer`, `PacketOpener`): `chacha20-poly1305@openssh.com`,
  `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, and `aes256-ctr` / `aes128-ctr` with
  `hmac-sha2-256-etm@openssh.com` or `hmac-sha2-512-etm@openssh.com` (encrypt-then-MAC), or `hmac-sha2-256`
  / `hmac-sha2-512` ([RFC 6668], encrypt-and-MAC: the length is encrypted too, so
  `PacketOpener::packet_length` decrypts it and rewinds the key stream).
- Host keys and the signature of the exchange hash: `ssh-ed25519` ([RFC 8709]), `rsa-sha2-256` /
  `rsa-sha2-512` ([RFC 8332]) and `ecdsa-sha2-nistp256` / `-nistp384` / `-nistp521` ([RFC 5656], the
  `mpint r, s` signature converted to DER for picky); SHA-1 `ssh-rsa` signatures and RSA moduli under 1024 bits are refused.
  OpenSSH host certificates (`*-cert-v01@openssh.com`, `HOST_CERT_ALGORITHMS`) parse into the certified key
  and a `HostCertificate` (CA key, type, principals, validity) once their CA signature is checked; whether
  the CA is trusted is the caller's decision.

- Private key files (`UserKey::parse`): OpenSSH's format, PKCS#8 (also encrypted, with PBES2: PBKDF2 and AES-CBC), PKCS#1 and
  SEC1 (also with the old AES encryption of PEM), and PuTTY's PPK, versions 2 and 3. Not read: files encrypted with 3DES.
  Argon2 of version 3 may take 256 MiB of memory and 8 GiB over all passes, and 64 lanes.
- `UserKey::generate` makes Ed25519, ECDSA and RSA keys (2048 to 16384 bits), and `UserKey::to_file` writes them in the same
  forms, with or without a passphrase: OpenSSH (bcrypt, AES-256-CTR), PKCS#8 (PBKDF2, AES-256-CBC), PKCS#1 and SEC1 (the old
  encryption of PEM), and PPK versions 2 and 3 (Argon2id with PuTTY's defaults, AES-256-CBC). The rounds of
  bcrypt and PBKDF2 can be set.
- User keys (`UserKey`): signing for `publickey`
  authentication with `ssh-ed25519`, `rsa-sha2-256` / `rsa-sha2-512` and `ecdsa-sha2-nistp256` /
  `-nistp384` / `-nistp521` (also the test server's host keys). `UserKey::with_certificate` attaches an OpenSSH user certificate (a `-cert.pub`
  line, parsed by picky and checked to certify this key): the request then names the `*-cert-v01@openssh.com`
  algorithm and carries the certificate, while the signature keeps the plain algorithm.
- Issuing user certificates: `UserKey::sign_user_certificate(subject, &UserCertificateOptions)` makes this key
  a CA and certifies `subject` (key id, principals, validity, `force-command`, `source-address`, the default
  `permit-*` extensions or none), returning the `-cert.pub` line; `UserKey::generate_ed25519` makes a
  one-session key to certify. A proxy can inject a short-lived certificate instead of a stored target secret.
  Accepted by Windows OpenSSH 9.5 (`TrustedUserCAKeys`).


Hashes, keys and signature checks come from [picky]. picky exposes no X25519 key agreement, cipher or MAC,
so those come from the RustCrypto crates at the versions already in the tree (`x25519-dalek`, `aes-gcm`,
`ctr`, `chacha20`, `hmac`), plus `poly1305` for OpenSSH's ChaCha20-Poly1305. This crate performs no I/O.

[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
[RFC 8332]: https://www.rfc-editor.org/rfc/rfc8332
[RFC 8709]: https://www.rfc-editor.org/rfc/rfc8709
[RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731
[picky]: https://github.com/Devolutions/picky-rs
[RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656
[RFC 6668]: https://www.rfc-editor.org/rfc/rfc6668
[RFC 8268]: https://www.rfc-editor.org/rfc/rfc8268
[RFC 3526]: https://www.rfc-editor.org/rfc/rfc3526
