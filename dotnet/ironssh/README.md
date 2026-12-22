# ironssh for .NET

The C# implementation of [ironssh](../../ironssh/README.md): SSH 2 (RFC 4250 to 4254) with OpenSSH's extensions. It follows
the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironssh/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSsh.Pdu` | `ironssh-core`, `ironssh-pdu` | done: identification, packets, every message |
| `Devolutions.IronSsh.Crypto` | `ironssh-crypto` | done with what .NET has: key exchange, keys, certificates, packet protection |
| `Devolutions.IronSsh.Tests` | the tests of every crate | follows |

Not started: the connector, the client, SFTP, the test server, the proxy, the command-line tool.

```sh
dotnet test ironssh/Devolutions.IronSsh.slnx --artifacts-path ../target/dotnet/ironssh
```

## Algorithms

`SshAlgorithms.Default` holds what .NET and the system provide, post-quantum key exchanges first:

| | Algorithms |
| --- | --- |
| Key exchange | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `curve25519-sha256`, `ecdh-sha2-nistp256`, `-nistp384`, `-nistp521` |
| Keys | `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `ssh-rsa` with `rsa-sha2-256` and `rsa-sha2-512`, and their certificates |
| Ciphers | `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes128-ctr` |
| MACs | `hmac-sha2-256` and `hmac-sha2-512`, with and without `-etm@openssh.com` |

- ML-KEM needs .NET 10, and Windows 11 24H2 or OpenSSL 3.5.
- X25519 comes from Windows; through OpenSSL, .NET does not offer it.

What .NET lacks plugs in from outside, without a change here: derive from `KeyAgreement` (X25519), `KeyEncapsulation`
(sntrup761), `KeyType` (Ed25519) or `CipherAlgorithm` (ChaCha20-Poly1305), or set `SshAlgorithms.BcryptPbkdf` for private
keys with a passphrase, and list the result in an `SshAlgorithms`.

## Differences from Rust

- Private keys are also read from PKCS#8, PKCS#1 and SEC1 files, encrypted PKCS#8 included, and can be written in OpenSSH's
  format.
- `diffie-hellman-group14-sha256`, `-group16-sha512` and `-group18-sha512` are left out: .NET has only `BigInteger` for
  them, which is not constant-time.
- RSA keys above 16384 bits are refused, as by OpenSSH; Rust accepts any size.
