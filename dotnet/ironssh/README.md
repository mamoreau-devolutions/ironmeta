# ironssh for .NET

The C# implementation of [ironssh](../../ironssh/README.md): SSH 2 (RFC 4250 to 4254) with OpenSSH's extensions. It follows
the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironssh/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSsh.Pdu` | `ironssh-core`, `ironssh-pdu` | done: identification, packets, every message |
| `Devolutions.IronSsh.Crypto` | `ironssh-crypto` | done with what .NET has: key exchange, keys, certificates, packet protection |
| `Devolutions.IronSsh.Native` | `ironssh-crypto` | done: Ed25519, X25519, PuTTY keys and passphrases, from native libraries |
| `Devolutions.IronSsh.Connector` | `ironssh-connector` | done: both sides' state machines, without I/O; known hosts, certificates, `ssh_config` |
| `Devolutions.IronSsh.Tests` | the tests of every crate | follows |

Not started: the client, SFTP, the test server, the proxy, the command-line tool.

```sh
dotnet test ironssh/Devolutions.IronSsh.slnx --artifacts-path ../target/dotnet/ironssh
```

Some tests need a program or a server, named by an environment variable, and are skipped without it:

| Variable | Test |
| --- | --- |
| `IRONSSH_TEST_SSH_KEYGEN` | keys and certificates against `ssh-keygen` |
| `IRONSSH_TEST_OPENSSH` | random `ssh_config` files against `ssh -G` (`IRONSSH_SSH_CONFIGS` of them, from `IRONSSH_SSH_CONFIG_SEED`) |
| `IRONSSH_TEST_SERVER` | the start of a connection to a real server |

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

`NativeAlgorithms.Default`, in `Devolutions.IronSsh.Native`, adds what .NET lacks, from `Devolutions.Crypto.Core` and
`Devolutions.Picky`:

- `ssh-ed25519`, first in the list: many servers have no other host key, so applications should use this set.
- X25519 where the system has none.
- OpenSSH private keys with a passphrase (`aes256-ctr` or `aes256-cbc`, `ssh-keygen`'s default), PuTTY keys of versions 2 and
  3, and Ed25519 keys in PKCS#8. These need .NET 10, the only version Picky supports.

It is a project of its own because of its native code: the others depend only on .NET. An algorithm that neither has plugs in
the same way: derive from `KeyAgreement`, `KeyEncapsulation`, `KeyType` or `CipherAlgorithm`, and list the result in an
`SshAlgorithms`.

## Differences from Rust

- Private keys are also read from PKCS#8, PKCS#1 and SEC1 files, encrypted PKCS#8 included, and can be written in OpenSSH's
  format.
- `diffie-hellman-group14-sha256`, `-group16-sha512` and `-group18-sha512` are left out: .NET has only `BigInteger` for
  them, which is not constant-time.
- `sntrup761x25519-sha512` and `chacha20-poly1305@openssh.com` are left out: neither .NET nor the libraries above have them.
- RSA keys above 16384 bits are refused, as by OpenSSH; Rust accepts any size.
- The server connector takes nothing more from the client while the application verifies a Kerberos token: a client sends its
  last token and its signature together.
- `HostConfig.Apply` returns a new `ClientConfig`. Algorithm lists of an `ssh_config` choose among the algorithms of the
  configuration, or of a set given to it.
