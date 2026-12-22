# ironsmb for .NET

The C# implementation of [ironsmb](../../ironsmb/README.md): SMB 2.0.2 to 3.1.1 ([MS-SMB2]). It follows the Rust crates layer
by layer; see [the porting rules](../PORTING.md) and the Rust [architecture](../../ironsmb/ARCHITECTURE.md), which describes
both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSmb.Pdu` | `ironsmb-core`, `ironsmb-pdu` | done: messages, information classes, DFS, share listing over RPC, compression |
| `Devolutions.IronSmb.Crypto` | `ironsmb-crypto` | done: key derivation, signing, encryption |
| `Devolutions.IronSmb.Tests` | the tests of every crate | follows |

Not started: the connector, the client, the test server, the proxy, the command-line tool.

```sh
dotnet test ironsmb/Devolutions.IronSmb.slnx --artifacts-path ../target/dotnet/ironsmb
```

## Cryptography

AES-CCM, AES-GCM, HMAC-SHA256 and SHA-512 are .NET's. AES-GMAC is `AesGcm` without a plaintext. AES-CMAC and the SP 800-108
key derivation, which .NET does not have in this form, are written over its AES and HMAC and checked with published vectors.

## Differences from Rust

- Strings keep unpaired surrogates, which Windows allows in file names, in both directions. Rust replaces them with U+FFFD.
- Messages are records, but their buffers and lists are compared by reference.
- Decoded buffers are slices of the received message, not copies.
- A time that .NET cannot represent (after the year 9999) reads as "no date".
