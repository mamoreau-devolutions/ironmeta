# ironsql-tls

TLS for [MS-TDS] connections, on top of Tokio:

- TDS 7.x: the TLS handshake is carried inside PRELOGIN packets, then TLS records flow on the transport
  (and may be dropped after the login packet for login-only encryption).
- TDS 8.0 (strict encryption): TLS starts first on the raw transport, with ALPN `tds/8.0`.

Backends: `rustls` (default, with the `aws-lc-rs` crypto provider, no `ring`) or `native-tls`.

## TLS versions and post-quantum key exchange

TDS 7.x is limited to TLS 1.2, which has no post-quantum key exchange: it needs TDS 8.0 (`Encrypt=Strict`), where both
backends negotiate TLS 1.3. A server without a post-quantum group gets a classical one: with `rustls`, X25519 in the same
round trip, P-256 and P-384 after a second one.

| Backend | TDS 8.0 | `X25519MLKEM768` |
|---|---|---|
| `rustls` | TLS 1.3 | preferred, always |
| `native-tls`, SChannel (Windows) | TLS 1.3 on Windows 11 and Windows Server 2022 or newer, TLS 1.2 before | off by default. Windows 11 24H2 and 25H2 have it since KB5089573, 26H1 since KB5095091, Windows Server 2025 since KB5099536; an administrator turns it on for the whole system with `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` or Group Policy ([Microsoft's FAQ][windows]) |
| `native-tls`, OpenSSL (Linux) | TLS 1.3 with OpenSSL 1.1.1 or newer | preferred by default with OpenSSL 3.5 or newer, absent before (Ubuntu 24.04 has 3.0) |
| `native-tls`, Secure Transport (Apple) | TLS 1.2: Secure Transport has no TLS 1.3 | no |

native-tls has no setting for the groups, and nothing set here limits them. The tests check the version and the group
on Windows 11 25H2 and with OpenSSL 3.0 and 3.5; the post-quantum groups of SChannel, older Windows versions and Secure
Transport are untested here.

[windows]: https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
