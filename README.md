# ironmeta

Rust implementations of Microsoft protocols, in one repository. Each project is a directory that would
otherwise be its own repository; they share a single Cargo workspace, so a dependency, a lint or the toolchain
is updated once for all of them, and the same patterns apply everywhere.

| Project | Protocol |
| --- | --- |
| [ironsql](ironsql) | [MS-TDS], SQL Server's Tabular Data Stream: client, connection pooling, test server, proxy, web client |
| [ironsmb](ironsmb) | [MS-SMB2], SMB 2.0.2 to 3.1.1: client, signing and encryption, DFS, test server, proxy, web client |
| [ironldap](ironldap) | LDAPv3 ([RFC 4511]) with the Active Directory extensions ([MS-ADTS]): client, test server, proxy, web client |
| [ironmsrpc](ironmsrpc) | MS-RPC: DCE/RPC ([C706]) with the Microsoft extensions ([MS-RPCE]) and DCOM: client, interface crates, test server, proxy, web client |
| [ironwmi](ironwmi) | WMI remoting: [MS-WMI] over DCOM and CIM over WinRM: client, test server, proxy, web client |
| [ironssh](ironssh) | SSH-2 ([RFC 4251] to RFC 4254): client, SFTP, test server, proxy, web client |
| [ironradius](ironradius) | RADIUS ([RFC 2865], accounting, RadSec): client, test server, proxy |
| [ironrdweb](ironrdweb) | [MS-TSWP], RemoteApp and desktop feeds: client, `.rdp` files, test server, feed rewriting for a proxy |
| [irongpo](irongpo) | [MS-GPOL], Group Policy: reading, changing and restoring policies over LDAP and SMB, and the order that applies to a computer or user |
| [ironposh](ironposh) | PowerShell remoting ([MS-PSRP] over WinRM) (git submodule, see below) |
| [sspi-rs](sspi-rs) | Windows authentication: NTLM, Kerberos, Negotiate, smart cards, LAPS (git submodule, see below) |
| [ironrdp](ironrdp) | [IronRDP], the Remote Desktop Protocol: client, server, codecs, web client (git submodule, see below) |
| [picky-rs](picky-rs) | ASN.1 (DER), X.509, PKCS, keys, signatures and hashes, Kerberos messages (git submodule, see below) |
| [dotnet](dotnet) | C# implementations of the ironmeta protocols (work in progress), see [its README](dotnet/README.md) |
| [devolutions-gateway](devolutions-gateway) | [Devolutions Gateway], the relay and proxy these protocol crates are built to serve (git submodule, see below) |

## Layout

```text
Cargo.toml             workspace: members, shared metadata, internal crates, lints, profiles
Cargo.lock             one lockfile for every project
rust-toolchain.toml    one toolchain
rustfmt.toml           formatting
clippy.toml            clippy settings
.github/workflows/
  ci.yml               format, clippy, tests and the no-ring check of the whole workspace
  <project>.yml        project-specific jobs (feature combinations, fuzzing, integration tests)
  dotnet.yml           format, build and tests of the C# implementations
dotnet/                C# implementations, laid out like the Rust projects
ironposh/              git submodule (Devolutions/ironposh, branch ironmeta)
sspi-rs/               git submodule (Devolutions/sspi-rs, branch ironmeta)
ironrdp/               git submodule (Devolutions/IronRDP, branch ironmeta)
picky-rs/              git submodule (Devolutions/picky-rs, branch ironmeta)
devolutions-gateway/   git submodule (Devolutions/devolutions-gateway, branch ironmeta)
<project>/
  README.md            what the project does, how to test it, known limitations
  ARCHITECTURE.md      crate layering and design notes
  crates/<crate>/      the project's crates, named `<project>-*`
  fuzz/                cargo-fuzz targets (outside the workspace: nightly toolchain)
  testsuite/           scripts and containers of the integration tests
```

## Submodules

[ironposh], [sspi-rs], [IronRDP], [picky] and [Devolutions Gateway] remain their own repositories, with their own workspaces,
lockfiles, lints and CI. They are git submodules that follow an `ironmeta` branch of each repository, so
changes made from here go to that branch, never straight to `master`:

```sh
git clone --recurse-submodules https://github.com/mamoreau-devolutions/ironmeta.git
git submodule update --init                # in an existing clone
git submodule update --remote sspi-rs      # move to the latest commit of its ironmeta branch, then commit
```

They are excluded from the root workspace, and ironmeta's CI does not check them out. Their own
`rustfmt.toml`, `clippy.toml` and `rust-toolchain.toml` keep them on their own settings: rustfmt, clippy and
rustup look for theirs in parent directories, and would otherwise pick up ironmeta's. A repository added as a
submodule needs the same three files.

## Conventions

- **Layering** follows [IronRDP]: protocol encoding and connection sequences are sans-I/O (`<project>-pdu`,
  `<project>-connector`), and I/O is a thin driver on top (`<project>-tokio`), re-exported by a meta crate
  named after the project.
- **Cryptography**: no `ring` anywhere in the dependency graph (CI checks it). TLS is [rustls] 0.23.48 or
  newer with the `aws-lc-rs` provider, which prefers post-quantum key exchange, or `native-tls`.
- **ASN.1, X.509 and crypto** come from [picky] for every project: `picky-asn1` and `picky-asn1-der` for
  ASN.1 and DER, `picky` for certificates, keys, signatures and hashes, `picky-krb` for Kerberos messages.
  Use RustCrypto crates only for what picky does not expose (MACs, AEAD ciphers), at the versions picky
  already builds on, so the dependency tree has one copy of each. Do not add another ASN.1 or X.509 crate.
- **Authentication** (NTLM, Kerberos, Negotiate, credentials, KDC proxies) goes through [sspi-rs].
- **Dependencies**: `[workspace.dependencies]` holds internal crates and shared dev-dependencies only, each
  project in its own section. Public dependencies are declared in each crate, so they can move independently.
- **Lints** are the workspace's (`[lints] workspace = true` in every crate), with warnings denied in CI.
- **Metadata**: `edition`, `license`, `repository` and `authors` come from the workspace. Versions,
  `rust-version`, `keywords` and `categories` are set by each crate.
- **Testing**: unit tests and self-tests (against an in-process server where there is one) run with
  `cargo test --workspace`; integration tests against real servers are skipped unless their environment
  variables are set.

## Adding a project

1. Create `<project>/crates/<project>-*` with the layering above, and a README and ARCHITECTURE.
2. Add `"<project>/crates/*"` to `members` (and `"<project>/fuzz"` to `exclude`) in the root `Cargo.toml`, and
   its internal crates to `[workspace.dependencies]` under a `# == <project> == #` section.
3. When it has jobs of its own (integration tests, fuzzing, feature combinations), add
   `.github/workflows/<project>.yml`, triggered by changes under `<project>/` and to the shared workspace files
   (see `ironsql.yml`). Until then, `ci.yml` covers it.
4. Add it to the table above.

## Commands

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p ironsql-testsuite   # one crate
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option.

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[RFC 2865]: https://www.rfc-editor.org/rfc/rfc2865
[RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251
[MS-PSRP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-psrp/
[MS-TSWP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tswp/
[MS-GPOL]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/
[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway
[ironposh]: https://github.com/Devolutions/ironposh
[IronRDP]: https://github.com/Devolutions/IronRDP
[rustls]: https://github.com/rustls/rustls
[picky]: https://github.com/Devolutions/picky-rs
[sspi-rs]: https://github.com/Devolutions/sspi-rs
