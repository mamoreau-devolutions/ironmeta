# ironmeta for .NET

C# implementations of the protocols in this repository, next to the Rust ones: both stay complete and behave the same.
The code is managed C#; only Windows authentication is native, from [sspi-rs] through its
`Devolutions.Sspi` NuGet package, built from the `sspi-rs` submodule.

```text
dotnet/
  Directory.Build.props        target frameworks, warnings as errors, package metadata
  global.json                  the .NET 10 SDK
  NuGet.config                 nuget.org, and the local feed for Devolutions.Sspi
  build-sspi.ps1               builds Devolutions.Sspi into the local feed
  common/                      shared: binary readers and writers, connections, authentication
  <project>/                   parallel to /<project>: ironsql, ironsmb, ironldap, ironmsrpc, ironssh, ironwmi
    Devolutions.<Project>.slnx
    README.md                  packages, state of the port, differences from Rust
    src/Devolutions.<Project>.*
```

Libraries target `net8.0` and `net10.0` on Windows, Linux and macOS, and are trimming and NativeAOT safe. Tests run on
`net10.0`.

## Commands

First build `Devolutions.Sspi`, once for each version, into the local feed `target/nuget`. It needs [PowerShell] 7, a Rust
toolchain with a C compiler, and the submodule:

```sh
git submodule update --init sspi-rs
pwsh dotnet/build-sspi.ps1
```

Without it, restoring fails with `NU1301` (no such source) or `NU1102` / `NU1103` (no such version). The version ends with
the sspi-rs commit it is built from: when the submodule moves, build the new version (`-Version`), then change the
reference in `common/src/Devolutions.IronMeta.Security`.

Run the others from `dotnet/`, where `global.json` applies. Give each build that runs at the same time its own output directory:

```sh
dotnet build ironsql/Devolutions.IronSql.slnx --artifacts-path ../target/dotnet/ironsql
dotnet test  ironsql/Devolutions.IronSql.slnx --artifacts-path ../target/dotnet/ironsql
dotnet format ironsql/Devolutions.IronSql.slnx --verify-no-changes
```

There is no solution of everything, because several sessions work here at once: CI builds and tests each
`*/*.slnx` in turn.

[PORTING.md](PORTING.md) has the rules of the port.

[sspi-rs]: https://github.com/Devolutions/sspi-rs
[PowerShell]: https://github.com/PowerShell/PowerShell
