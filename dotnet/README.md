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
  <project>/                   parallel to /<project>: ironsql, ironsmb, ironldap, ironmsrpc, ironssh, ironradius, ironrdweb, irongpo, ironwmi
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

## Portable or Windows SSPI

Clients that use Windows authentication (NTLM, Kerberos, SPNEGO) choose the library at run time, with
`ClientSecurityOptions.Backend`:

| `SecurityBackend` | Library | For |
| --- | --- | --- |
| `Auto` (default) | `System` for `UseCurrentUser`, otherwise `Portable` | |
| `Portable` | that of the factory: sspi-rs, or IronSspi in C# | an account with its password, on every platform; a KDC URL or a KDC proxy |
| `System` | `secur32.dll` on Windows | the current user, or an account with its password; delegation; a KDC proxy |
| | GSSAPI on Linux and macOS | the current user, with the Kerberos ticket of `kinit`; delegation |

Windows finds the KDC itself, or takes the `https://` URL of a KDC proxy whose certificate the machine trusts, and follows the
policies of the machine. What the chosen library cannot do is an error, never a silent change to the other. A credential or a
KDC URL that a connector gives for a connection, as for Devolutions Gateway, always uses the portable one, except a KDC proxy
for the current user. Servers always use the portable one too.

On Linux and macOS, the current user is the one whose ticket is in the default cache. The Kerberos library of the system
(`libgssapi_krb5.so.2` of MIT Kerberos, `GSS.framework`) is loaded when it is first needed, and its own settings (`krb5.conf`)
tell where the KDC or its proxy is: a KDC URL is an error there. NTLM is one too, as there is only a ticket. It is tested
against Active Directory from Linux, not yet from macOS.

## Certificates of TLS servers on Windows

The TLS of Windows cannot use a private key that is only in memory, so servers and proxies get their certificate from a
PKCS#12 file (PFX) that .NET imports. By default the key then goes to a file that Windows protects with what the user
logged on with. While a program imports one, nothing else should log the same account on with other credentials for the
network (`runas /netonly`, or `LogonUser` with `LOGON32_LOGON_NEW_CREDENTIALS`): the new key may become unreadable, often
for good, and the handshakes of the server then fail with "The credentials supplied to the package were not recognized".
Importing the file again gives a new key. Import certificates once, as the program starts, rather than for each connection.
In our tests, keys that were there before such a logon stayed usable. A service that cannot rule this out can use a
certificate from the store of the machine, or import with `X509KeyStorageFlags.MachineKeySet`, which takes an
administrator: such keys do not depend on the logon of a user.

[PORTING.md](PORTING.md) has the rules of the port.

[sspi-rs]: https://github.com/Devolutions/sspi-rs
[PowerShell]: https://github.com/PowerShell/PowerShell
