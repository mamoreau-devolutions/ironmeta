# ironsspi for .NET

A port of [sspi-rs](https://github.com/Devolutions/sspi-rs) to C#: Windows authentication in managed code only, with no native
library to build or to ship. It is an alternative to `Devolutions.IronMeta.Security`, which calls sspi-rs and stays what the
projects use: both implement `ISecurityContextFactory`, so either one can be given to a client, a server or a proxy.
[ARCHITECTURE.md](ARCHITECTURE.md) tells how it is made.

| Project | What it has |
| --- | --- |
| `Devolutions.IronSspi.Core` | the messages, the state machines and `ManagedSecurityContext`, without I/O |
| `Devolutions.IronSspi` | what applications use: `IronSspiSecurityContextFactory`, and later the exchanges with a KDC |
| `Devolutions.IronSspi.Tests` | the tests of sspi-rs with their vectors, and the port against sspi-rs and Windows |

```csharp
ISecurityContextFactory factory = IronSspiSecurityContextFactory.Instance;
using var client = factory.CreateClient(new ClientSecurityOptions
{
    Package = SecurityPackage.Negotiate,
    Credential = new NetworkCredential("alice", password, "EXAMPLE"),
    TargetName = "ldap/dc.example.com",
});
```

```sh
dotnet test ironsspi/Devolutions.IronSspi.slnx --artifacts-path ../target/dotnet/ironsspi
```

The tests need `Devolutions.Sspi` in the local feed, as the other projects do ([Commands](../README.md#commands)); the libraries
do not. Those against Windows skip themselves elsewhere.

## State

| | Client | Server |
| --- | --- | --- |
| NTLM: NTLMv2, MIC, channel binding, signing, encryption | done | done, for the accounts that it is given |
| Negotiate (SPNEGO) with NTLM | done | done |
| Kerberos, alone and in Negotiate | next | then |
| CredSSP, PKINIT, PKU2U | planned | planned |

What is not there is a `NotSupportedException` when the context is created: Kerberos, a KDC's URL, a Kerberos key, delegation and
the current Windows user. **Negotiate therefore means NTLM for now**, also for targets where sspi-rs would use Kerberos.

Not decided yet:

- The current Windows user. Only the security packages of Windows know that user's password, so it takes calls to `secur32`, as in
  `Devolutions.IronMeta.Security`, or .NET's `NegotiateAuthentication`, which gives no session key.
- Remote Credential Guard and DPAPI-NG (`crates/dpapi*`), to be looked at once Kerberos is there.

The C interface of sspi-rs (`ffi`) and its emulated smart card (`crates/winscard`) are left out.

## Differences from Rust

- A client names its computer only when `ClientSecurityOptions.Workstation` is set: sspi-rs has the name of this computer in
  NEGOTIATE in any case. That message has the name only if it is in ASCII, as the server does not know the client's character set.
- A server's CHALLENGE repeats only the flags of the client that have a meaning.
- A SPNEGO server always wants the client's `mechListMIC`.
- An NTLM server takes a channel binding of zeros as none, as MS-NLMP 2.2.2.1 defines it: it refuses the client only when it
  requires one.
- User names get the capitals of Windows, one for each UTF-16 unit, from which NTLM makes its key: sspi-rs takes those of
  Unicode, which differ for "ß", a Greek "ς" at the end of a name and Georgian letters, among others.
- `$NTLM$:` in front of a password announces its NT hash, as in sspi-rs. One that is malformed is an `ArgumentException` when the
  context is created. The names of the options have at most 4096 characters.
- The DCE style implies encryption.

## Limits

- NTLMv1 is not supported, in either direction, as in sspi-rs. Neither are anonymous logons.
- NTLM needs MD5, which .NET takes from the platform: an OpenSSL in FIPS mode refuses it.
- NTLM and RC4 are weak. They are here for the servers that have nothing else: prefer Kerberos, or protect the connection with TLS
  and bind the authentication to it.
