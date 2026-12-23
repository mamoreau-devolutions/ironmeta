# ironsspi for .NET

A port of [sspi-rs](https://github.com/Devolutions/sspi-rs) to C#: Windows authentication in managed code, with no native
library to build or to ship. It is an alternative to `Devolutions.IronMeta.Security`, which calls sspi-rs and stays what the
projects use: both implement `ISecurityContextFactory`, so either one can be given to a client, a server or a proxy.
[ARCHITECTURE.md](ARCHITECTURE.md) tells how it is made.

| Project | What it has |
| --- | --- |
| `Devolutions.IronSspi.Core` | the messages, the state machines and `ManagedSecurityContext`, without I/O |
| `Devolutions.IronSspi` | what applications use: `IronSspiSecurityContextFactory`, and the exchanges with the KDCs |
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
do not. Those against Windows skip themselves elsewhere, and those against a domain controller unless the variables of
[`LiveServer`](../common/src/Devolutions.IronMeta.Common.Tests/LiveServer.cs) are set.

## State

| | Client | Server |
| --- | --- | --- |
| NTLM: NTLMv2, MIC, channel binding, signing, encryption | done | done, for the accounts that it is given |
| Negotiate (SPNEGO) with NTLM | done | done |
| Kerberos with a password, alone and in Negotiate | done | next |
| CredSSP, PKINIT, PKU2U | planned | planned |

What is not there is a `NotSupportedException` when the context is created: a server's Kerberos key, and the delegation of an
account with a password.

## The current Windows user

Only the security packages of Windows have that user's credentials, so `ClientSecurityOptions.UseCurrentUser` calls them, in
`secur32.dll`, as `Devolutions.IronMeta.Security` does: Negotiate, Kerberos and NTLM, with delegation. Elsewhere it is a
`PlatformNotSupportedException`. Together with the DNS lookups on Windows (`dnsapi.dll`), this is all that calls native code
directly.

## Kerberos

- **The KDC** is that of `ClientSecurityOptions.KdcUrl`: `tcp://` or `udp://`, with the port 88 unless it has another, or
  `https://` for a KDC proxy (MS-KKDCP). A reply that does not come over UDP is asked for again over TCP. The URL is for the
  user's own realm only. Without one, and for the realms of others, it is looked up as sspi-rs does: the variable
  `SSPI_KDC_URL_<REALM>`, then `SSPI_KDC_URL`; the KDCs that `ksetup` wrote to the registry on Windows, or `krb5.conf` elsewhere
  (`KRB5_CONFIG` names other files); then the `_kerberos._tcp` and `_kerberos._udp` records of DNS. When one does not answer, the
  next one is asked.
- **The realm** is the domain of the account, or what follows the `@` of its name, unless `[domain_realm]` of `krb5.conf` has
  another for it.
- **Encryption**: AES-128 and AES-256, with HMAC-SHA-1 (RFC 3962), and with HMAC-SHA-2 (RFC 8009), which sspi-rs does not have.
  There is no RC4 and no DES: an account or a service that has nothing else is refused.
- **Negotiate** offers Kerberos, then NTLM. It leaves Kerberos out for a target that is an address, for a password that is an NT
  hash, and when there is no KDC, the KDC does not know the account or the service, or its clock is too far off. A wrong password is
  final, so that one attempt does not count twice.
- Each context gets its own tickets: there is no cache. The user's own realm must be the one that is given: a KDC that refers the
  *user* to another realm is not followed, as in sspi-rs. Referrals to the realm of the *service* are, up to ten.

Not decided yet:

- Remote Credential Guard and DPAPI-NG (`crates/dpapi*`), to be looked at once the Kerberos server is there.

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
- The DCE style implies encryption, in NTLM.
- A Kerberos client checks the time in the server's answer against the one that it sent (RFC 4120 3.2.5), and derives keys with the
  iterations that the KDC tells, from the usual number up to a million.
- Its first message has the number of its authenticator, and the peer's messages must follow one another without a gap from the
  number that the peer announced.

## Limits

- NTLMv1 is not supported, in either direction, as in sspi-rs. Neither are anonymous logons.
- NTLM needs MD5, which .NET takes from the platform: an OpenSSL in FIPS mode refuses it.
- NTLM and RC4 are weak. They are here for the servers that have nothing else: prefer Kerberos, or protect the connection with TLS
  and bind the authentication to it.
