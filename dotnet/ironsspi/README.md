# ironsspi for .NET

A port of [sspi-rs](https://github.com/Devolutions/sspi-rs) to C#: Windows authentication in managed code, with no native
library to build or to ship. It is an alternative to `Devolutions.IronMeta.Security`, which calls sspi-rs and stays what the
projects use: both implement `ISecurityContextFactory`, so either one can be given to a client, a server or a proxy.
[ARCHITECTURE.md](ARCHITECTURE.md) tells how it is made.

| Project | What it has |
| --- | --- |
| `Devolutions.IronSspi.Core` | the messages, the state machines and `ManagedSecurityContext`, without I/O |
| `Devolutions.IronSspi` | what applications use: `IronSspiSecurityContextFactory`, and the exchanges with the KDCs |
| `Devolutions.IronSspi.KdcServer` | a small KDC for tests and for proxies, without I/O (`crates/kdc` of sspi-rs) |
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
| Kerberos, alone and in Negotiate | done, with a password or a certificate | done, with the key of the service |
| User-to-user Kerberos | done | done, with the account of the service and its KDC |
| CredSSP, with a password or no account | done | done |
| CredSSP, with a smart card | done | refused |
| PKU2U | left out | left out |

What is not there is a `NotSupportedException` when the context is created, such as delegation with the port.

## Windows' own SSPI

`ClientSecurityOptions.Backend` chooses between the port and the security packages of Windows (`secur32.dll`), as it does for
`Devolutions.IronMeta.Security`: Negotiate, Kerberos and NTLM, with delegation.

- `Auto`, the default, is the port for an account, and Windows for `UseCurrentUser`, whose credentials nothing else has.
- `System` is Windows for an account with its password too. Windows finds the KDC itself, or asks the KDC proxy of an
  `https://` `KdcUrl`, whose certificate the machine must trust. The URL of a KDC is refused, and so are a password that is an
  NT hash and the `KerberosClientOptions` below. Elsewhere than on Windows, it is a `PlatformNotSupportedException`, also for
  the current user.
- `Portable` is always the port, and an error for the current user.

A login with NTLM through Windows may fail with `InvalidToken` when the same process gives the same user to Windows again
during its first step. The contexts here keep out of each other's way, but cannot do so for another library, such as
`NegotiateAuthentication`, which has the same user at the same time.

A login through Windows fails when it does not get what was asked for: signing, encryption, the order of the messages and, but
for NTLM, the proof of the server's identity. Delegation is the domain's to give: `ISecurityContext.IsDelegated` tells whether
the server got it.

Neither ever takes over from the other. A server is always the port. Together with the DNS lookups on Windows (`dnsapi.dll`),
this is all that calls native code directly.

## Kerberos

- **The KDC** is that of `ClientSecurityOptions.KdcUrl`: `tcp://` or `udp://`, with the port 88 unless it has another, or
  `https://` for a KDC proxy (MS-KKDCP). A reply that does not come over UDP is asked for again over TCP. The URL is for the
  user's own realm only. Without one, and for the realms of others, it is looked up as sspi-rs does: the variable
  `SSPI_KDC_URL_<REALM>`, then `SSPI_KDC_URL`; the KDCs that `ksetup` wrote to the registry on Windows, or `krb5.conf` elsewhere
  (`KRB5_CONFIG` names other files); then the `_kerberos._tcp` and `_kerberos._udp` records of DNS. When one does not answer,
  the next one is asked.
- **The realm** is the domain of the account, or what follows the `@` of its name, unless `[domain_realm]` of `krb5.conf` has
  another for it.
- **Names** are in UTF-8 and have no case, as in Windows (MS-KILE 3.1.5.7). Their capitals, which the realm of an account gets,
  are those of Windows on every machine.
- **Encryption**: AES-128 and AES-256, with HMAC-SHA-1 (RFC 3962), and with HMAC-SHA-2 (RFC 8009), which sspi-rs does not have.
  There is no RC4 and no DES: an account or a service that has nothing else is refused.
- **Negotiate** offers Kerberos, then NTLM. It leaves Kerberos out for a target that is an address, for a password that is an NT
  hash, and when there is no KDC, the KDC does not know the account or the service, or its clock is too far off. A wrong
  password is final, so that one attempt does not count twice.
- Each context gets its own tickets: there is no cache. The user's own realm must be the one that is given: a KDC that refers
  the *user* to another realm is not followed, as in sspi-rs. Referrals to the realm of the *service* are, up to ten.
- **A server** needs no KDC. It takes the tickets that `ServerSecurityOptions.KerberosKey` decrypts, for clocks that are at most
  five minutes apart, each authenticator once: the whole process remembers them. The keys of the password are derived when the
  first ticket needs one. `KerberosServerOptions.MaxClockSkew` allows more or less than the five minutes.
- **User-to-user** (`KerberosClientOptions.UserToUser`, `KerberosServerOptions.AcceptUserToUser`) is for a service that runs as
  a user, as Remote Desktop has it: the client asks for the ticket of the server's own account first, and gets one for its
  session key. The server then does ask its KDC, with the account of its key, once for each such client. It works with Windows
  in both directions. In the DCE style only the port and sspi-rs know it: Windows' client brings an ordinary ticket then, and
  its server refuses the request.
- **Delegation** is as far as in sspi-rs: `KerberosClientOptions.Forwardable` asks the KDC for tickets that could be forwarded,
  but nothing forwards them. Only Windows' own SSPI delegates.

These options are not in the shared `ISecurityContextFactory`, so they are arguments of `IronSspiSecurityContextFactory`'s own
overloads:

```csharp
using var client = IronSspiSecurityContextFactory.Instance.CreateClient(
    options, new KerberosClientOptions { UserToUser = true });
```

## Certificates and smart cards

`KerberosClientOptions.Certificate` logs the user on with a certificate instead of a password (PKINIT, RFC 4556 and MS-PKCA),
alone or in Negotiate, which has no NTLM then:

```csharp
using var client = IronSspiSecurityContextFactory.Instance.CreateClient(
    new ClientSecurityOptions
    {
        Package = SecurityPackage.Negotiate,
        Credential = new NetworkCredential("", ""), // The account is that of the certificate.
        TargetName = "ldap/dc.example.com",
    },
    new KerberosClientOptions { Certificate = certificate });
```

- **The key** only signs, and .NET does that: it may be in a file, or on a smart card, whose certificate is in the user's store
  on Windows. Windows asks for the PIN then, unless the caller has set it on the key (`CngKey.SetProperty` with `SmartCardPin`).
  Keys are for RSA or for ECDSA on P-256, P-384 and P-521.
- **The account** is the user principal name of the certificate, unless `Credential` names one. A password beside a certificate
  is an `ArgumentException`.
- **The KDC** has to prove that it is one. Its certificate must lead to a root that the system trusts, or to one of
  `KdcAuthorities` if there are any, and to nothing else then. It must be for a KDC, as must its authorities if they are
  limited to some purposes, and name the realm, as those of the "Kerberos Authentication" template do. A certificate for any
  server, which older templates give to domain controllers, is accepted when it has the name of the KDC: that is `KdcHostName`,
  or the host of a `KdcUrl` which is not a KDC proxy. Whether a certificate was revoked is not checked, and nothing is
  downloaded: the client may have no network before it has logged on.
- **The KDC has to confirm the account**, with a checksum of the request in its reply (RFC 6806 11), as Windows Server 2025 does:
  the certificates alone do not tell for whom the ticket is. From a KDC that does not, a ticket is accepted only when
  `Credential` has the name of the account and its realm as the KDC has them, and not with a user principal name.
- **The key agreement** is on an elliptic curve (RFC 5349): P-256, then P-384 and P-521 for a KDC that wants more, whichever key
  the certificate has. A KDC without them, before Windows Server 2008 R2, cannot be used: .NET has no Diffie-Hellman in finite
  fields. The signatures are with SHA-256, or longer for longer keys; SHA-1 is only accepted from the KDC. This was tried with
  Windows Server 2025, with certificates for RSA and for P-256.

## CredSSP

CredSSP (MS-CSSP) authenticates inside a TLS session, proves that both sides are in the same one, and then gives the user's
password to the server: Remote Desktop has it, and WinRM. `CredSspStream` runs either side over an `SslStream`, with any
`ISecurityContext` of either library for the authentication:

```csharp
// After the TLS handshake, whose check of the certificate may accept any: with Kerberos, the exchange proves the server's key.
using var security = IronSspiSecurityContextFactory.Instance.CreateClient(options);
await CredSspStream.AuthenticateAsClientAsync(tls, security, account, cancellationToken);
// When PROTOCOL_HYBRID_EX was agreed on:
var authorization = await CredSspStream.ReadAuthorizationAsync(tls, cancellationToken);
```

- `CredSspClient` and `CredSspServer` are the same without I/O, for a protocol that carries the messages in another way, as
  WinRM does. `CredSspMessage` tells where a message ends.
- The versions are 5 and 6, whose proof of the public key is a hash with a random number of the client (CVE-2018-0886). A peer
  with an older one, a Windows without the updates of 2018, is refused.
- The server gets the account that the client passes for that, which need not be that of the authentication, or none (Restricted
  Admin). An NT hash is refused there, as the server would take it for the password.
- A server that refuses the client says why with an `NTSTATUS`, as Windows does; `SecurityContextException.Status` has it on the
  client's side. A wrong password and an unknown user look the same.
- **After NTLM the server gets no credentials**, and `SecurityContextException` has the status `SEC_E_POLICY_NLTM_ONLY`
  (0x8009035F), as with Windows' policy for the delegation. Only Kerberos proves that the server is the one of the target name,
  and Negotiate also ends with NTLM when it finds no KDC, which anyone on the network can bring about. `allowsNtlm: true` gives
  the credentials after NTLM too: for a server whose certificate the TLS handshake has checked for its name, or which is known
  in another way. An IP address as the target always means NTLM. Without credentials to give, NTLM is accepted.
- The server must have the key of its certificate, which the TLS handshake proves whatever the check of the certificate says.
- The limit for the time is the caller's, with the `CancellationToken`.
- `AuthenticateAsClientWithSmartCardAsync` gives the server a smart card instead (`SmartCardCredential`): its PIN, and the names
  under which the server's Windows finds the key. The authentication before that is one with the certificate of the card. A
  server of the port has no use for it, and refuses it, as it does the credentials of Remote Credential Guard.

## The KDC

`KeyDistributionCenter` answers the requests of the users with their passwords, and gives them tickets for the services that it
is configured with. It takes a message and returns the answer, also in the envelope of a KDC proxy: the caller brings the
network. It is no domain controller: it has AES with HMAC-SHA-1 only, one realm, tickets of an hour, and no groups in them.

Not decided yet:

- PKU2U, left out for now, on every system. `SecurityPackage` has no name for it, so nobody can ask for it and get something
  else. That of Windows has no elliptic curves, unlike its Kerberos, but only finite-field Diffie-Hellman with groups of 1024
  and 2048 bits (seen in `pku2u.dll`), for which .NET has no class. On Windows, the `DH` algorithm of CNG (`bcrypt.dll`) has
  both groups and gives the raw secret, as a trial showed: a version for Windows only could start from there.
- Remote Credential Guard: CredSSP that gives the server tickets instead of the password.
- DPAPI-NG (`crates/dpapi*`), which `Devolutions.IronMeta.Security` has.
- Kerberos through the server (IAKERB), for a client that reaches no KDC.

The C interface of sspi-rs (`ffi`) and its emulated smart card (`crates/winscard`) are left out.

## Speed

Is the port lighter than sspi-rs at first? No: in a fresh process, the first login takes the same CPU time with NTLM, but twice
as much with Kerberos, and more than three times as much with CredSSP. About half of that or more is .NET's compiler, as the
code of sspi-rs is compiled already. An application that is compiled ahead of time saves a sixth to almost half of the port's
CPU time, but sspi-rs gains too, and stays ahead except with NTLM. Later they are close, and the port seals as fast or faster.

First logins, where "compiled" is ahead of time with ReadyToRun, and "before" is the port until it was changed to give the
compiler less to do:

| | sspi-rs | sspi-rs, all compiled | the port, before | the port | the port, itself compiled | the port, all compiled | Windows |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **CPU time**: NTLM | 28 ms | 20 ms | 32 ms | 28 ms | 19 ms | 15 ms | 28 + 3 ms |
| Kerberos | 54 ms | 47 ms | 131 ms | 112 ms | 91 ms | 89 ms | 37 + 7 ms |
| Negotiate, with Kerberos | 59 ms | 50 ms | 142 ms | 121 ms | 95 ms | 91 ms | 37 + 8 ms |
| CredSSP with NTLM, and its TLS | 45 ms | 43 ms | 178 ms | 161 ms | 135 ms | 133 ms | 64 + 10 ms |
| **Of that, .NET's compiler**: NTLM | 17 ms | 1 ms | 28 ms | 23 ms | 11 ms | 4 ms | 20 ms |
| Kerberos | 28 ms | 10 ms | 81 ms | 63 ms | 31 ms | 25 ms | 28 ms |
| Negotiate, with Kerberos | 31 ms | 11 ms | 92 ms | 70 ms | 33 ms | 27 ms | 28 ms |
| CredSSP with NTLM, and its TLS | 7 ms | 0 ms | 92 ms | 74 ms | 41 ms | 35 ms | 8 ms |
| **Elapsed**: NTLM | 32 ms | 25 ms | 35 ms | 31 ms | 24 ms | 21 ms | 36 ms |
| Kerberos | 80 ms | 70 ms | 168 ms | 144 ms | 118 ms | 122 ms | 75 ms |
| Negotiate, with Kerberos | 85 ms | 78 ms | 167 ms | 153 ms | 125 ms | 118 ms | 74 ms |
| CredSSP with NTLM, and its TLS | 52 ms | 51 ms | 192 ms | 176 ms | 152 ms | 144 ms | 81 ms |
| **Memory** after it: NTLM / Kerberos | 1.5 / 1.6 MB | 1.6 / 1.7 MB | 0.9 / 2.6 MB | 0.7 / 2.0 MB | 0.5 / 2.1 MB | 0.6 / 2.2 MB | 0.8 / 1.1 MB |
| Negotiate / CredSSP | 1.7 / 1.5 MB | 1.8 / 1.6 MB | 2.6 / 3.7 MB | 2.1 / 3.2 MB | 2.2 / 3.3 MB | 2.2 / 3.3 MB | 1.1 / 2.5 MB |

To have all compiled, an application sets `PublishReadyToRun` to `true` and is published for one `RuntimeIdentifier`; the port
alone is compiled if its package is built so. The files are then two and a half times as large: 795 KB instead of 315 KB for the
two of the port, and 1,266 KB instead of 502 KB with the two of `dotnet/common` that it needs.

Later logins, and sealing:

| | sspi-rs | the port | Windows |
| --- | --- | --- | --- |
| **Hundredth login**, CPU time: NTLM | 0.40 ms | 0.26 ms | 0.64 + 0.8 ms |
| Kerberos | 8.0 ms | 10.0 ms | 2.1 + 4.7 ms |
| Negotiate, with Kerberos | 8.3 ms | 9.8 ms | 2.1 + 4.9 ms |
| CredSSP with NTLM, and its TLS | 4.1 ms | 4.3 ms | 2.0 + 7.6 ms |
| **Sealing** 100 bytes: NTLM / Kerberos | 1.8 / 28 µs | 1.4 / 3.5 µs | 1.5 / 3.7 µs |
| Sealing 64 KiB: NTLM / Kerberos | 296 / 408 µs | 302 / 227 µs | 289 / 233 µs |

- These are the medians of fresh processes, 40 for each cell of the first table and 35 to 39 of the second, in turn, on one fast
  core of a Core Ultra 9 285HX with Windows 11 and .NET 10, in a Release build of 2026-12-23. Only the client is in the process,
  after .NET has started and reached the server, which takes about 130 ms more in each. Kerberos is with a real domain
  controller. The memory is what the private bytes grow by.
- What is compiled was so with the Crossgen of .NET 10.0.16, one file at a time, as the SDK does it, but not by publishing an
  application. .NET's own libraries are compiled in any case.
- What Windows does in `lsass.exe` is behind the `+`. CredSSP makes it work for the others too: at the hundredth login, 2 ms
  with sspi-rs and 6 ms with the port, most of it for .NET's TLS.
- The CPU time of the first login was within about 5 % of the median in half of the runs, but the same login takes up to a
  quarter more or less at another time, so only figures of the same table compare. The hundredth is the mean of twenty logins
  from there. It varies more: with the port, a quarter of the runs took over 12 ms for Kerberos, and over 8 ms for CredSSP. At
  the thousandth, in four processes, Kerberos took 5.3 ms with the port and 5.9 ms with sspi-rs. The computer was in use, which
  the elapsed times show most.
- With CredSSP, TLS alone is about half of the port's first login: that is .NET's `SslStream`, which a program may have loaded
  already. sspi-rs and Windows bring their own TLS.
- What the compiler has to do depends on how the code is written. Each `async` method costs it about 1 ms, and each new value
  type that such methods return a few more, so a login goes through few of them, which return references. Lists of value types,
  long tables that are not spans, and types of `System.Net.Http` where no HTTP is needed also add to it.
- What the compiler still does when all is compiled is mostly .NET's generic code over types of others, for `async` methods
  above all, and code of .NET that is not compiled ahead of time. NativeAOT has no compiler at run time; it was not measured.

## Differences from Rust

- The KDC knows a user by the whole name in the request, tells errors in words of its own instead of repeating the request, and
  says nothing of how to make the key of a user that it does not know. It checks its configuration when it is created.
- A client names its computer only when `ClientSecurityOptions.Workstation` is set: sspi-rs has the name of this computer in
  NEGOTIATE in any case. That message has the name only if it is in ASCII, as the server does not know the client's character
  set.
- A server's CHALLENGE repeats only the flags of the client that have a meaning.
- A SPNEGO server always wants the client's `mechListMIC`, unless the client's first token was enough: that of Kerberos, as its
  first choice. Between Kerberos and NTLM, the client chooses, where sspi-rs prefers Kerberos.
- A Kerberos server refuses a GSS checksum that is malformed, and its own answer when it is sent back as the client's, in the
  DCE style. It knows a used authenticator by the authenticator itself, where sspi-rs compares the names and the time in it.
- `$NTLM$:` in front of a password announces its NT hash, as in sspi-rs. One that is malformed is an `ArgumentException` when
  the context is created. The names of the options have at most 4096 characters.
- The DCE style implies encryption, in NTLM.
- A Kerberos client checks the time in the server's answer against the one that it sent (RFC 4120 3.2.5), and derives keys with
  the iterations that the KDC tells, from the usual number up to a million.
- A logon with a certificate always agrees on the key on an elliptic curve. The request has a second checksum, with SHA-256, for
  KDCs without SHA-1, and gives back the KDC's freshness token (RFC 8070). The answer has at most 16 certificates.
- CredSSP takes its messages apart strictly, except for fields of later versions.
- The messages of its peer must follow one another without a gap, from the number that the peer announced: sspi-rs leaves that
  to its caller.

## Limits

- NTLMv1 is not supported, in either direction, as in sspi-rs. Neither are anonymous logons.
- NTLM needs MD5, which .NET takes from the platform: an OpenSSL in FIPS mode refuses it.
- NTLM and RC4 are weak. They are here for the servers that have nothing else: prefer Kerberos, or protect the connection with
  TLS and bind the authentication to it.
