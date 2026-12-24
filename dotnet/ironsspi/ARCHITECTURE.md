# Architecture

## Layers

```text
ISecurityContextFactory, ISecurityContext        Devolutions.IronMeta.Core
        |
IronSspiSecurityContextFactory, KdcClient        Devolutions.IronSspi        I/O
        |
ManagedSecurityContext -> SecurityExchangeContext Devolutions.IronSspi.Core   no I/O
        |
SecurityExchange
   |-- SpnegoClient, SpnegoServer                choose one of the mechanisms they are given
   `-- Mechanism
         |-- NtlmClient, NtlmServer              keys and messages: NtlmProtection
         |-- KerberosClient, KerberosServer      keys and messages: KerberosProtection
         |     `-- KdcSession -> IKdcClient      the tickets of an account
         `-- WindowsClient                       secur32.dll, in Devolutions.IronSspi
```

- `SecurityExchangeContext` has the rules that every caller relies on, once for all mechanisms: one step at a time, none after a
  failure or after the last, messages only after the last, and nothing more once a message was refused. It turns the exceptions
  of the parsers into `SecurityContextException`, clears data that was not authentic, and disposes the keys.
- A `SecurityExchange` is one side of an exchange. `StepAsync` is asynchronous for Kerberos, whose first step asks KDCs
  (`MayWait`); NTLM never waits. Cancelling the step or disposing the context ends the wait.
- A `Mechanism` is an exchange that can also protect messages. SPNEGO is not one: it hands over to the mechanism that was chosen
  (`Active`).
- SPNEGO knows nothing of its mechanisms but their object identifiers. One mechanism can have several, as Kerberos has: Windows
  offers it by a wrong one too. A mechanism that ends with a token of the server's, as Kerberos does, may leave the signatures
  of the list to the server; one that ends with the client's, as NTLM does, does not.

## Kerberos

Nothing in the exchange does I/O: `IKdcClient` takes a message for a realm and brings the reply. The first step of
`KerberosClient` is the AS exchange, the TGS exchanges from realm to realm, which are in `KdcSession`, and the AP-REQ; the next
one checks the AP-REP, and answers it in the DCE style. `KerberosServer` checks the AP-REQ, answers it when the client asks for
a proof of the server, and checks the client's third leg in the DCE style.

For user-to-user authentication there is one more leg before that. The client's first token is a TGT-REQ
(draft-swift-win2k-krb-user2user), which names the service; the server logs on with its own `KdcSession` and sends its ticket,
but not the session key, in a TGT-REP. The client's TGS-REQ then has that ticket too (ENC-TKT-IN-SKEY), and the AP-REQ is as
usual, but for the key of its ticket. The server only answers for the name that it is configured with, before it asks any KDC,
and once it has answered it takes no ticket for the key of the service.

| Class | What it has |
| --- | --- |
| `EncryptionType`, `KerberosKey` | RFC 3961, 3962 and 8009: the keys of a password and of each use, encryption and checksums |
| `KerberosAsn`, `KerberosTypes`, `KdcMessages`, `ApplicationMessages` | the messages of RFC 4120, and the framing of RFC 4121 |
| `ServiceKeys`, `ReplayCache` | the keys of a service, and the authenticators that were already used |
| `KerberosProtection` | the tokens of messages (RFC 4121 4.2), in the layout of SSPI: all but the data comes first |
| `PkinitExchange` | one logon with a certificate: the key agreement, the request and the check of the reply |
| `PkinitMessages`, `CmsSignedData`, `SignatureAlgorithm` | the messages of RFC 4556, and the signed data around them |
| `KdcCertificate` | whether a certificate is that of a KDC of the realm |

A logon with a certificate is another AS exchange of `KdcSession`. The first request has no proof, and asks for a freshness
token; whatever the KDC says to it, short of an error that a proof cannot change, the second one has the signed key. If the KDC
does not accept the curve, the next one is tried. The KDC's reply is checked from the outside in: the signature, the
certificate, the number of the request, then the point on the curve, which .NET checks. Only the key that comes of it decrypts
the reply, in which the KDC has a checksum of the whole request (`KdcSession.CheckClient`): it shows that the KDC gave the
ticket for this request, and so to this account. Without one, the name in the reply must be the one that was asked for; if that
name is not the one in the ticket, the next KDC refuses it. The client leaves out its nonce (`clientDHNonce`), so that the KDC
must have a new key each time too (RFC 4556 3.2.3.1).

The signed data (CMS) is written here, as .NET has it in a package only, and has what PKINIT needs: one signer, told by issuer
and serial number, with signed attributes.

In `Devolutions.IronSspi`:

| Class | What it has |
| --- | --- |
| `KdcClient` | which KDC is asked: the one that answered last, then the others that were found, then a new search, once |
| `KdcLocator`, `Krb5Config`, `DnsClient` | where they are found |
| `KdcTransport`, `KdcProxyClient` | one exchange over TCP, UDP or HTTPS, with limits for its time and its size |

`KdcClient` keeps the KDCs of the user's realm apart from the others: a KDC may tell the true name of the realm in its first
reply, and a configured URL is for that realm under either name. The I/O runs as the process when the caller impersonates
another user.

`Devolutions.IronSspi.KdcServer` is the other end of these exchanges, with the messages of `Devolutions.IronSspi.Core`:
`KeyDistributionCenter` has the checks, in the order of sspi-rs, and `KdcRequestMessage` reads the requests. Whatever it is
sent, it answers: with a `KRB-ERROR` when it cannot do better. Only the envelope of a KDC proxy is refused with an exception, as
an answer would need it. The additional ticket of a user-to-user request must be that of the account that the services are said
to run as: otherwise a client could choose the key of the ticket.

DNS has no SRV records in .NET. On Windows, `dnsapi` is asked, as the system has rules of its own for names (NRPT, VPN);
elsewhere a query goes to the servers of the system's interfaces, over UDP, and over TCP when the response is cut.

| sspi-rs | Here |
| --- | --- |
| `src/crypto`, `md4` | `Crypto/LegacyCrypto.cs` |
| `src/ntlm/messages` | `Ntlm/NtlmMessages.cs`, `Ntlm/TargetInfo.cs`, `Ntlm/NtlmComputations.cs` |
| `src/ntlm/uppercase.rs` | `Ntlm/WindowsCapitals.cs` |
| `src/ntlm/mod.rs` | `Ntlm/NtlmClient.cs`, `Ntlm/NtlmServer.cs`, `Ntlm/NtlmProtection.cs` |
| `src/channel_bindings.rs` | `Ntlm/ChannelBindingHash.cs` |
| `src/negotiate` | `Negotiate/` |
| `picky-krb` | the messages in `Kerberos/` |
| `src/kerberos/client`, `src/kerberos/server` | `Kerberos/KerberosClient.cs`, `Kerberos/KdcSession.cs`, `Kerberos/KerberosServer.cs` |
| `encrypt_message` and others of `src/kerberos/mod.rs` | `Kerberos/KerberosProtection.cs` |
| `src/pk_init.rs`, `src/kerberos/kdc_cert.rs`, `src/kerberos/pa_datas.rs` | `Kerberos/Pkinit/` |
| `src/credssp` | `CredSsp/`, `Devolutions.IronSspi/CredSspStream.cs` |
| `crates/kdc` | `Devolutions.IronSspi.KdcServer/` |
| `src/kdc.rs`, `src/krb.rs`, `src/dns.rs`, `src/network_client.rs` | `Devolutions.IronSspi/Kdc/` |

## CredSSP

It is no `ISecurityContext`: it has one, of any library, and ends with it. What follows on the connection is protected by TLS
alone.

```text
CredSspStream              over an SslStream, one message in one record     Devolutions.IronSspi
   |
CredSspClient, CredSspServer    the order of the messages                   Devolutions.IronSspi.Core/CredSsp
   |-- TlsBinding               the versions, and the proofs of the public key, encrypted with the context
   |-- TsRequest                the messages (MS-CSSP 2.2.1)
   |-- TsCredentials            the account, or the smart card (2.2.1.2)
   `-- LogonStatus              why a server refuses
```

- The client sends the account only once the server has proved, with the keys of the authentication, that the public key in the
  TLS session is its own. The proofs of the two sides differ, so that none can be sent back.
- Before its own proof, the client looks at which package authenticated the server. After NTLM it goes on only without
  credentials to give, or with `AllowsNtlm`.
- Whatever fails ends the exchange for good. `CredSspServer.Refusal` is then the message for the client.
- The version must stay the one of the first message, or somebody has changed it.
- A message has at most 128 KiB, which `CredSspMessage` checks before anything is read for it.

## Windows' own SSPI

`Devolutions.IronSspi/Windows/` is all that calls Windows' packages: `Secur32` has the functions and their structures,
`SecurityPackages` gives them managed arguments, and `WindowsClient` is a `Mechanism` on top, for all three packages, as Windows
does SPNEGO itself. `IronSspiSecurityContextFactory` chooses it when `ClientSecurityOptions.ResolveBackend` says so;
`ManagedSecurityContext`, which does not have it, refuses then.

`ContextFlags` has what Windows is asked for, and checks what it granted after the last step.

The credentials of the current user are those of the thread that creates the context, whoever calls the steps. Those of an
account are acquired and used as the process, whomever the thread impersonates. `WindowsAccount` shares them between the
contexts that have the same package, name and password at the same time, and knows the password by a MAC only. Windows may
refuse the second step of an NTLM exchange when credentials of the same user are acquired during its first, so `WindowsAccount`
also keeps the two apart, for each user. A new package or password for a user may thus wait for a first step that waits for a
KDC: it does so in its own first step, which can be cancelled, and not when the context is created.

Others in the process can break credentials that are shared, by acquiring some for the same user without this order. So once a
step fails, its credentials are not given to new contexts anymore.

A step that may wait runs on a thread of its own, as the call blocks; when it is cancelled, the call goes on, and the handles
live until it ends.

## Cryptography

All of it is .NET's, but for MD4 and RC4, which .NET does not have and NTLM cannot do without. They are in `LegacyCrypto.cs`,
are internal, and have the vectors of RFC 1320 and RFC 6229. Nothing else may use them.

The key agreement and the signatures of PKINIT are .NET's `ECDiffieHellman`, `ECDsa` and `RSA`, and the chains of certificates
its `X509Chain`.

Keys are cleared when a context is disposed, or fails. Signatures, proofs and MICs are compared in constant time.

## What a server checks

In NTLM, in this order: the channel binding, the account, the client's proof of the password, then the MIC. The proof covers the
target information, so the flag there that announces the MIC can be relied on, unlike the flags of the message. A client without
a MIC is accepted, as in sspi-rs and Windows.

In Kerberos, in this order: the name of the service, which only finds the key; the ticket, with that key, and its times; the
authenticator, with the key in the ticket; that both name the same client; the channel binding; then the time of the
authenticator and that it was never used. A client that announces channel bindings (`KERB_AP_OPTIONS_CBT`) must send one, if the
server has one. The authenticators are remembered by the end of their MAC, in one place for the process: nobody can alter one
without its key, so it does not matter under which name or to which server it is sent again.

In SPNEGO, the client's signature of its list of mechanisms is what tells that nobody took the better ones off the list. The RC4
stream of NTLM starts over after that signature, while its sequence number goes on (MS-SPNG 3.3.5.1).

## Hostile input

Messages are read with `WireReader`, and those in ASN.1 with `AsnReader`; both check every length before it is used, and nothing
is allocated from a length alone. Beyond that, a list of mechanisms has at most 32, and an object identifier 64 bytes, as
reading one takes a time that grows with the square of its size. A list in a Kerberos message has at most 64, a reply of a KDC 1
MiB, and a password at most a million iterations. Signed data has at most 16 certificates. The realm that a referral names
becomes part of a DNS name and of a registry key only when it has nothing but the characters of a host name. The tests cut every
token at every length, and alter them at random.

## Tests

`NtlmClient` and `NtlmServer` take a clock and a source of random bytes from the tests. With those of an exchange of sspi-rs,
they send the same bytes, which `NativeInteropTests` checks. `ManagedSecurityContextTests` are the tests that `dotnet/common`
has for the contexts of sspi-rs, and `SystemBackendTests` those for Windows' own SSPI. Tests that give an account to Windows
have users of their own in each class, as the classes run at the same time.

`TestKdc` is a KDC in memory, which checks the requests and answers wrongly on demand. `KerberosClientTests` has the client
against it and against the server of sspi-rs, and `LiveTests` against Windows. `KdcServer/` has the tests of the KDC of sspi-rs,
which build each request by hand, to be wrong in one place. `UserToUserTests` runs against that KDC, and against the clients of
sspi-rs and of Windows through `SspiPeer`, which calls their functions with a flag that the shared options do not have. The
server of sspi-rs cannot take part, as its C functions have no way to give it an account and a KDC, nor can that of Windows on a
computer out of the domain. The vectors are those of the RFCs, and a message of Windows from the tests of sspi-rs.

`PkinitTests` has the logons with a certificate at the same KDC (`PkinitKdc`), with the certificates of `TestPki`, which are
made for each run. `SmartCardInteropTests` lets the client of sspi-rs log on there with its smart card in software. The
variables of the process tell it about the card, for all its logons, so the test starts another process for that.
`LivePkinitTests` needs a certificate for a user of the domain (`IRONMETA_TEST_CERTIFICATE`).

`CredSsp/` has both sides of CredSSP over TLS in memory (`TlsPair`), then peers that cheat, with an authentication that protects
nothing. `CredSspTlsTests` shows what the client takes from .NET's TLS, with a server that signs the handshake with any key and
sends what it is told to (`ScriptedTlsServer`). The clients of sspi-rs and of Windows, which have the TLS session in their own package, log on to our server through
`SspiPeer`. Our client logs on to the server of sspi-rs in the test server of `ironwmi` (`IRONWMI_TEST_RUST_SERVER` names the
program), and to Remote Desktop of the Windows machine that `IRONMETA_TEST_RDP` names, with the account of `LiveServer`.
