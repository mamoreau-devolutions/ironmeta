# Architecture

## Layers

```text
ISecurityContextFactory, ISecurityContext        Devolutions.IronMeta.Core
        |
IronSspiSecurityContextFactory                   Devolutions.IronSspi        I/O
        |
ManagedSecurityContext -> SecurityExchangeContext Devolutions.IronSspi.Core   no I/O
        |
SecurityExchange
   |-- SpnegoClient, SpnegoServer                choose one of the mechanisms they are given
   `-- Mechanism
         `-- NtlmClient, NtlmServer              keys and messages: NtlmProtection
```

- `SecurityExchangeContext` has the rules that every caller relies on, once for all mechanisms: one step at a time, none after a
  failure or after the last, messages only after the last, and nothing more once a message was refused. It turns the exceptions of
  the parsers into `SecurityContextException`, clears data that was not authentic, and disposes the keys.
- A `SecurityExchange` is one side of an exchange. `StepAsync` is asynchronous for the mechanisms that will ask a KDC; NTLM and
  SPNEGO never wait.
- A `Mechanism` is an exchange that can also protect messages. SPNEGO is not one: it hands over to the mechanism that was chosen
  (`Active`).
- SPNEGO knows nothing of its mechanisms but their object identifiers. One mechanism can have several, as Kerberos will.

| sspi-rs | Here |
| --- | --- |
| `src/crypto`, `md4` | `Crypto/LegacyCrypto.cs` |
| `src/ntlm/messages` | `Ntlm/NtlmMessages.cs`, `Ntlm/TargetInfo.cs`, `Ntlm/NtlmComputations.cs` |
| `src/ntlm/mod.rs` | `Ntlm/NtlmClient.cs`, `Ntlm/NtlmServer.cs`, `Ntlm/NtlmProtection.cs` |
| `src/channel_bindings.rs` | `Ntlm/ChannelBindingHash.cs` |
| `src/negotiate` | `Negotiate/` |

## Cryptography

All of it is .NET's, but for MD4 and RC4, which .NET does not have and NTLM cannot do without. They are in `LegacyCrypto.cs`, are
internal, and have the vectors of RFC 1320 and RFC 6229. Nothing else may use them.

Keys are cleared when a context is disposed, or fails. Signatures, proofs and MICs are compared in constant time.

## What a server checks

In NTLM, in this order: the channel binding, the account, the client's proof of the password, then the MIC. The proof covers the
target information, so the flag there that announces the MIC can be relied on, unlike the flags of the message. A client without a
MIC is accepted, as in sspi-rs and Windows.

In SPNEGO, the client's signature of its list of mechanisms is what tells that nobody took the better ones off the list. The RC4
stream of NTLM starts over after that signature, while its sequence number goes on (MS-SPNG 3.3.5.1).

## Hostile input

Messages are read with `WireReader`, and SPNEGO with `AsnReader`; both check every length before it is used, and nothing is
allocated from a length alone. Beyond that, a list of mechanisms has at most 32, and an object identifier 64 bytes, as reading one
takes a time that grows with the square of its size. The tests cut every token at every length, and alter them at random.

## Tests

`NtlmClient` and `NtlmServer` take a clock and a source of random bytes from the tests. With those of an exchange of sspi-rs, they
send the same bytes, which `NativeInteropTests` checks. `ManagedSecurityContextTests` are the tests that `dotnet/common` has for
the contexts of sspi-rs.
