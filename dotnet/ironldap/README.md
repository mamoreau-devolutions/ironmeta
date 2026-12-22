# ironldap for .NET

The C# implementation of [ironldap](../../ironldap/README.md): LDAP v3 (RFC 4511) and its Active Directory extensions
(MS-ADTS). It follows the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironldap/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronLdap.Pdu` | `ironldap-core`, `ironldap-pdu` | done: BER, messages, filters, URLs, controls, SDDL |
| `Devolutions.IronLdap.Connector` | `ironldap-connector` | done: binds, their acceptor, the SASL layer, StartTLS, rootDSE, the relay and its policy |
| `Devolutions.IronLdap.Tests` | the tests of every crate | follows |

Not started: the client, the test server, the proxy, the command-line tool.

```sh
dotnet test ironldap/Devolutions.IronLdap.slnx --artifacts-path ../target/dotnet/ironldap
```

## BER

`System.Formats.Asn1` does not fit LDAP, so `BerReader` and `BerWriter` port the Rust layer. In its BER mode it accepts
indefinite lengths and constructed strings, which RFC 4511 section 5.1 forbids; it refuses integers with redundant octets,
which Rust accepts; and it does not tell a message not fully received (`LdapFormatException.IsIncomplete`) from a malformed
one.

## Differences from Rust

- Message IDs, limits and counts are `int`: their range is `0..maxInt` on the wire. Encoding a negative one is an
  `ArgumentException`.
- Messages are records, but values are arrays: `==` compares them by reference. Compare encoded messages, or filters as
  strings.
- `LdapUrl.Filter` is the parsed filter, not its text.
- Decimal numbers in URLs, value ranges and SIDs have digits only; Rust also accepts a leading `+`.
- `Sddl.SecurityDescriptor` refuses ACLs and descriptors shorter than their headers; Rust accepts some.
- The acceptor cannot tell whether a Kerberos client in SPNEGO asked for signing and sealing, so `Acceptor.IsProtected` is
  true for it.
- `Policy` is stricter: it checks every sort and attribute scoped query control of a request, where Rust checks the first; it
  scrubs the result of a batch response, not only the responses inside, and recognizes one without its optional name; the
  length in a DN with a string (`S:n:...`) may count bytes, UTF-16 units or characters.

## Left out

- Signing without encryption, in either direction: the security layer is sealed or absent.
- Accepting Kerberos: `Devolutions.IronMeta.Security` accepts NTLM only, raw or in SPNEGO.
