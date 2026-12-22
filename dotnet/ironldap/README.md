# ironldap for .NET

The C# implementation of [ironldap](../../ironldap/README.md): LDAP v3 (RFC 4511) and its Active Directory extensions
(MS-ADTS). It follows the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironldap/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronLdap.Pdu` | `ironldap-core`, `ironldap-pdu` | done: BER, messages, filters, URLs, controls, SDDL |
| `Devolutions.IronLdap.Tests` | the tests of every crate | follows |

Not started: the connector, the client, the test server, the proxy, the command-line tool.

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
