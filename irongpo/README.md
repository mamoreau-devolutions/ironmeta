# irongpo

Group Policy: what a policy is made of, in Active Directory and in SYSVOL, and which policies apply to a computer or a user.

| Crate | |
| --- | --- |
| [`irongpo-core`](crates/irongpo-core) | The files (`gpt.ini`, `registry.pol`, `GptTmpl.inf`, `scripts.ini`), the attributes, the versions, and the order of the policies that apply, permissions, and our backup format. No I/O and no dependencies |
| [`irongpo-tokio`](crates/irongpo-tokio) | Reads the policies of a domain over LDAP and SMB, from one domain controller: list, settings, links, what applies to a computer or a user, and backups |

The C# port is in [`dotnet/irongpo`](../dotnet/irongpo).

The client only reads yet. See [ARCHITECTURE.md](ARCHITECTURE.md) for what comes next.

```sh
cargo test -p irongpo-core -p irongpo-tokio
```

With `IRONGPO_TEST_POLICIES` set to a copy of the folder `Policies` in SYSVOL, the tests also read and write its files, and
expect the same bytes. For the tests with a real domain, see [`irongpo-tokio`](crates/irongpo-tokio#tests).
