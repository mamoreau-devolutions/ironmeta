# irongpo

Group Policy: what a policy is made of, in Active Directory and in SYSVOL, and which policies apply to a computer or a user.

| Crate | |
| --- | --- |
| [`irongpo-core`](crates/irongpo-core) | The files (`gpt.ini`, `registry.pol`, `GptTmpl.inf`, `scripts.ini`), the attributes, the versions, and the order of the policies that apply, permissions, and our backup format. No I/O and no dependencies |
| [`irongpo-tokio`](crates/irongpo-tokio) | The policies of a domain over LDAP and SMB, from one domain controller: list, settings, links, what applies to a computer or a user, backups, and changes, each as a plan that can be shown, resumed and repaired |
| [`irongpo-proxy`](crates/irongpo-proxy) | The rules for the LDAP and the SMB proxy together, for clients that may read one policy and nothing else |

The C# port is in [`dotnet/irongpo`](../dotnet/irongpo).

See [ARCHITECTURE.md](ARCHITECTURE.md) for the decisions, and for what is not here.

```sh
cargo test -p irongpo-core -p irongpo-tokio -p irongpo-proxy
```

With `IRONGPO_TEST_POLICIES` set to a copy of the folder `Policies` in SYSVOL, the tests also read and write its files, and
expect the same bytes. For the tests with a real domain, see [`irongpo-tokio`](crates/irongpo-tokio#tests).
