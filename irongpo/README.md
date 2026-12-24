# irongpo

Group Policy: what a policy is made of, in Active Directory and in SYSVOL, and which policies apply to a computer or a user.

| Crate | |
| --- | --- |
| [`irongpo-core`](crates/irongpo-core) | The files (`gpt.ini`, `registry.pol`, `GptTmpl.inf`, `scripts.ini`), the attributes, the versions, and the order of the policies that apply. No I/O and no dependencies |

The C# port is in [`dotnet/irongpo`](../dotnet/irongpo).

There is no client yet: whoever uses the crate reads and writes the attributes over LDAP and the files over SMB. See
[ARCHITECTURE.md](ARCHITECTURE.md) for what comes next.

```sh
cargo test -p irongpo-core
```

With `IRONGPO_TEST_POLICIES` set to a copy of the folder `Policies` in SYSVOL, the tests also read and write its files, and
expect the same bytes.
