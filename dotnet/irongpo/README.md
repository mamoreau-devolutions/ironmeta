# Devolutions.IronGpo

Group Policy in managed C#: the files and the attributes of a policy, its versions, and which policies apply to a computer or
a user. It is the peer of the Rust [`irongpo`](../../irongpo), whose [ARCHITECTURE](../../irongpo/ARCHITECTURE.md) says why it is
as it is, and what comes next.

| Project | Rust | |
| --- | --- | --- |
| `Devolutions.IronGpo.Pdu` | `irongpo-core` | formats, versions, order of the policies; no I/O |

```csharp
var policy = RegistryPolicy.Parse(file);
policy.Put(RegistryEntry.Set(@"Software\Policies\Example", "Enabled", new RegistryValue.DWord(1)));

var change = new GpoVersions(container.Version, gptIni.Version).Raise(PolicySides.Machine);
container.MachineExtensions.Add(ExtensionIds.Registry, ExtensionIds.RegistryMachineTool);
// First the directory, from change.Directory.From to change.Directory.To; then the files; then gpt.ini.
```

What cannot be read is a `WireFormatException`; what could not be read back as it is, is an `ArgumentException`.

## Differences from Rust

- `PolicySides` are flags, and stand for one side or for both.
- What a policy still depends on is a set of flags, `PolicyOutcome.NotEvaluated`. The WMI filter is in the policy.
- `AppliedPolicy` and `IgnoredLink` have the policy and the scope themselves, not their places in the lists.

## Tests

`dotnet test irongpo/Devolutions.IronGpo.slnx --artifacts-path ../target/dotnet/irongpo`, from `dotnet/`. With
`IRONGPO_TEST_POLICIES` set to a copy of the folder `Policies` in SYSVOL, its files are read and written too.
