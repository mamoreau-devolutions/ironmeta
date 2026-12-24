# Devolutions.IronGpo

Group Policy in managed C#: the files and the attributes of a policy, its versions, which policies apply to a computer or
a user, and a client that reads and changes them on a domain controller. It is the peer of the Rust
[`irongpo`](../../irongpo), whose [ARCHITECTURE](../../irongpo/ARCHITECTURE.md) says why it is as it is.

| Project | Rust | |
| --- | --- | --- |
| `Devolutions.IronGpo.Pdu` | `irongpo-core` | formats, versions, permissions, order of the policies, backups, plans for changes; no I/O |
| `Devolutions.IronGpo` | `irongpo-tokio` | reads the policies of a domain, over LDAP and SMB, backs them up into folders, and carries out plans |
| `Devolutions.IronGpo.Proxy` | `irongpo-proxy` | the rules for the LDAP and the SMB proxy together, for clients that may read one policy and nothing else |

```csharp
var policy = RegistryPolicy.Parse(file);
policy.Put(RegistryEntry.Set(@"Software\Policies\Example", "Enabled", new RegistryValue.DWord(1)));

var change = new GpoVersions(container.Version, gptIni.Version).Raise(PolicySides.Machine);
container.MachineExtensions.Add(ExtensionIds.Registry, ExtensionIds.RegistryMachineTool);
// First the directory, from change.Directory.From to change.Directory.To; then the files; then gpt.ini.
```

```csharp
await using var client = await GroupPolicyClient.ConnectAsync(new GroupPolicyClientOptions
{
    Server = "dc1.example.com",
    Credential = new NetworkCredential("reader", password, "EXAMPLE"),
});
foreach (var policy in (await client.ListPoliciesAsync()).Policies)
{
    Console.WriteLine($"{policy.Container.DisplayName}: {policy.Versions}, owner {policy.Permissions?.Owner}");
}

var resulting = await client.GetUserPoliciesAsync("alice", new UserPolicyOptions { Computer = "PC1$" });
await BackupFolder.WriteAsync(await client.BackUpAsync(id), folder);
```

A change is a plan first, which can be shown (`ToString`), and does nothing until `ApplyAsync` gets it:

```csharp
var edit = await client.Plan.EditAsync(id);
edit.SetRegistry(PolicySides.Machine, policy);
var plan = edit.ToPlan();
Console.Write(plan);
try
{
    await client.ApplyAsync(plan);
}
catch (PolicyPlanInterruptedException e)
{
    // Later, also from another connection to the same domain controller.
    await client.ResumeAsync(plan, e.Done);
}

await client.ApplyAsync(await client.Plan.LinkAsync("OU=Staff,DC=example,DC=com", id, order: 1));
```

`FindProblemsAsync` finds without the plan what an interruption left, and `Plan.RepairAsync` has a plan for each problem. The
default policies of the domain are never deleted, and changed only by plans of `PlanWithDefaultPolicies`. The
[README of the Rust client](../../irongpo/crates/irongpo-tokio/README.md#changes) says more about each change.

`BackUpAsync` makes a backup of a policy, and `BackupFolder` writes and reads its folder. `Plan.RestoreAsync` makes a new policy
from one, and `Plan.RestoreOverAsync` puts one in place of the settings of a policy. `PolicyRestoreOptions` has the map for
accounts and paths. The warnings of the plan say what of another domain is not in it.

The directory and SYSVOL are read from the same domain controller, `client.Controller`. With a `Locator`, `Server` is the domain,
and DNS says which one. What is wrong with the policies is a `GroupPolicyException`; errors of the connections are those of the
LDAP and SMB clients.

What cannot be read is a `WireFormatException`; what could not be read back as it is, is an `ArgumentException`.

## Differences from Rust

- `PolicySides` are flags, and stand for one side or for both.
- What a policy still depends on is a set of flags, `PolicyOutcome.NotEvaluated`. The WMI filter is in the policy.
- `AppliedPolicy` and `IgnoredLink` have the policy and the scope themselves, not their places in the lists.
- One set of options has the account, the package, the backend and the KDC for both connections. An `IStreamConnector` opens both,
  and a credential or a KDC that it hands over wins.
- `SysvolState.NotReadable` has the exception, not its text.
- A plan that stops is a `PolicyPlanInterruptedException`, also when the caller cancels it. The reason is its inner exception.
- `PermissionLevel.None` takes everything from an account.
- Backups are the same: what one side writes, the other reads.

## Tests

`dotnet test irongpo/Devolutions.IronGpo.slnx --artifacts-path ../target/dotnet/irongpo`, from `dotnet/`. With
`IRONGPO_TEST_POLICIES` set to a copy of the folder `Policies` in SYSVOL, its files are read and written too.

`ClientTests`, `ChangeTests` and `ProxyTests` have the test servers of ironldap and ironsmb in memory, also with Kerberos. `LiveTests` reads from a real domain,
changes nothing, and takes the [variables of the Rust side](../../irongpo/crates/irongpo-tokio/README.md).
