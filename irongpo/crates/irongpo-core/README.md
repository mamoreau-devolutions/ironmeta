# irongpo-core

What a group policy is made of, and which policies apply to a computer or a user. It does no I/O: it reads and writes the
bytes of files in SYSVOL and the values of attributes in Active Directory.

| | |
| --- | --- |
| `GptIni`, `GpoVersion`, `Versions` | `gpt.ini` and `versionNumber`: which version a change makes, and in which order to write |
| `RegistryPolicy` | `registry.pol`: administrative templates, with the special values that delete ([MS-GPREG]) |
| `SecurityTemplate` | `GptTmpl.inf`: passwords, rights, groups, services, files, keys ([MS-GPSB]) |
| `Scripts` | `scripts.ini` and `psscripts.ini` ([MS-GPSCR]) |
| `GroupPolicyContainer`, `Extensions`, `WmiFilterLink` | the object of a policy in the directory ([MS-GPOL]) |
| `GpoLinks` | `gPLink` and `gPOptions`: order, disabled and enforced links, blocked inheritance |
| `GpoPath` | `gPCFileSysPath`, and paths that stay in the folder of the policy |
| `Permissions` | who has a policy, and who may read, edit or get it |
| `RegistryPolicy::loopback` | whether a computer gives its users the policies of its own place |
| `PolicyFiles`, `Backup` | all files of a policy, and a backup of it as a list of files |
| `Plan`, `Edit`, `NewPolicy` | the steps of a change, in their order, and what to know before |
| `NewPolicy::from_backup`, `Edit::plan_restore` | a backup as a new policy or over another, with a map for its accounts and paths |
| `sysvol_descriptor` | the permissions of the files, from those of the policy |
| `applied_policies` | which policies apply, in which order, and why the others do not |

```rust,ignore
let mut policy = RegistryPolicy::parse(&file)?;
policy.put(RegistryEntry::set(r"Software\Policies\Example", "Enabled", &RegistryValue::DWord(1))?);

let change = Versions { directory: container.version, sysvol: gpt_ini.version() }.raise(Side::Machine.into());
container.machine_extensions.add(extension::REGISTRY, extension::REGISTRY_MACHINE_TOOL);
// First the directory, from `change.directory.from` to `change.directory.to`; then the files; then `gpt.ini`.
```

- **Nothing is lost.** Lines, sections, entries, extensions and flags that are not known are kept and written back. A file
  whose text could not be written back as it was is refused.
- **Nothing is guessed.** A policy with a WMI filter, or with a conditional entry in its access list, is `NotEvaluated`, and
  never said to apply.
- **Versions show an interrupted change.** `VersionChange` says in which order to write, so that the versions in the directory
  and in SYSVOL are apart from the first step to the last.

[MS-GPOL]: https://learn.microsoft.com/openspecs/windows_protocols/ms-gpol/
[MS-GPREG]: https://learn.microsoft.com/openspecs/windows_protocols/ms-gpreg/
[MS-GPSB]: https://learn.microsoft.com/openspecs/windows_protocols/ms-gpsb/
[MS-GPSCR]: https://learn.microsoft.com/openspecs/windows_protocols/ms-gpscr/
