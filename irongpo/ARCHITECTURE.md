# Architecture

A group policy is in two places: an object in the directory, and a folder in SYSVOL. Its links are attributes of sites,
domains and organizational units. So a client needs LDAP and SMB.

```
irongpo-core      formats, versions, order of the policies
irongpo-tokio     the client: ironldap-tokio + ironsmb-tokio; it reads, plans and writes
```

The join of the two protocols belongs in `irongpo-tokio`, and nowhere else: neither ironldap nor ironsmb knows the other, and
`irongpo-core` knows neither. The core takes attributes as names and values, and files as bytes.

## Decisions

- **Lossless.** `IniFile` keeps lines and changes one at a time; `RegistryPolicy` keeps entries with their type and their
  bytes. A file in a code page is read byte by byte, and only ASCII is written into it, because nobody can tell the code page.
- **First the directory, then the files, then `gpt.ini`.** The directory has the only write that can be refused when somebody
  else changed the policy: deleting the old value and adding the new one, in one modification. From that write to the last,
  the versions are apart, and `Versions::apart` shows an interrupted change. `repair` makes a version that is new in both
  places. A change of one side does not hide that the other side is apart.
- **The order of the links.** The last link of `gPLink` has the order 1 and is the strongest of its container, enforced or
  not. MS-GPOL can be read in another way for enforced links in one container; this is the order that Windows shows (compared with
  `Get-GPInheritance`, for links that are not enforced).
- **WMI filters and conditional access entries** need the computer or a domain controller. The result says so, and never that
  the policy applies.
- **The access check is our own**, a small one: two rights and the entries that can decide about them. It keeps the core
  without dependencies. An entry it does not know makes the result uncertain, not granted.
- **`gPCFileSysPath` is input.** Whoever may change the object chooses where the client reads. `GpoPath` refuses names that
  lead out of the folder, and `is_in_domain` says whether the path is the usual one.

- **One domain controller.** Both halves come from the one that the directory connection leads to, by the name that it gives
  itself. DFS is asked only whether that one serves SYSVOL: its list alone would lead to any of them, with another state.
- **The path in the directory is not followed.** It must be the usual one, and the client then reads the folder of that name
  on the share it is connected to. It never connects to a server that a policy names.
- **The backup format is our own**, and written so that it can be read without this library: an index in text, and the files as
  they are. The index comes last, so that a folder without it is no backup.
- **A change is data.** `Plan` is a list of steps that the core makes without I/O, and the client only does them. So a caller
  can show it, a test can stop it after any step, and it can go on later. Every step can be done twice. Of the step that was
  interrupted, only a write to the directory has to be looked at first, and only when a plan is resumed: at the first try, a
  value that is already the new one was written by somebody else, who raised the version to the same number.
  To go on also needs the version that the plan gave: with another one, somebody changed the policy since, and older files
  would go over theirs. The folder of a policy gets its permissions after what is in it, as only the folder is looked at.
- **A new policy has `gpt.ini` last, and a deleted one loses its folder last.** Before, computers do not find the policy, or
  ignore it.
- **A restore says what it does not know.** An account or a path of the old domain that has no place in the map is kept and named,
  not dropped or guessed: a right that vanishes in silence is worse than a SID that nobody has.
- **A proxy for one policy only reads.** Two filters made from one identifier cannot be about two policies. A filter for changes would
  have to look at values: whoever writes `gPCFileSysPath` or the version decides what computers load.
- **Permissions of files are computed, not copied**, from the entries of the policy that are for the whole object. "Apply Group
  Policy" and entries for one property have no meaning for a file. A problem is reported when the folder gives other rights
  than that. On a real domain this is what `IsAclConsistent` of Windows says too, also of the two default policies, which a new
  domain makes with other lists.

## Not here

Preferences (XML), software installation, folder redirection, `.admx` templates, the registry of a computer, and the evaluation
of WMI filters.
