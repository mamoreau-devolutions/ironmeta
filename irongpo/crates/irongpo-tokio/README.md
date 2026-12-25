# irongpo-tokio

Reads the group policies of an Active Directory domain: their attributes from the directory with
[`ironldap-tokio`](../../../ironldap/crates/ironldap-tokio), and their files from SYSVOL with
[`ironsmb-tokio`](../../../ironsmb/crates/ironsmb-tokio). The formats and the order of the policies are in
[`irongpo-core`](../irongpo-core). It changes nothing in the domain yet.

```rust,no_run
use irongpo_tokio::{Client, Config, UserOptions, write_backup};

# async fn example() -> irongpo_tokio::Result<()> {
let client = Client::connect(&Config::new("dc1.example.com", "EXAMPLE\\admin", "password")).await?;
println!("from {}", client.controller().name);
for policy in &client.policies().await?.policies {
    let versions = policy.versions();
    let agree = versions.is_some_and(|versions| versions.directory == versions.sysvol);
    println!("{:?}: versions agree: {agree}", policy.container.display_name);
    if let Some(id) = policy.container.id() {
        write_backup(&client.backup(id).await?, format!("backups/{id}")).await?;
    }
}
let options = UserOptions {
    computer: Some("PC1$".into()),
    ..UserOptions::default()
};
let resulting = client.policies_of_user("alice", &options).await?;
# Ok(())
# }
```

## One domain controller

Each domain controller has a copy of its own of the directory and of SYSVOL. Two of them differ until a change has gone
everywhere, so a client reads both halves from the same one, which `Client::controller` names:

1. It connects to the directory: to the domain controller of `Config::new`, or with `Config::in_domain` to one that it finds
   through DNS.
2. It asks the directory for the name of this domain controller (`dnsHostName`), and connects to that name over SMB.
3. It asks DFS there for `\\domain\SYSVOL`. The answer lists all that have SYSVOL. When this one is not among them, as during
   its first replication, connecting fails with the names of the others.

`Config::with_package` chooses Kerberos, NTLM or Negotiate, `with_backend` the security library of Windows or ours, and
`with_kdc_url` a KDC or a KDC proxy (`https://.../KdcProxy`), each for both halves. SMB messages must be signed.

## What applies

`Client::policies_of_computer` and `policies_of_user` find the containers of an account, their links, and which policies apply
in which order, with the SIDs that the directory gives for the account (`tokenGroups`). For a user on a computer they take
loopback processing from the policies of the computer, or from the caller.

- The site of a computer is not in the directory. `Client::site_of` finds it by an address; without it, the links of sites are
  left out.
- What only the computer can tell, such as the result of a WMI filter, is `Outcome::NotEvaluated`.
- A policy that is linked from another domain is `Denial::NotFound`.
- The files of a policy are read only from where the policies of the domain are. A `gPCFileSysPath` that leads elsewhere is not
  followed.

## Changes

`Client::plan` makes a `Plan` from the present state of the domain: the steps, which can be shown (`Display`, one line for
each), and warnings. Nothing changes until `Client::apply` gets it.

```rust,no_run
# use irongpo_tokio::{Client, core::*};
# async fn example(client: &Client, settings: RegistryPolicy) -> Result<(), Box<dyn std::error::Error>> {
let (id, plan) = client.plan().create("Example")?;
client.apply(&plan).await?;

let mut edit = client.plan().edit(id).await?;
edit.set_registry(Side::Machine, &settings)?;
let plan = edit.plan()?;
println!("{plan}");
if let Err(interrupted) = client.apply(&plan).await {
    // Later, also from another connection to the same domain controller.
    client.resume(&plan, interrupted.done).await?;
}
client.apply(&client.plan().link("OU=Staff,DC=example,DC=com", id, 1).await?).await?;
# Ok(())
# }
```

- **Policies:** `create`, `edit`, `rename`, `set_disabled` for a half, `set_permission` for security filtering and delegation,
  `delete`.
- **Links:** `link`, `unlink`, `move_link`, `set_link_enforced`, `set_link_disabled`, `set_blocks_inheritance`, and
  `change_links` for anything else.
- **Somebody else's changes are not overwritten.** A change of the directory names the old value, and the directory refuses it
  when it is another one (`Error::Changed`). Only for permissions the directory cannot do so: they are read again just before.
- **The default policies** of the domain and of the domain controllers are never deleted. A change of one, or of the link that
  makes it work, is `Error::Refused` without `Planner::allow_default_policies`.
- **`Client::problems`** finds what an interruption, or another tool, left: versions that are apart, a `gpt.ini` that is
  missing or cannot be read, files with other permissions than their policy, files without a policy, links to nothing.
  `Planner::repair` has a plan for each. While domain controllers copy a change, it looks the same: look twice before a repair.
- The files get their permissions from those of the policy, each file for itself, because a file server does not pass them on.
- Links in other domains are not seen, and stay when a policy is deleted.

## Backups

A backup has all attributes of the policy, all its files, and where it was linked. `write_backup` makes a new folder with
`backup.ini` and, below `Files`, the files as they are in SYSVOL. The format is our own: the Group Policy Management Console
does not read it. File permissions are not in it, as those in SYSVOL follow from the security descriptor in the directory.

`Planner::restore` makes a new policy from a backup, and `restore_over` puts one in place of all settings of a policy. Both are
plans like the others, and `read_backup` reads the folder.

```rust,ignore
let options = RestoreOptions {
    accounts: vec![(r"OLD\Staff".into(), r"NEW\Staff".into())],
    paths: vec![(r"\\old-server\share".into(), r"\\new-server\share".into())],
    ..RestoreOptions::default()
};
let (id, plan) = client.plan().restore(&backup, Some("Staff"), &options).await?;
print!("{plan}"); // also the accounts and paths that the map does not have
```

- The map is for the permissions, the security template, the scripts and the texts of `registry.pol`. Other files, such as
  preferences, are not searched, and the plan names them.
- SIDs are mapped to SIDs, and names to names or SIDs. The names are those of the files: the client does not look them up, so a
  group that has its SID in one file and its name in another needs both in the map.
- Without a map, the groups that every domain has, such as "Domain Admins", the path of the policy itself, and `SYSVOL` and
  `NETLOGON` of the old domain become those of the new one.
- A restore over a policy keeps its name and its links, and its versions go up. A new policy has no links. A WMI filter of
  another domain is left out, and the plan warns of it, as the policy applies to more computers without it.

## Tests

`tests/policies.rs` and `tests/changes.rs` run against the test servers of ironldap and ironsmb. `tests/live.rs` reads the policies of a real
domain, changes nothing by default, and is skipped unless these are set:

| Variable | |
| --- | --- |
| `IRONGPO_TEST_HOST`, `IRONGPO_TEST_USERNAME`, `IRONGPO_TEST_PASSWORD` | A domain controller by its DNS name, and an account of the domain. |
| `IRONGPO_TEST_DOMAIN` | A domain, to find a domain controller through DNS instead. |
| `IRONGPO_TEST_DNS` | The DNS server to ask for it, such as `192.0.2.1:53`. |
| `IRONGPO_TEST_PACKAGE` | `negotiate`, `kerberos` or `ntlm`. |
| `IRONGPO_TEST_SSPI` | `system` for the security library of Windows. |
| `IRONGPO_TEST_KDC_URL`, `IRONGPO_TEST_KDC_PROXY_CA` | A KDC or KDC proxy, and the file of a certificate to trust for it. |
| `IRONGPO_TEST_COMPUTER`, `IRONGPO_TEST_SITE` | A computer (`PC1$`) and a site for the policies that apply. |

With `IRONGPO_TEST_WRITE`, the test `one_temporary_policy` also **writes to the domain**: it creates one policy with a random name, linked
to nothing, changes it, restores it from a backup, and deletes it, also when it fails. It prints the identifier first, for a run that is
stopped from outside. `IRONGPO_TEST_CHECK` can be a program that looks at the policy with other tools, and gets the identifier.
