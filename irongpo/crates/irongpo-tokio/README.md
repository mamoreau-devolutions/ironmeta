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

## Backups

A backup has all attributes of the policy, all its files, and where it was linked. `write_backup` makes a new folder with
`backup.ini` and, below `Files`, the files as they are in SYSVOL. The format is our own: the Group Policy Management Console
does not read it. File permissions are not in it, as those in SYSVOL follow from the security descriptor in the directory.

## Tests

`tests/policies.rs` runs against the test servers of ironldap and ironsmb. `tests/live.rs` reads the policies of a real
domain, changes nothing, and is skipped unless these are set:

| Variable | |
| --- | --- |
| `IRONGPO_TEST_HOST`, `IRONGPO_TEST_USERNAME`, `IRONGPO_TEST_PASSWORD` | A domain controller by its DNS name, and an account of the domain. |
| `IRONGPO_TEST_DOMAIN` | A domain, to find a domain controller through DNS instead. |
| `IRONGPO_TEST_DNS` | The DNS server to ask for it, such as `192.0.2.1:53`. |
| `IRONGPO_TEST_PACKAGE` | `negotiate`, `kerberos` or `ntlm`. |
| `IRONGPO_TEST_SSPI` | `system` for the security library of Windows. |
| `IRONGPO_TEST_KDC_URL`, `IRONGPO_TEST_KDC_PROXY_CA` | A KDC or KDC proxy, and the file of a certificate to trust for it. |
| `IRONGPO_TEST_COMPUTER`, `IRONGPO_TEST_SITE` | A computer (`PC1$`) and a site for the policies that apply. |
