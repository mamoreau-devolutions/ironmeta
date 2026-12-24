# ironmsrpc-samr

Part of the Security Account Manager Remote Protocol ([MS-SAMR], interface `samr` v1.0) on top of IronMSRPC:
`SamrConnect`, `SamrCloseHandle`, `SamrEnumerateDomainsInSamServer`, `SamrLookupDomainInSamServer`,
`SamrOpenDomain`, `SamrQueryInformationDomain2` (password and lockout policies, general information),
`SamrEnumerateUsersInDomain`, `SamrEnumerateGroupsInDomain`, `SamrEnumerateAliasesInDomain`,
`SamrQueryDisplayInformation3` (users and groups with their descriptions, page by page),
`SamrLookupNamesInDomain`, `SamrLookupIdsInDomain`, `SamrOpenUser`, `SamrQueryInformationUser2`
(`UserAllInformation`: names, account control, logon and password times and counts), `SamrGetGroupsForUser`,
`SamrOpenGroup`, `SamrQueryInformationGroup`, `SamrGetMembersInGroup`, `SamrOpenAlias`,
`SamrQueryInformationAlias`, `SamrGetMembersInAlias`, `SamrGetAliasMembership`, and to manage accounts
`SamrCreateUser2InDomain` (a new account is disabled, without a password), `SamrSetInformationUser2` (full name,
description, account control, password), `SamrDeleteUser`, `SamrCreateGroupInDomain`, `SamrAddMemberToGroup`,
`SamrRemoveMemberFromGroup`, `SamrDeleteGroup` (global groups: domain controllers only),
`SamrCreateAliasInDomain`, `SamrSetInformationAlias` (name, description), `SamrAddMemberToAlias`,
`SamrRemoveMemberFromAlias` and `SamrDeleteAlias`, with `RPC_SID` and the well-known RIDs.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `SamClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\samr` named pipe.

```rust,ignore
let sam = SamClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![SAMR]))?).await?);
let server = sam.connect(access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN).await?;
for name in sam.enumerate_domains(&server).await? {
    let sid = sam.lookup_domain(&server, &name).await?;
    println!("{name}: {sid}");
}
```

`SamClient::find_accounts` finds the users, groups and aliases of a computer by a part of their names, or one account by
its SID or its `DOMAIN\name`. What the server refuses is in `AccountSearch::failures`, next to what was found. The
accounts of other domains need a client of MS-LSAT (`ironmsrpc-lsa`) on the same server, on a connection of its own. It
reads all the names: a domain with many accounts is for LDAP.

```rust,ignore
let search = sam.find_accounts("admin", AccountKinds::ALL, 100, Some(&lsa)).await?;
for account in &search.accounts {
    println!("{}: {}", account.display_name(), account.sid);
}
```

`SamClient::logon_identity` is the check of a login with a local account, and gives the SIDs of all its groups. The user
logs in to a connection of its own, which fails with a wrong password; another account reads the groups, because Windows
lets only administrators read the accounts of another computer. The guest account and an anonymous connection are nobody.

```rust,ignore
let user = LsaClient::new(RpcClient::connect_pipe(&ipc_of_the_user, ironmsrpc_lsa::PIPE, binder).await?);
let Some(account) = sam.logon_identity(&user).await? else { return Err("not an account of this computer") };
let is_administrator = account.group_sids.iter().any(|sid| sid.to_string() == "S-1-5-32-544");
```

For an account of a domain, a domain controller has the groups (`ironldap`, `Client::logon_identity`), and
`SamClient::local_groups` says which groups of this computer they are in.

`SamClient::change_password` changes the password of a user who knows the old one. The user does not log in for it, so it works for
a password that has expired or has to be changed at the next logon. The connection is another account's, or an anonymous one
to a domain controller; other computers refuse an anonymous one by default. Without encryption of the connection, someone who
records the call can try old passwords on it. Servers without the call with AES (Windows before July 2021) are refused, unless
the caller passes `OlderServers::Allow`: the call with RC4 is then sent, over an encrypted connection only. The result says
which one was used.

For an account of a domain, the Kerberos password change of `sspi` is the better way when a KDC is in reach (port 464, or a KDC
proxy): it encrypts by itself and needs no other login. This one is for the local accounts of a computer, which Kerberos does
not know, and for a domain controller that is only reached over RPC.

`SamClient::set_password` sets the password of an account without the old one. The protocol encrypts it with the
session key of SMB, so it needs the named pipe, in an SMB session that is neither anonymous nor a guest's. Only the
AES encryption (`UserInternal7Information`) is here: Windows has it since its updates of July 2021, and the older one
is RC4. An older server answers `STATUS_INVALID_INFO_CLASS`.

`READ_ONLY_OPNUMS` lists the `samr` methods that only read, for a gateway's policy (ironmsrpc-proxy's
`Policy::allow_operations`): enumerations, lookups, queries and membership reads, without the writes, the
password changes and `SamrValidatePassword`.

[MS-SAMR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/
