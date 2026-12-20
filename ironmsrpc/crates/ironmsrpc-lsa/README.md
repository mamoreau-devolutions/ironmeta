# ironmsrpc-lsa

Local Security Authority calls on the `lsarpc` interface ([MS-LSAT] and [MS-LSAD]) on top of IronMSRPC:
`LsarOpenPolicy2`, `LsarClose`, `LsarQueryInformationPolicy` (primary, account and DNS domain),
`LsarLookupNames`, `LsarLookupSids`, `LsarLookupNames3` and `LsarLookupSids2` (whole SIDs, client revision 2),
`LsarGetUserName`, and `LsarEnumerateAccountsWithUserRight` and `LsarEnumerateAccountRights` (who holds a
privilege or logon right, and the rights of an account), `LsarEnumerateAccounts`,
`LsarEnumerateTrustedDomainsEx`, `LsarLookupPrivilegeValue` and `LsarLookupPrivilegeName`, account objects with
`LsarCreateAccount`, `LsarOpenAccount`, `LsarEnumeratePrivilegesAccount`, `LsarGetSystemAccessAccount`,
`LsarSetSystemAccessAccount` (logon rights) and `LsarDeleteObject`, and to grant and revoke rights
`LsarAddAccountRights` and `LsarRemoveAccountRights`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `LsaClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\lsarpc` named pipe.

```rust,ignore
let lsa = LsaClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![LSARPC]))?).await?);
let policy = lsa.open_policy(access::POLICY_VIEW_LOCAL_INFORMATION | access::POLICY_LOOKUP_NAMES).await?;
for t in lsa.lookup_names(&policy, &["Administrator"], lookup_level::WKSTA).await? {
    println!("{:?}\\{} = {:?}", t.domain, t.name, t.sid.map(|s| s.to_string()));
}
lsa.close(&policy).await?;
```

[MS-LSAT]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsat/
[MS-LSAD]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsad/
