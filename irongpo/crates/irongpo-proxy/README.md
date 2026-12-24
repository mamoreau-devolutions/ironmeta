# irongpo-proxy

One group policy, and nothing else of the domain, for the clients of a proxy. A policy is half an object in the directory and
half a folder in SYSVOL, and so it takes two proxies, that of ironldap and that of ironsmb. `ReadOnlyPolicy` makes the rules for
both from the domain and the identifier, so that they cannot be about two policies.

```rust,ignore
let policy = ReadOnlyPolicy::new("example.com", id)?;
// One connection of a client to the directory, and one to SYSVOL, each with the credentials of the proxy to the server.
ironldap_tokio::proxy::terminate(ldap_client, &ldap_config, authenticator, policy.ldap()).await?;
ironsmb_proxy::reoriginate(smb_client, outbound, inbound, policy.smb()).await?;
```

What a client can do:

- in the directory, read the rootDSE, and the object of the policy with what is below it, with all attributes, also who may
  read and change it;
- on `SYSVOL`, list and read the folder of the policy, and see the names in the root of the share;
- on `IPC$`, ask where SYSVOL is (DFS). Named pipes are closed.

It cannot change anything, and does not see the other policies, nor where this one is linked: links are attributes of the
domain, its units and its sites. So `Client::policy` and `Client::files` of irongpo-tokio work, and `Client::backup`, which
looks for the links, does not.

Use the rules where the proxy is the end of both connections (`terminate`, `reoriginate`), as above. In a relay, a client that
encrypts hides its requests from them: the SMB rules then end the connection, and for LDAP, `ProxyConfig::allow_sasl_layer` must
be `false`.

A filter that allows changes is not here on purpose. Whoever may write `gPCFileSysPath` decides from which server computers
take their settings, and such a filter has to look at values, not only at names.
