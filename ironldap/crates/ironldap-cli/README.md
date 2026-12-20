# ironldap-cli

`ironldap`, a small LDAP command-line client on top of the `ironldap` crates: the rootDSE, "Who am I?",
searches printed as LDIF (paged, sorted on the server, as a virtual list view, or as a DirSync of what changed
since a saved cookie, on request, with referrals and continuation references followed to other servers with
`--follow`, or of the entries a DN-valued attribute names with `--asq`; with extended DNs through `--extended-dn`, deleted objects included with `--show-deleted`, or kept open
to print changes as they happen with `--notify`; `--domain-scope` and `--phantom-root` set Active Directory's search
options), every value of a large attribute through ranged retrieval, the
change records of an LDIF file (RFC 2849: add, delete, modify, modrdn) applied in order (deletes of whole subtrees with
`--tree-delete`, modifies that tolerate existing or missing values with `--permissive`), and Active Directory
password changes and resets.
The server, base, attributes, scope and filter come from an LDAP URL (RFC 4516).

```sh
ironldap rootdse ldap://dc.example.com
ironldap whoami ldaps://dc.example.com -u 'EXAMPLE\alice'            # password from $IRONLDAP_PASSWORD
ironldap search 'ldap://dc.example.com/DC=example,DC=com?cn,mail?sub?(objectClass=user)' -u alice@EXAMPLE.COM --page 500
ironldap values 'ldap://dc.example.com/CN=Domain Users,CN=Users,DC=example,DC=com' member --auth sicily -u 'EXAMPLE\alice'
ironldap whoami ldap://dc.example.com --auth negotiate                # as the current Windows user
ironldap modify ldaps://dc.example.com changes.ldif -u 'EXAMPLE\alice'
IRONLDAP_NEW_PASSWORD=… ironldap passwd 'ldap://dc.example.com/CN=Alice,CN=Users,DC=example,DC=com' -u 'EXAMPLE\alice'
```

Binds: anonymous, simple, `GSS-SPNEGO` (Negotiate, NTLM or Kerberos), `GSSAPI`, Sicily NTLM and `EXTERNAL`
with a client certificate; on a connection without TLS, SASL binds seal by default (`--plain` turns the
layer off). Run `ironldap --help` for every option.
