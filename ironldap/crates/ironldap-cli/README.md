# ironldap-cli

`ironldap`, a small LDAP command-line client on top of the `ironldap` crates:

- `rootdse` and `whoami` (the identity the server sees).
- `search`, printed as LDIF: paged (`--page`), sorted on the server, as a virtual list view, or as a DirSync
  of what changed since a saved cookie (`--dirsync`); kept open to print changes as they happen (`--notify`);
  over the entries a DN-valued attribute names (`--asq`); with extended DNs (`--extended-dn`), deleted
  objects (`--show-deleted`), Active Directory's search options (`--domain-scope`, `--phantom-root`), the
  parts of security descriptors to read (`--sd-flags`), SIDs, GUIDs and security descriptors (in SDDL)
  written as text (`--decode`), referrals and continuation references followed to other servers (`--follow`), and
  how the server ran the search, from Active Directory's search statistics (`--stats`: the time, the entries
  visited, the indexes used).
- `values`: every value of a large attribute, through ranged retrieval.
- `modify`: the change records of an LDIF file (RFC 2849: add, delete, modify, modrdn), applied in order;
  deletes of whole subtrees with `--tree-delete`, modifies that tolerate existing or missing values with
  `--permissive`; all or nothing with `--atomic`, which sends the adds, modifies and deletes as one Active
  Directory batch, undone when one of them fails.
- `passwd`: Active Directory password changes and resets (`--reset`, with the history enforced by
  `--policy-hints`).
- `refresh`: the time to live of a dynamic object (RFC 2589).
- `proxy`: an LDAP proxy in front of the URL's server (`--listen`), with rules (`--read-only`, `--subtree`,
  `--hide`, `--deny-control`), optionally with credential injection (`--inject`: clients bind with
  `$IRONLDAP_PROXY_TOKEN`, the proxy binds as `-u`); `-v` logs each message. With rules and without
  `--inject`, the proxy closes a connection whose bind set up a SASL security layer, since the layer would hide
  the messages from the rules: clients reach it over TLS, or with `--plain`. With `--proxy-cert` and
  `--proxy-key`, clients may run StartTLS to the proxy.
- `adws-proxy`: the same for Active Directory Web Services (port 9389), with the same rules. Clients log on with NTLM as
  `PROXY\proxy`, whose password is `$IRONLDAP_PROXY_TOKEN`, and the proxy as `-u`.
- `check`: whether a user's password is right, through Active Directory's fast concurrent bind, which logs
  nothing in.

The server, base, attributes, scope and filter come from an LDAP URL (RFC 4516).

```sh
ironldap rootdse ldap://dc.example.com
ironldap whoami ldaps://dc.example.com -u 'EXAMPLE\alice'            # password from $IRONLDAP_PASSWORD
ironldap search 'ldap://dc.example.com/DC=example,DC=com?cn,mail?sub?(objectClass=user)' -u alice@EXAMPLE.COM --page 500
ironldap values 'ldap://dc.example.com/CN=Domain Users,CN=Users,DC=example,DC=com' member --auth sicily -u 'EXAMPLE\alice'
ironldap whoami ldap://dc.example.com --auth negotiate                # as the current Windows user
ironldap modify ldaps://dc.example.com changes.ldif -u 'EXAMPLE\alice'
IRONLDAP_NEW_PASSWORD=… ironldap passwd 'ldap://dc.example.com/CN=Alice,CN=Users,DC=example,DC=com' -u 'EXAMPLE\alice'
ironldap refresh 'ldap://dc.example.com/CN=Session,CN=Users,DC=example,DC=com' 3600 -u 'EXAMPLE\alice'
IRONLDAP_PASSWORD=… ironldap check ldaps://dc.example.com -u 'EXAMPLE\bob'
ironldap proxy ldaps://dc.example.com --listen 127.0.0.1:3890 --read-only -v
IRONLDAP_PROXY_TOKEN=… ironldap proxy ldap://dc.example.com --inject -u alice@EXAMPLE.COM --auth kerberos
```

Binds: anonymous, simple, `GSS-SPNEGO` (Negotiate, NTLM or Kerberos), `GSSAPI`, Sicily NTLM and `EXTERNAL`
with a client certificate; on a connection without TLS, SASL binds seal by default (`--plain` turns the
layer off). Kerberos takes the KDC from `--kdc`: `tcp://` or `udp://`, or a KDC proxy URL such as
`https://gateway.example.com/KdcProxy` (`--kdc-ca` trusts a private CA for it). Run `ironldap --help` for every
option.
