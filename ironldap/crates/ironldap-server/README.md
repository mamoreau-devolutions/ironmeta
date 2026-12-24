# ironldap-server

A minimal in-memory LDAP server on top of Tokio, to test LDAP clients end to end without a directory server
(the `ironldap` client is tested against it). It is not a directory server for production: no schema, no
access control beyond "bind to write" and no persistence.

- Entries live in a `Directory`, built in code (`with_naming_context`, `with_entry`) and shared by every
  connection; `Server::with_directory` looks at it or changes it from the test.
- Simple binds against the `userPassword` attribute of an entry, anonymous binds, and SASL `GSS-SPNEGO` with
  NTLM (through [sspi-rs]) for the entries with a `sAMAccountName` and a `userPassword`, with the sealing SASL
  security layer when the client wraps its messages. SASL `EXTERNAL` on TLS, for the entry whose
  `userCertificate` holds the client's certificate (with an optional `dn:` authorization identity naming that
  entry). Sicily NTLM binds ([MS-ADTS] 5.1.1.1.3), with the challenge in the matchedDN and the same sealing
  layer. With `ServerConfig::kerberos` (a service principal, its realm and its AES256 key, which
  `KerberosService::aes256_key` derives from the account's password), `GSS-SPNEGO` also accepts Kerberos
  tickets a real KDC issued for that principal, and SASL `GSSAPI` (RFC 4752: raw Kerberos, then the security
  layer negotiation, sealing or none): the client is the entry whose `sAMAccountName` is the ticket's client
  name, of that realm only: the user of that name in a trusted realm is refused. On TLS, NTLM and Kerberos binds must carry the `tls-server-end-point` channel binding of the server's
  certificate as `ServerConfig::channel_binding` says (Active Directory's `LdapEnforceChannelBinding`: a wrong
  binding is refused with `invalidCredentials`, data `80090346`; a missing one only under `Always`). Other SASL mechanisms get `authMethodNotSupported`.
  Anonymous clients may search (`ServerConfig::anonymous_search`); writes need a bind.
- `KdcProxy`: a KDC proxy (MS-KKDCP) over HTTP or HTTPS that forwards each `KDC-PROXY-MESSAGE` to one KDC
  over TCP, to test a client's KDC proxy path against a real KDC.
- Search with the base, one-level and subtree scopes, every filter (substrings, ordering on integers or
  strings, and Active Directory's `LDAP_MATCHING_RULE_BIT_AND` / `BIT_OR` extensible matches), ambiguous name
  resolution (`anr`, [MS-ADTS] 3.1.1.3.1.3.4), attribute
  selection, `typesOnly`, the size limit, the paged results control, server-side sorting ([RFC 2891]),
  virtual list views over a sorted search (an offset of 0 or past the end is the last entry, as on Active
  Directory), and DirSync ([MS-ADTS] 3.1.1.3.4.1.3): the directory counts changes in update sequence numbers
  (`highestCommittedUSN` in the rootDSE), and a DirSync search returns the entries whose asked-for attributes
  changed since its cookie, with those attributes only (and `objectGUID`), and tombstones of deleted entries.
  With `LDAP_DIRSYNC_INCREMENTAL_VALUES`, `member` comes back as its changed values only: added ones as
  `member;range=1-1`, removed ones as `member;range=0-0`, as a domain controller returns them.
  A round returns at most the size limit's worth of entries, oldest changes first, and sets `more results`
  when it stops early; the cookie carries on from there. DirSync EX (`LDAP_SERVER_DIRSYNC_EX_OID`) also returns,
  unchanged, the attributes asked for as `name;dirSyncAlwaysReturn` with each entry it returns.
  Attribute scoped queries (`LDAP_SERVER_ASQ_OID`) search the entries a DN-valued attribute of the base names,
  as a domain controller does: another scope than base, or an attribute that is not DN-valued, fails the search
  with `unavailableCriticalExtension` and the reason in the response control (critical or not), and a value
  the directory does not hold makes the result `affectsMultipleDSAs`.
  The extended DN control turns the entry's DN, and the values of DN-valued attributes such as `member`, into
  `<GUID=…>;<SID=…>;dn` from the named entries' `objectGUID` and `objectSid`, in hexadecimal or as strings.
  `LDAP_SERVER_DOMAIN_SCOPE_OID` and the domain scope flag of `LDAP_SERVER_SEARCH_OPTIONS_OID` drop continuation
  references; a subtree search from the empty base fails with `noSuchObject`, as on a domain controller's port
  389, unless the phantom root flag asks for every naming context.
  Lazy commit and correlation ID controls are accepted and ignored, as nothing a client sees depends on them; so
  are force update, bypass quota, search hints, show deactivated links, link TTLs, range retrieval without error
  and thread trace override. The rootDSE lists every control the server knows as `supportedControl`; another
  critical control, such as `LDAP_SERVER_SHUTDOWN_NOTIFY_OID` (which a domain controller refuses to a remote
  client too), is `unavailableCriticalExtension`.
  Statistics, as a domain controller returns them: `LDAP_SERVER_GET_STATS_OID` ends a search with the positional
  statistics of Windows Server 2008 and later (thread count, call time, entries returned and visited, and with
  `SO_STATS` the filter), or their named form with `SO_EXTENDED_FMT`, and returns no entries with
  `SO_ONLY_OPTIMIZE`; `LDAP_SERVER_UPDATE_STATS_OID` adds to any response the invocation ID
  (`ServerConfig::invocation_id`) and the highest USN the operation allocated, 0 when it wrote nothing, under
  NUL-terminated statistic IDs.
  Quotas: a search of `CN=NTDS Quotas` under a naming context that asks for `msDS-QuotaUsed` gets the number of
  objects, live or deleted, owned by the bound user's SID or by the SID of `LDAP_SERVER_QUOTA_CONTROL_OID`, and
  `msDS-QuotaEffective` is -1 (no quota).
  Batch requests (`LDAP_SERVER_BATCH_REQUEST_OID`, which a domain controller supports without listing it): the
  searches, adds, modifies and deletes of the batch run in order until one fails, and then the batch's changes
  are undone; the response holds every message they produced, each in an `OCTET STRING`, and succeeds; another
  operation refuses the whole batch with `unwillingToPerform`. A modify DN with
  `LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID` is refused: `unwillingToPerform` for a target in the server's own
  naming contexts, `noSuchObject` elsewhere, as a domain controller that reaches no DC of the target answers.
  With `LDAP_SERVER_SD_FLAGS_OID`, an `nTSecurityDescriptor` comes back with only the parts the flags name, as a
  domain controller returns it.
  Dynamic objects (RFC 2589): an entry with the `dynamicObject` class keeps its expiry in place of its
  `entryTTL`, which a search constructs when asked for by name, and the TTL refresh extended operation sets it
  (at least 900 seconds, as Active Directory's `DynamicObjectMinTTL`, or what
  `Directory::with_dynamic_object_min_ttl` sets). An expired object goes, with what lies below it, before the
  next operation.
  Fast concurrent bind mode (`LDAP_SERVER_FAST_BIND_OID`): simple binds check credentials and leave the
  connection anonymous, other binds are refused, and a bound connection cannot enter it.
  With `ServerConfig::password_history`, a user's password change to the current or a recent password fails
  with `constraintViolation`, and so does an administrator's reset with `LDAP_SERVER_POLICY_HINTS_OID`, with
  `unwillingToPerform` (a reset without it ignores the history), as a domain controller answers.
  With `LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID`, a search whose count falls outside the range ends with
  `constraintViolation` after its entries (not with paged results or a virtual list view).
  A search with the change notification control stays open and sends the entries of its scope that change
  (deleted ones under their deleted name, with or without show deleted) until the client abandons it; as on a
  domain controller, the filter must be `(objectClass=*)`.
  With the permissive modify control, adding a value an attribute has and deleting one it lacks succeed.
  An add or modify whose verify name control names a global catalog outside `ServerConfig::global_catalogs`
  fails with `unavailable`, as on a domain controller; the DN input control is accepted and ignored.
  A delete with the tree delete control removes the entry's whole subtree (without it, an entry with children
  is `notAllowedOnNonLeaf`, as on a domain controller); the extended tree delete control removes at most its count
  of objects (2 to 16384), the deepest first, and answers `adminLimitExceeded` until the subtree is gone. An add
  with `LDAP_SERVER_SET_OWNER_OID` sets the owner of its `nTSecurityDescriptor` (one is made when none is given).
  A deleted entry stays as a deleted object, which searches find only with `LDAP_SERVER_SHOW_DELETED` (or
  `SHOW_RECYCLED`), as `CN=<name>\0ADEL:<guid>,CN=Deleted Objects,<naming context>` with its attributes,
  `isDeleted` and `lastKnownParent`; a modify with the control that removes `isDeleted` and sets
  `distinguishedName` restores it ([MS-ADTS] 3.1.1.5.3.7). DirSync reports a deletion under the deleted
  object's name, and a restored object as a live entry.
  Referral objects ([RFC 3296]): an entry of class `referral` with `ref` URLs. A search that meets one in its
  scope returns a continuation reference (with the scope `base` or `sub`) and does not look below it; an
  operation on the object or below it gets a `referral` result whose URLs carry the DN asked for, and an entry
  cannot move there (`affectsMultipleDSAs`). The
  ManageDsaIT control makes referral objects plain entries.
  Modify of `unicodePwd` changes or resets an entry's `userPassword` as a domain controller does (only with TLS
  or the sealing layer). A rootDSE lists the naming contexts,
  controls and extensions.
- Ranged retrieval of attribute values as Active Directory does it ([MS-ADTS] 3.1.1.3.1.3.3): an attribute with
  more than `ServerConfig::max_value_range` values comes back as `member;range=0-1499`, and `member;range=…`
  asks for the others.
- Add, Delete (leaves only), Modify (add, delete, replace, increment; atomic), Modify DN (rename and move a
  subtree), Compare, the "Who am I?" extended operation, Abandon and Unbind.
- Names and values compare without regard to ASCII case, as most Active Directory syntaxes do.
- TLS (`Server::with_tls`, rustls on aws-lc-rs): LDAPS (`Server::listen_ldaps`) and StartTLS, with optional
  client certificates from a given CA. NTLM and Kerberos binds on TLS are checked for the client's channel
  binding to the server's certificate, as `ServerConfig::channel_binding` says (see above).
- Active Directory Web Services over the same entries (`Server::listen_adws`): Get, Put, Create, Delete,
  Enumerate, Pull and Release, and the custom actions that read, with NTLM and Kerberos. The domain, the forest and the
  domain controllers are what the entries of the configuration say, such as `crossRef` and `nTDSDSA` objects. Without a schema, an attribute that no object has is absent rather than refused, and the type of an
  attribute comes from its name or its values.
- Unknown critical controls get `unavailableCriticalExtension`; a message that does not decode gets a Notice of
  Disconnection.

```rust,ignore
let directory = Directory::new()
    .with_naming_context("DC=example,DC=com", [("objectClass", vec!["domain"])])
    .with_entry("CN=Alice,DC=example,DC=com", [("objectClass", vec!["user"]), ("userPassword", vec!["secret"])]);
let server = Server::new(directory, ServerConfig::default());
let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
tokio::spawn(async move { server.listen(listener).await });
```

[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
[RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
