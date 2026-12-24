# ironmsrpc-csra

The administration of a Windows CA (Active Directory Certificate Services) over DCOM, as the console "Certification
Authority" and `certutil` do it: the Certificate Services Remote Administration Protocol ([MS-CSRA], `ICertAdminD` and
`ICertAdminD2`). [ironmsrpc-icpr] is the other side: it asks for certificates.

```rust,ignore
let dcom = DcomClient::new("ca.example.com", Credentials::new(r"EXAMPLE\alice", password));
let ca = CaAdminClient::connect_by_server(&dcom).await?;

// The requests that wait, 100 at a time.
let schema = ca.columns(Table::Requests).await?;
let query = schema.waiting([column::REQUEST_ID, column::REQUESTER_NAME, column::CERTIFICATE_TEMPLATE])?;
let mut view = ca.view(query).await?;
for row in view.next_page(100).await?.rows {
    println!("{}: {:?}", row.id, row.cells);
}

ca.approve(42).await?;
ca.deny(43).await?;
ca.revoke("6100000005", RevocationReason::KeyCompromise, SystemTime::now()).await?;
ca.publish_crl(CrlKind::BaseAndDelta, None).await?;
```

## What there is

- **Views** of the database: `Schema` has the columns of a table, and makes queries by their names: which columns, which
  rows (by any column, by dates or numbers from and to), in which order. `waiting`, `issued`, `revoked` and `failed` are
  the usual ones. `column::RAW_CERTIFICATE` and `column::RAW_REQUEST` are the certificate and the request themselves, in
  DER. The CRLs have a table too. A CA has few sessions for the views of all its clients: `close` one that is done. `attributes` and `extensions` belong to one request.
- **Requests and certificates**: `approve`, `deny`, `revoke` with a reason and a date, `release_from_hold`,
  `certificate_state` by serial number.
- **CRLs**: `publish_crl`, `republish_crls`, `crl`.
- **Templates**: `templates` lists those that the CA issues, and `set_templates` replaces the list.
- Read only: the properties of the CA, its permissions (`permissions`), what the caller may do (`my_rights`), the limits of
  officers and enrollment agents (`officer_rights`), the audit filter.

Every CA wants its administrators to have a right for each of these: `CaRights` names them. `E_ACCESSDENIED` is the answer
without it.

The templates themselves are objects of the directory. `icpr::CertificateTemplate` reads one, typed, from the attributes
that an LDAP client gives it, and `icpr::EnterpriseCa` the CAs of a domain. Nothing here edits a template.

## What there is not

- The keys that a CA archives, their recovery, and the backup of the database and of the key of the CA. Whoever has them
  has the secrets of others: use the tools of Windows on the server.
- Changes of the permissions, the audit filter and the configuration of a CA; stopping its service; extensions and
  attributes that an administrator adds to a request; importing certificates and deleting rows.

## Safety

- The connections are encrypted (packet privacy), whatever the level of the `DcomClient`; the one exception is
  `DcomClient::unauthenticated`, for tests.
- The tables of a CA are full of counts and offsets. All are checked, and what is copied out of a table is limited to a few
  times its length, so that values that overlap do not make a small answer large.
- A CA takes any revocation date, and only `CertificateHold` can be taken back. Clients learn of a revocation with the next
  CRL.

## Servers and proxies

- For the `Policy` of [ironmsrpc-proxy], `CERT_ADMIN2_READS` has what only reads, without keys, backups and configuration,
  and `CERT_ADMIN2_ACTIONS` what decides about requests and certificates. `tests/server.rs` has a proxy for someone who
  only looks.
- `ViewQuery::read`, and the functions `write` and `write_all` of the tables, are for servers.
- The feature `server` has the administration of the CA in memory of `ironmsrpc-icpr`: approve there what a client of
  `ironmsrpc-icpr` asked for. It is for tests, and not a CA to run.

## Tests

`cargo test -p ironmsrpc-csra` needs no server. `tests/live.rs` reads the database of a Windows CA:

| Variable | Value |
| --- | --- |
| `IRONMSRPC_TEST_CA_SERVER` | the server of a CA |
| `IRONMSRPC_TEST_USER`, `IRONMSRPC_TEST_PASSWORD` | an account, `DOMAIN\user`, that may administer it |
| `IRONMSRPC_TEST_CA_TEMPLATE` | a template, such as `User`: the CA **issues two certificates** for the account, over RPC and over DCOM, and the test revokes them |

[MS-CSRA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/
[ironmsrpc-icpr]: ../ironmsrpc-icpr
[ironmsrpc-proxy]: ../ironmsrpc-proxy
