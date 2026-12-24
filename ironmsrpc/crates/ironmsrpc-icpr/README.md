# ironmsrpc-icpr

Certificates from a Windows CA (Active Directory Certificate Services), as `certreq` and the enrolment of Windows get them:

- over plain RPC, TCP or the named pipe `cert`: the ICertPassage Remote Protocol ([MS-ICPR]);
- over DCOM, where the CA also tells its properties, certificates and templates: the enrolment protocol of Windows
  ([MS-WCCE], `ICertRequestD` and `ICertRequestD2`).

The administration of a CA ([MS-CSRA]: approve, deny, revoke) is in [ironmsrpc-csra].

```rust,ignore
let dcom = DcomClient::new("ca.example.com", Credentials::new(r"EXAMPLE\alice", password));
let ca = CertRequestClient::connect_by_server(&dcom).await?;
println!("{:?}", ca.templates().await?);

let key = PrivateKey::generate_ec(EcCurve::NistP256)?;
let request = RequestBuilder::new("User")?.sign(&key)?;
match ca.submit(&request).await? {
    Outcome::Issued(issued) => store(&key, &issued.certificate, &issued.chain),
    Outcome::Pending { request_id, .. } => ask_later(request_id), // with ca.retrieve(request_id)
    Outcome::Denied { status, message, .. } => explain(status, &message),
    _ => {}
}
```

`CertPassageClient` has the same `submit` and `retrieve`, for a CA whose name is known.

## Requests

`RequestBuilder` makes a PKCS #10 with the subject, the alternative names, the extensions and the attributes that it is
given, and signs it with a key of the caller: RSA, P-256, P-384 or P-521. `CertificateRequest::from_pkcs10` takes one that
was made elsewhere, such as in a device that keeps its key, or with an ML-DSA key, which `picky` does not sign with. A CA reads the attributes as lines of `name:value`, so a name or value that would make another line is
refused.

`CertificateRequest::on_behalf_of` is the only way to ask for the certificate of another user. It needs the certificate and
the key of an enrollment agent, and a template that lets agents do it.

An issued certificate is checked against the key of its request. Its chain, from the issuer up, is what the CA sent:
**it is not a proof of trust**, for that compare the root with one that you know.

## Safety

- Requests go only over connections that RPC itself encrypts (packet privacy). `CertPassageClient::new` refuses less, and
  `CertRequestClient` asks for it whatever the level of the `DcomClient`; the one exception is
  `DcomClient::unauthenticated`, for tests.
- `Debug` shows neither requests nor the values of attributes, one of which can be a password. The key of a request stays
  with the caller, and is never sent.

## The CAs and templates of a domain

`EnterpriseCa` and `CertificateTemplate` read entries of the directory, whichever LDAP client found them:

```rust,ignore
let base = templates_dn(&configuration_naming_context);
for entry in search(&base, TEMPLATE_FILTER, TEMPLATE_ATTRIBUTES).await? {
    let Some(template) = CertificateTemplate::from_entry(|name| entry.values(name)) else { continue };
    // The SIDs of a user and its groups.
    let may_enroll = template.permissions.as_ref().map(|permissions| permissions.may_enroll(&sids));
}
```

The permissions come from `nTSecurityDescriptor`, which a domain controller gives to someone who is not an administrator
only when the search asks for the DACL alone, with the control `LDAP_SERVER_SD_FLAGS_OID` at 4. The CA decides in the end:
it has its own permissions, and conditions that the directory does not show.

## Servers and proxies

- `RequestCall` and `RequestAnswer` are the messages. `RequestSummary` tells the templates, the attributes and the user of
  a request, on behalf of whom it is made if so, without checking its signature: a filter of [ironmsrpc-proxy] can let a
  client ask for some templates only. `tests/server.rs` has such a filter, and a policy for a client that only reads.
- The feature `server` has a CA in memory for tests, which issues real certificates from a key of its own. It has no
  directory, and is not a CA to run.

## Tests

`cargo test -p ironmsrpc-icpr` needs no server. `tests/live.rs` reads the properties of a Windows CA:

| Variable | Value |
| --- | --- |
| `IRONMSRPC_TEST_CA_SERVER` | the server of a CA |
| `IRONMSRPC_TEST_USER`, `IRONMSRPC_TEST_PASSWORD` | an account, `DOMAIN\user` |
| `IRONMSRPC_TEST_CA_TEMPLATE` | a template, such as `User`: the CA **issues two certificates** for the account, which have to be revoked afterwards |

[MS-ICPR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-icpr/
[MS-WCCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/
[MS-CSRA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/
[ironmsrpc-csra]: ../ironmsrpc-csra
[ironmsrpc-proxy]: ../ironmsrpc-proxy
