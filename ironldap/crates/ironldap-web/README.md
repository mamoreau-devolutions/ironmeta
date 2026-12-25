# ironldap-web

LDAP from the browser: `ironldap-async` compiled to WebAssembly (`wasm32-unknown-unknown`), with wasm-bindgen
bindings, over a WebSocket to [Devolutions Gateway]. It is meant to replace the gateway web UI's closed
`ldap-wasm-js` client.

- Transport: `gloo-net`'s WebSocket as `AsyncRead + AsyncWrite`, on a URL the caller gets from its gateway:
  `wss://gateway/jet/fwd/tcp/{id}?token=...` for LDAP (the gateway opens TCP to the token's `dst_hst`), or
  `wss://gateway/jet/fwd/tls/{id}?token=...` for LDAPS (the gateway does TLS to the server; the page sees
  plaintext).
- Binds: `GSS-SPNEGO` (Negotiate, Kerberos or NTLM), `GSSAPI` (Kerberos), Sicily NTLM, simple (only over TLS)
  and anonymous. Over `/jet/fwd/tcp` SASL binds sign and seal every message; over `/jet/fwd/tls` they negotiate
  no security layer, which Active Directory refuses on TLS. The page never sees the server's certificate there:
  for a domain controller that requires channel binding, give its `tls-server-end-point` hash with
  `endPointHash(hex)` (the token's `cert_thumb256` for a certificate signed with SHA-256 or weaker).
- StartTLS (`startTls(true)`, over `/jet/fwd/tcp`): TLS from the page to the server, end to end through the
  gateway, with rustls on the pure-Rust `rustls-rustcrypto` provider. The certificate must name `serverName` and
  chain to a `caCertificate` (PEM text or DER bytes; a browser has no system store to read). The bind then
  negotiates no security layer and sends the `tls-server-end-point` channel bindings, which a domain controller
  that enforces LDAP channel binding requires; a simple bind is allowed.
- Kerberos: only through a KDC proxy, `https://gateway/jet/KdcProxy/{token}`, posted with `fetch`
  (`FetchNetworkClient`); `tcp://` and `udp://` KDCs are refused. NTLM needs nothing more.
- API:

  ```js
  const session = await LdapSession.connect(url, new LdapOptions()
      .credentials("user@AD.EXAMPLE.COM", password)
      .kdcProxyUrl("https://gateway/jet/KdcProxy/<token>")
      .serverName("dc.ad.example.com"));
  await session.whoAmI();
  const users = await session.search(base, "sub", "(objectClass=user)", ["cn", "objectSid"], 500);
  await session.modify(dn, [{ operation: "replace", attribute: "description", values: ["..."] }]);
  await session.add(dn, { objectClass: ["contact"], cn: "..." });
  await session.rename(dn, "CN=New Name", null);                  // modify DN; a new parent moves it
  await session.compare(dn, "description", "...");               // true or false
  await session.delete(dn);
  await session.deleteTree(ou);                                   // the whole subtree
  await session.batch([                                           // all or nothing (at most 1100 on a DC)
      { operation: "add", dn: ou, attributes: { objectClass: "organizationalUnit" } },
      { operation: "modify", dn: other, changes: [{ operation: "replace", attribute: "description", values: "..." }] },
      { operation: "delete", dn: old },
  ]);                                                             // rejects with "operation <i> failed, none applied: ..."
  const page = await session.searchWith(base, "sub", "(objectClass=user)", ["cn"], new SearchOptions()
      .sort("cn").vlv(0, 49, 1, 0));                              // { entries, references, vlv }
  const sync = await session.dirsync(base, "(objectClass=user)", ["name"], previousCookie, 0);  // { entries, cookie }
  await session.readAllValues(groupDn, "member");                // ranged retrieval
  await session.changePassword(dn, oldPassword, newPassword);    // or resetPassword(dn, password, enforceHistory)
  await session.rebind(new LdapOptions().credentials(other, otherPassword));  // another identity, same connection
  const { name, value } = await session.extended(oid, requestValue);   // any extended operation (Uint8Array values)
  const watch = await session.watch(ou, "one", "(objectClass=*)", ["description"]);  // beside other operations
  for (let entry; (entry = await watch.next()) !== null;) { ... }                // each entry as it changes
  await watch.close();   // also while next() waits, which then gives null; the last one to close unbinds
  await session.close();                                          // the connection closes after the calls in flight
  ```

  Calls on a session run at once (`Promise.all`), each on a handle of its own on the connection.

  `SearchOptions`: `pageSize`, `sizeLimit`, `timeLimit`, `typesOnly`, `sort` (`-` for reverse order, `:rule` for
  an ordering rule), `vlv` and `vlvValue` (virtual list views, with `sort`), `extendedDn`, `sdFlags`,
  `showDeleted`, `showRecycled`, `showDeactivatedLinks`, `domainScope`, `phantomRoot` and `asq` (attribute scoped
  query). `ttlRefresh` refreshes a dynamic object. A DirSync of `cn` alone, the RDN attribute, returns next to
  nothing from Active Directory: ask for `name`, or for no attribute.

  Entries come back as `{ dn, attributes: { name: [value, ...] } }`, each value a string, or a `Uint8Array` when it
  is not UTF-8. `rootDse()` and `hasSecurityLayer()` complete it.

  The page's own TLS (StartTLS) prefers the post-quantum key exchange `X25519MLKEM768`, and falls back to X25519 in
  the same round trip with a server that does not have it. `session.keyExchange` tells which one was negotiated.

## Active Directory Web Services

`AdwsSession` reads the directory through port 9389 of a domain controller, for a network that lets only that port
through:

```js
const adws = await AdwsSession.connect(objectUrl, searchUrl, new LdapOptions()
    .credentials("user@AD.EXAMPLE.COM", password)
    .kdcProxyUrl("https://gateway/jet/KdcProxy/<token>")
    .serverName("dc.ad.example.com"));
const root = await adws.get("", ["defaultNamingContext"]);     // one object: a DN, a GUID or the root DSE
const users = await adws.search(base, "sub", "(objectClass=user)", ["cn"], 100);  // every page
await adws.close();
```

The web services want a connection for each service, so there are two WebSockets, each with a URL (and token) of its own:
`/jet/fwd/tcp` to port 9389 of the server. They log on with Kerberos or NTLM and sign and seal every message;
`/jet/fwd/tls`, StartTLS and the other binds are for LDAP only. The entries are those of `LdapSession`. Calls of the same
kind wait for each other. This only reads.

Build: `cargo build -p ironldap-web --target wasm32-unknown-unknown`, then `wasm-bindgen` or `wasm-pack`. The
getrandom WebAssembly backends sspi and picky need are enabled here, not in the libraries. The native test of the
same client through a `/jet/fwd/tcp` stand-in is in `ironldap-async/tests/gateway.rs`.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway

## Tests in Node.js

`tests/node.rs` runs the WebAssembly build in Node.js, whose `WebSocket` and `fetch` stand in for the browser's,
through ironldap-async's stand-in for `/jet/fwd/tcp`:

- against the test server: sealed `GSS-SPNEGO` and Sicily NTLM sessions (who am I, a paged search, a modify read
  back, an add and a delete), a refused password, a simple bind refused over `/jet/fwd/tcp`; search options
  (sort, virtual list view, extended DN, size limit), DirSync, ranged retrieval, password change and reset, a
  tree delete, an extended operation, a change notification search (an add and a modify seen), concurrent calls and a close while one is in flight, a rebind (refused: anonymous, no security layer; then sealed again with Sicily), and batches (one applied, one whose failing second operation leaves the first unapplied);
- through the stand-in's `/jet/fwd/tls` (TLS to the test server's LDAPS port): NTLM with no security layer and a
  simple bind, each with a paged search;
- Active Directory Web Services of the test server, with NTLM: the root DSE, one object, a search of several pages, an
  object that is not there, calls at once, a refused password;
- StartTLS through `/jet/fwd/tcp` against the stand-in's test CA (`IRONLDAP_WEB_TEST_CA`): NTLM with channel
  bindings and a simple bind, on the `X25519MLKEM768` key exchange; a CA that issued nothing here fails the handshake;
- against the web services of a domain controller: Kerberos through a KDC proxy, Negotiate and NTLM, each with the root
  DSE, a search of several pages and one object, reading only;
- against a domain controller: `GSS-SPNEGO` and `GSSAPI` with Kerberos through a KDC proxy (`fetch`), sealed, and
  a paged search of the users, a virtual list view, an extended DN with the domain SID, a security descriptor
  with `sdFlags`, a DirSync and the members of `Administrators` through ranged retrieval, calls at once, a change notification
  search beside them on a temporary organizational unit, and the 6th notification search on the connection
  refused; with `IRONLDAP_WEB_TEST_LIVE_CA` (base64 of the DER of the CA that issued its
  certificate), StartTLS from the page to it, then Kerberos with channel bindings and a simple bind.

```sh
cargo run -p ironldap-async --example ldap_gateway_standin > standin.env &             # the test server
cargo run -p ironldap-async --example ldap_gateway_standin -- dc.example.com:389 >> standin.env &
cargo run -p ironldap-async --example ldap_gateway_standin -- dc.example.com:9389 >> standin.env &
set -a; . ./standin.env; set +a
export IRONLDAP_WEB_TEST_USER=user@REALM IRONLDAP_WEB_TEST_PASSWORD=... \
    IRONLDAP_WEB_TEST_SERVER=dc.example.com IRONLDAP_WEB_TEST_KDC_PROXY=https://.../KdcProxy \
    NODE_EXTRA_CA_CERTS=kdc-proxy-ca.pem IRONLDAP_WEB_TEST_LIVE_CA=$(base64 -w0 dc-ca.cer)
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
    cargo test -p ironldap-web --target wasm32-unknown-unknown --test node
```

Without the variables the tests return at once. A WebSocket is dropped only after its close event (gloo-net's
callbacks go with it): `close()` and a failed `connect` hand it to a background task that reads it to its end.
