# ironsql-proxy

Building blocks for a SQL Server ([MS-TDS]) proxy on Tokio, such as the protocol-aware routes of a gateway.
Both take the client's stream from the caller (a TCP socket, a gateway's WebSocket...), and the server's too
when the caller connected it. Set `TCP_NODELAY` on the TCP sockets you pass: TDS packets are written one at a time, and
Nagle's algorithm would hold them back.

- **Relay** ([`relay`], [`relay_streams`]): the Tokio driver of the sans-I/O
  [`Relay`](ironsql_connector::relay::Relay) of `ironsql-connector`. A byte pipe that understands TDS: it frames
  messages in both directions and hands each one to a [`MessageFilter`], which forwards, rewrites, denies or drops
  it. It terminates nothing, so what it sees depends on the encryption the client and the server negotiate (see
  below).
- **Terminate and re-originate** ([`terminate`], [`terminate_streams`]): the proxy is the server for the client,
  with its own certificate and its own check of the client's login ([`Authenticator`]), and a client of the real
  server, logged in with credentials of its own (credential injection: the client never learns them). Every
  request and response is visible to the filter, whatever encryption either side uses. TDS 7.x (TLS inside
  PRELOGIN) and TDS 8.0 strict (TLS first) clients are both served. A client whose transport already is TLS (TDS 8.0 over a gateway's
  `/jet/fwd/tls` WebSocket, which sends PRELOGIN in the clear inside it) needs
  `TerminateConfig::client_transport_is_tls`.

### Credential injection by identity

[`LoginAuthenticator`] checks a client's login as SQL Server would, with sspi-rs for Windows logins:

- SQL Server authentication against `with_sql_login(name, password)` entries;
- NTLM, raw or inside SPNEGO (`Authentication=Ntlm` or `Negotiate`, Windows SSPI's Negotiate when it falls back
  to NTLM), against `with_windows_user(domain, name, password)` entries;
- Kerberos, raw or inside SPNEGO when the client prefers it, for a service principal whose key the proxy holds:
  `with_kerberos(KerberosService::with_password(spn, realm, account, password))` (or `with_key`, or
  `with_salt` for an account whose AES salt is not the realm and account name). Clients ask for a ticket for
  that SPN (`MSSQLSvc/host:port`). Any user of the realm can get one, and of the realms it trusts, so the client must
  also be an account: see [Kerberos clients](#kerberos-clients).

Once the client is in, `Authenticator::identity` names it: a `ClientIdentity` with the method (`SqlServer`, `Ntlm`,
`Kerberos`), the name and the domain (NTLM) or realm (Kerberos). Compare both: the same name in another realm is
someone else. `TerminateConfig::with_credentials_for(|identity,
login| ...)` maps it to the `Credentials` the proxy logs in to the server with; `None` turns the client away
(18456), as do a wrong password and an unknown user (18456 for SQL Server logins, 18452 for Windows logins), all
before anything reaches the server. A clone of the authenticator serves one connection.

#### Kerberos clients

`with_kerberos` alone lets nobody in. It only says how to check a ticket, and the ticket only says who the client is. Who may
log in is a choice of its own:

- `with_windows_user(domain, name, password)`: this user, over NTLM with the password, and over Kerberos whatever the password
  given here. The domain is the client's realm. Without one, or with the short name given to
  `KerberosService::with_netbios_domain`, the user is of the service's own realm, and of no other.
- `with_kerberos_policy(|identity| ...)`: also those that the function takes, for a proxy that has no list of users.

The service's own realm is the one given to `with_password`. After `with_key` or `with_salt`, give it with `with_realm`:
otherwise no user without a domain is a Kerberos client.

A proxy that injects the credentials of the server, by user:

```rust,ignore
// The account that has the service principal name of the proxy, and its realm.
let service = KerberosService::with_password("MSSQLSvc/proxy.example.com:1433", "EXAMPLE.COM", "svc-proxy", &secret)?
    .with_netbios_domain("EXAMPLE");
let authenticator = LoginAuthenticator::new("PROXY")
    // `alice@EXAMPLE.COM`, not the alice of a realm that EXAMPLE.COM trusts. Kerberos does not use the password.
    .with_windows_user("EXAMPLE.COM", "alice", &alice_password)
    // And everyone in a realm of their own.
    .with_kerberos_policy(|client| client.domain.as_deref() == Some("ADMINS.EXAMPLE.COM"))
    .with_kerberos(service);

let config = TerminateConfig::new(upstream).with_tls(tls).with_credentials_for(|client, _login| {
    // The name alone does not tell who the client is.
    let (username, password) = match (client.name.as_str(), client.domain.as_deref()) {
        ("alice", Some("EXAMPLE.COM" | "EXAMPLE")) => ("app", "..."),
        (_, Some("ADMINS.EXAMPLE.COM")) => ("app_admin", "..."),
        // Turned away.
        _ => return None,
    };
    Some(Credentials::SqlServer { username: username.into(), password: password.into() })
});
ironsql_proxy::terminate(client, &config, authenticator.clone(), ForwardAll).await?;
```

A realm is as the KDC writes it, in upper case for Active Directory. An NTLM client writes its own domain, short or not,
which is only verified for a user that was given with a domain.

`with_channel_binding(certificate_der, require)` adds Extended Protection: a client that binds its login to the TLS
channel (`tls-server-end-point`) must have bound it to the proxy's certificate, so an NTLM or Kerberos exchange
relayed from another TLS session is refused (18452), and with `require` an NTLM login without a binding is refused
too (a Kerberos login without one passes: a ticket only opens the service it names). ironsql clients bind in both
TDS versions (`ChannelBinding=true`, the default with `Encrypt=Strict`), ironsql-async too when it runs the TLS;
Windows clients bind TDS 7.x logins with `tls-unique`, which the proxy cannot compute, so keep it for TDS 8.0 and
ironsql clients.

Session recovery ([MS-TDS] 2.2.6.4) passes through: when the server acknowledges it, the proxy offers it to the
client with the server's initial session state, the session state tokens of responses reach the client, and a
client that reconnects after a failover sends its recovery data in the login, which the proxy passes on to the
server with the injected credentials (`RawConnection::connect_recovering`). Set `acceptor.session_recovery` to
`false` to turn it off.

The injected identity can be a Microsoft Entra ID one: with `Credentials::Entra` upstream credentials
(`Authentication=ActiveDirectory...`) and `TerminateConfig::with_entra(authenticator)`, the proxy answers the
server's FEDAUTHINFO with a token from the `EntraAuthenticator` (a provider of the caller's, or the built-in flows of
ironsql-tokio's `entra-flows` feature), cached across clients. A token the gateway already holds is
`Credentials::AccessToken`. Untested against Azure SQL.

## Filters

A [`MessageFilter`] gets each message with its decoded [`Content`]: PRELOGIN, LOGIN7, SQL batches (text and
`ALL_HEADERS`), RPC requests (procedure names or ids, parameters), transaction manager requests, attentions,
bulk loads, SSPI tokens, and server responses (decode their tokens with [`decode_tokens`]). It answers with a
[`Verdict`]:

- `Forward`: the packets that came in go out unchanged;
- `Rewrite(message)`: another message goes out, such as a batch with other text or an RPC call to another
  procedure ([`Message::with_payload`] keeps the type and the `RESETCONNECTION` status); keep the request's
  `ALL_HEADERS`, which carry the transaction descriptor;
- `Deny(error)`: the client gets this error (an ERROR token and a DONE with the error flag) and the server
  nothing; a denied login also ends the connection;
- `Drop`, `Disconnect`.

### Statement policies

[`StatementFilter`] is a ready-made filter for the most common policy: allow or deny each statement a request
would run. [`statements`] lists them for a decoded request: the text of SQL batches; the text given to
`sp_executesql`, `sp_prepexec`, `sp_cursoropen` and `sp_cursorprepexec` (runs now) and to `sp_prepare` and
`sp_cursorprepare` (runs later by handle); prepared statements run by handle (`sp_execute`, `sp_cursorexecute`);
stored procedures called by name (directly or through `sp_prepexecrpc`); and the cursor and handle housekeeping
procedures. System procedures are recognized by id and by name, qualified, bracketed or in any case
(`[master].[sys].[SP_EXECUTESQL]`), so calling one by name does not hide its text; [`procedure_name`] normalizes a
procedure name the same way. `sp_cursor`, which changes rows with pieces of statements, and `sp_prepexecrpc` naming a
system procedure are `Statement::Unreadable`. A request is denied at its first denied statement, and a batch or RPC request that does
not decode reaches the policy as `Statement::Unreadable` too, for it to deny: so do, through the relay, all those of
clients older than TDS 7.2, and those sent before the server accepted the login. Denying the text given to `sp_prepare`
keeps its handle from existing, so `sp_execute` only runs text the policy allowed. What the text itself does
(`EXEC`, dynamic SQL) is the policy's to judge.

Responses go to the filter only when asked (`RelayOptions::filter_responses`, `TerminateConfig::filter_responses`):
they are then buffered whole, up to `max_message_len`. Otherwise they stream through packet by packet.

## What the relay sees once TLS is on

TDS negotiates encryption in PRELOGIN ([MS-TDS] 2.2.6.5). The relay follows that negotiation:

| Encryption | Visible to the filter |
|---|---|
| none (`Encrypt=NotSupported`, or a server without TLS) | everything, LOGIN7 included (its password is only obfuscated, so a filter can read and rewrite it) |
| login only (`Encrypt=False` and a server that allows it) | PRELOGIN, then everything after LOGIN7: requests, responses, SSPI exchanges. LOGIN7 itself is TLS records the relay passes through unseen, so login fields cannot be read or rewritten |
| full (`Encrypt=True`, or a server that forces encryption) | PRELOGIN only. The TLS handshake runs inside PRELOGIN packets, then the traffic is TLS records end to end |
| strict (TDS 8.0, `Encrypt=Strict`) | nothing: TLS starts before PRELOGIN |

Once the traffic is opaque, the relay copies bytes, or ends the connection when `RelayOptions::allow_opaque` is
off. MARS ([MC-SMP]) would hide messages inside SMP packets too: unless `RelayOptions::allow_mars` is set, the
relay clears the MARS flag of both PRELOGIN messages, so clients run one request at a time. A server that
routes clients (Azure SQL gateways, read-only routing) sends them to another address, which bypasses the relay.

The terminating proxy sees everything: TLS ends at the proxy on both sides. It breaks what binds the client to the
server's TLS session (Windows authentication with channel binding, which the injected credentials replace), and
the client must trust the proxy's certificate. It refuses logins it could not pass on: from clients older than TDS 7.3B,
with a new password, or with a database file to attach.

## Tests

`tests/proxy.rs` runs `ironsql-tokio` clients through both proxies to `ironsql-server`: filters that rewrite SQL
text, rename procedures, deny statements and rewrite login fields; a statement policy over batches, parameterized
queries, prepared statements and system procedures called by name; the visibility rules above for each encryption
mode; credential injection with a client that logs in with the proxy's own credentials.

[MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/
[MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/
