# ironsql-server

A minimal MS-TDS (SQL Server) server, made to test clients: the self-tests of `ironsql` run the client against
it, without a SQL Server.

- `ServerAcceptor`: the server side of the connection sequence, sans I/O. PRELOGIN and the encryption table,
  TLS (wrapped in PRELOGIN for TDS 7.x, or first for TDS 8.0 strict), login-only encryption, LOGIN7 with SQL
  Server logins, access tokens, federated authentication (FEDAUTHINFO, once `fed_auth_info` names an authority, then FEDAUTH_TOKEN) and SSPI rounds, routing.
  `Handler::authenticator` gives each connection an `Authenticator` that keeps state between SSPI rounds. With
  the `sspi` feature, `LoginAuthenticator` is one: SQL Server logins from a list, NTLM and Kerberos (raw or in
  SPNEGO) with sspi-rs, and the verified `ClientIdentity` afterwards. Without it, the server stays free of a
  security library. A Kerberos client must be one of its Windows users too, realm included: see
  [the proxy](../ironsql-proxy/README.md#kerberos-clients). `LoginDecision::AcceptWithToken` sends the last SSPI token (a Kerberos AP-REP) with the
  login response.
- `ResponseWriter`: turns `Reply` values (result sets, row counts, errors, messages, output parameters,
  ENVCHANGEs, raw tokens) into a token stream, with the DONE/DONEINPROC/DONEPROC flags clients rely on.
- `Server`: a Tokio server that answers requests with a `Handler`. It handles transactions (transaction manager
  requests and the transaction descriptor of every request), `RESETCONNECTION`, `sp_executesql`, prepared
  statements (`sp_prepexec`, `sp_execute`, `sp_unprepare`), attention signals and abandoned requests (IGNORE, answered with a DONE_ERROR) itself. `Reply::Delay` and
  `Reply::Close` inject delays and dropped connections in the middle of a response;
  `ServerHandle::drop_connections` drops every connection at once, as a failover would.
  Like SQL Server, it reads exactly one TDS packet (one SMP packet with MARS) per TLS record from the client, and
  ends the connection on a record that holds part of a packet or more than one, so a client or gateway that
  splits or joins packets fails against it as it would in production.
- MARS ([MC-SMP]), with `AcceptorConfig::mars`: each session the client opens gets its own request loop, with
  SMP flow control both ways (a result the client stops reading waits for its window while other sessions run).
  The sessions share the login, the session id and the transaction; each has its own copy of the rest of the
  session state.
- Session recovery: clients that ask for it get session state (`Session::set_session_state`) in SESSIONSTATE
  tokens, and a recovery login restores the database, language and state they send back
  (`Session::recovered`).

It does not run SQL: the handler decides what each query returns.

```rust,ignore
use ironsql_server::{Handler, Query, Reply, Server, ServerConfig, Session};

struct Echo;

impl Handler for Echo {
    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        vec![Reply::scalar("sql", query.sql)]
    }
}

let server = Server::bind("127.0.0.1:0", ServerConfig::default(), Echo).await?.spawn()?;
let client = ironsql_tokio::Client::connect_str(&format!(
    "Server={};User Id=sa;Password=x;Encrypt=false", server.server()
)).await?;
```

`serve_stream` serves one client over any stream, such as `tokio::io::duplex`, without a listener or a socket.

[MC-SMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-smp/
