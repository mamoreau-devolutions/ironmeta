# ironsql for .NET

The C# implementation of [ironsql](../../ironsql/README.md): TDS 7.x and 8.0, the protocol of SQL Server and Azure SQL
([MS-TDS], [MC-SMP]). It follows the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironsql/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSql.Pdu` | `ironsql-core`, `ironsql-pdu` | done: packets, SMP, logins, requests, tokens, values, Always Encrypted metadata |
| `Devolutions.IronSql.Connector` | `ironsql-connector` | done: configuration, login, MARS sessions, session recovery, bulk plans, Always Encrypted, relaying and statement policy; no I/O |
| `Devolutions.IronSql` | `ironsql-tls`, `ironsql-async`, `ironsql-tokio`, `ironsql` | done: the client, its pool, and SqlClient's ADO.NET classes |
| `Devolutions.IronSql.Server` | `ironsql-server` | done: a server for tests, with TLS, MARS, NTLM and bulk inserts |
| `Devolutions.IronSql.Proxy` | `ironsql-proxy` | done: relaying with filters, and terminating with credential injection |
| `Devolutions.IronSql.Cli` | `ironsql-cli` | done: `ironsql <connection string> [-q <query>]` |
| `Devolutions.IronSql.Tests` | the tests of every crate | follows |

```sh
dotnet test ironsql/Devolutions.IronSql.slnx --artifacts-path ../target/dotnet/ironsql
```

The tests read the streams the Rust test suite recorded from SQL Server (`ironsql/fuzz/corpus`). Those against a real server
run when `IRONSQL_LAB_SERVER` (its full name), `RDP_USERNAME` (`DOMAIN\user`) and `RDP_PASSWORD` are set. They only make
temporary tables.

Those that set this implementation against the Rust one run when variables name its programs:

| Variable | Program |
| --- | --- |
| `IRONSQL_TEST_RUST_SERVER` | `cargo build -p ironsql-proxy --example tds_test_server`: a server, and a proxy in front of it |
| `IRONSQL_TEST_RUST_CLI` | `cargo build -p ironsql-cli` |

`IRONSQL_LAB_KDC_PROXY` is the address of an HTTPS KDC proxy for the live tests, and
`IRONSQL_LAB_EXTENDED_PROTECTION=required` says that the SQL Server requires Extended Protection. The test of Always
Encrypted makes a database and removes it.

## Connecting

`SqlConnection` and the classes around it have the names, the behavior, the error numbers and the sentences of
Microsoft.Data.SqlClient, so that an application changes its `using`:

```csharp
using var connection = new SqlConnection("Server=db.example.com;Database=app;Integrated Security=True;Encrypt=Strict");
connection.Options = new ClientOptions { CertificateValidation = AskTheUser };
connection.Open();
using var command = new SqlCommand("SELECT name FROM users WHERE id = @id", connection);
command.Parameters.AddWithValue("@id", 42);
var name = (string?)command.ExecuteScalar();
```

Under it, `Client` is the asynchronous client of the Rust crates: `Client.ConnectAsync`, and `QueryAsync` with the items of
its response. `ClientOptions` says how to reach the server (`IStreamConnector`), check its certificate and get Entra ID
tokens.

Synchronous methods are really synchronous: they block their thread in the socket, and need no other. A timeout or a
cancellation sends an ATTENTION and waits for the server to acknowledge it, up to `ClientOptions.CancelTimeout`; then the
connection is closed.

SQL Server ends a session when a TLS record does not hold exactly one TDS packet (dotnet/runtime#95295). Each packet is written
at once and is never larger than a record: 16,383 bytes, or 16,368 with MARS, whatever `Packet Size` asks for. On Android,
`SslStream` cuts writes at 2,048 bytes, so packets are no larger there. The test server refuses anything else.

### Windows logins

`Integrated Security=True` without a `User ID` logs in as the current user, impersonated or not. It is the only thing that
does: `Authentication=Kerberos` or a password without a user name is an error, and so is an `SspiCredentials` that has neither
a name nor `UseCurrentUser`, so a blank form never logs in with a service's own account. As with SqlClient, a pool belongs to
one user, and a connection that was lost is not made again for another; here, a `runas /netonly` session is another user. The
system finds the KDC of the current user; `KDC Proxy` is for given accounts. As with SqlClient, a server that the domain
trusts for delegation can go on as the current user, for its linked servers.

`SSPI Library` chooses the security library, `SspiCredentials.Backend` in code: `sspi-rs`, `system` (that of Windows, also for
an account with its password), or `auto`, which is Windows for the current user and sspi-rs for an account. The connections
that log in with one account at the same time share its credentials in Windows. An account or a KDC that comes with a
connection always uses sspi-rs, and the pools of the two are apart. Outside of Windows, `system` with an account is an error.

That user is the current one when the connection opens. All its logins are theirs, whichever thread goes on with it:
redirections, the failover partner, and session recovery later. A pool only gives the connection to that user.

An `IStreamConnector` can give the account and the KDC of one connection. They win over those of the connection string,
whether of a Windows or a SQL Server login. When the security package fails, the `SqlException` has its status in
`SecurityStatus`, and the `SecurityContextException`, with the kind of error, as its `InnerException`.

A provider written for `SqlConnection.SspiContextProvider` of SqlClient needs no change but its `using`: the classes and the
property have the same names here.

### Named pipes

An instance of this computer given without a port is reached through its named pipe first, then TCP. SQL Server always has
that pipe for local clients, even with TCP/IP and Named Pipes off, as SQL Server Express is installed. SQL Browser is not
needed. SqlClient uses shared memory there, whose protocol is not public: `lpc:` means the pipe too. `np:` names a pipe of any
computer. All of it needs Windows.

## Reading a stream of tokens

`TokenDecoder.Decode` throws `IncompleteDataException` when a token is not all there, and `WireFormatException` when it is
wrong. An exception for every packet of a large value would be slow, so a client first asks `TokenDecoder.RequiredLength`,
which walks the lengths of a row without decoding it and says how much data to wait for.

## Logging in

`ClientConnector` does no I/O and calls no security library: each `ConnectorStep` tells its driver what to do, and
`Authenticate` and `AcquireToken` are steps like the others. So the connector needs nothing but
`Devolutions.IronMeta.Core`, and any library, or a proxy, can authenticate.

## Proxies

`SqlProxy` serves connections that the application accepted:

- `RelayAsync` passes the client's own login on. Its filter sees what the encryption leaves visible: see
  [the Rust proxy](../../ironsql/crates/ironsql-proxy/README.md) for what that is.
- `TerminateAsync` is the server of the client, with its own certificate, and a client of the real server, with its own
  credentials. The client never has them, and the filter sees every request, whatever the encryption. Logins that it could
  not pass on are refused: from clients older than TDS 7.3B, with a new password, or with a database file to attach.

```csharp
using var proxy = new SqlProxy(new SqlProxyOptions
{
    Upstream = SqlConfig.FromConnectionString("Server=db.example.com;User Id=app;Password=...;Encrypt=Strict"),
    Certificate = certificate,
});
using var authenticator = new LoginAuthenticator(new LoginAccounts
{
    SqlLogins = [new NetworkCredential("proxy-user", "...")],
});
await proxy.TerminateAsync(accepted, authenticator, new StatementFilter(statement => null), cancellationToken);
```

`SqlProxyOptions.CredentialsFor` chooses the credentials from who the client proved to be. `LoginTimeout` bounds what the
client does until it is logged in, and `Upstream.ConnectTimeout` the login to the server. A client that fails to log in, or
whose server cannot be reached or refuses the proxy, gets a login error that says no more, since the server's errors name the
account of the proxy; only that a database cannot be opened is passed on. `OnUpstreamFailure` has the details.

#### Kerberos clients

Windows clients log in to the proxy with NTLM, or with Kerberos when `LoginAccounts.Kerberos` has the account of the
service principal name they ask for: that of the proxy, not of the server. A ticket only tells who the client is. Any user of
the domain can get one, and of those it trusts. So the client must also be one of `WindowsUsers`, whose password is then not
used, or one that `KerberosLogins.Accepts` takes. A user without a domain, or with `NetBiosDomainName`, is of the service's own
realm, and of no other.

A proxy that injects the credentials of the server, by user:

```csharp
// Once: its keys are kept for all connections.
var service = new KerberosServiceKey
{
    ServicePrincipalName = "MSSQLSvc/proxy.example.com:1433",
    Realm = "EXAMPLE.COM",
    Account = new NetworkCredential("svc-proxy", secret),
};
var accounts = new LoginAccounts
{
    // alice@EXAMPLE.COM, not the alice of a realm that EXAMPLE.COM trusts. Kerberos does not use the password.
    WindowsUsers = [new NetworkCredential("alice", alicePassword, "EXAMPLE.COM")],
    NetBiosDomainName = "EXAMPLE",
    Kerberos = new KerberosLogins(service)
    {
        // And everyone in a realm of their own.
        Accepts = client => client.Domain == "ADMINS.EXAMPLE.COM",
    },
    SecurityContextFactory = SspiSecurityContextFactory.Instance,
};
using var proxy = new SqlProxy(new SqlProxyOptions
{
    Upstream = SqlConfig.FromConnectionString("Server=db.example.com;User Id=app;Password=...;Encrypt=Strict"),
    Certificate = certificate,
    // The name alone does not tell who the client is. Null turns it away.
    CredentialsFor = (client, _, _) => new(client switch
    {
        { Name: "alice", Domain: "EXAMPLE.COM" or "EXAMPLE" } => new SqlCredentials.Login("app", appPassword),
        { Domain: "ADMINS.EXAMPLE.COM" } => new SqlCredentials.Login("app_admin", adminPassword),
        _ => null,
    }),
});
using var authenticator = new LoginAuthenticator(accounts);
await proxy.TerminateAsync(accepted, authenticator, new StatementFilter(statement => null), cancellationToken);
```

A realm is as the KDC writes it, in upper case for Active Directory. An NTLM client writes its own domain, short or not,
which is only verified for a user that was given with a domain.

## Differences from Rust

- What is too short inside a token of known length is malformed, not incomplete: more data would not help. Rust says
  "incomplete", and its client finds out at the end of the message.
- Strings keep unpaired surrogates, as SQL Server does, in both directions. Rust replaces them with U+FFFD.
- `SqlValue` is a struct; a `sql_variant` that holds NULL, or another variant, is that value.
- Messages are records, but values in arrays are compared by reference.
- The bytes a code page does not define become what Windows makes of them, as in SQL Server's drivers.
- Connection strings follow SqlClient more closely: an unknown keyword is an error, and keywords that have no effect here
  (`Enlist`, `Type System Version`...) are accepted.
- Only `Integrated Security=True` means the current user. In Rust an empty user name does.
- A named pipe that does not exist is waited for until the connect timeout, as .NET's pipes do. Rust fails at once.
- On Windows, Always Encrypted finds master keys in the certificate store by itself (`MSSQL_CERTIFICATE_STORE`). Others come
  from `ClientOptions.ColumnEncryption`.
- `KDC Proxy Certificate` is trusted besides the system's roots for an HTTPS KDC proxy: `KDC Proxy Exclude System Roots` is
  refused.

### Differences from Microsoft.Data.SqlClient

- `Encrypt=Optional` does not check the certificate, as SqlClient; the Rust client does.
- A cancelled `CancellationToken` gives an `OperationCanceledException`; `Cancel()` gives SqlClient's `SqlException`.
- `InfoMessage` is raised once for each message. As with SqlClient, what its handlers throw is lost.
- The errors of a `SqlException` do not include messages below severity 11, as `PRINT` or "The statement has been terminated".
- Under errors of the network is the exception of .NET (`SocketException`, `IOException`, `AuthenticationException`), not a
  `Win32Exception`, except for timeouts. A host name that is unknown is error 11001 at once: named pipes are not tried.
- `Integrated Security=True` with `User ID` and `Password` logs in as that Windows user. SqlClient ignores both.
- A reader that is neither closed nor read to its end keeps the connection busy, also after it was garbage collected.
- `TransactionScope` is not supported: `Open` throws inside one, unless `Enlist=False`.
- `Min Pool Size` keeps connections, but does not open them ahead. The first login is not retried.
- `CommandBehavior.SequentialAccess` changes nothing: a row is in memory as a whole.
- `GetSchema` has `MetaDataCollections`, `Databases`, `Tables` and `Columns`.
- CLR types are read as `byte[]`, and XML as the text the server sent. `GetString`, `GetTextReader` and
  `GetFieldValue<string>` give `geometry`, `geography` and `hierarchyid` as the text of their `ToString()`.
- Parameters take a few more types (`sbyte`, `ushort`, `uint`, `ulong`), and an output parameter needs no `Size`.
- Conversion errors of `SqlBulkCopy` do not show the value.
- Disposing a transaction that was not committed stops the commands whose readers are still open, and closes them.
- Connection strings also take ironsql's keywords (`KDC Proxy`, `Server Certificate SHA256`...) and `Network Library`, and
  `SqlConnectionStringBuilder` writes `TrustServerCertificate` and a few more without spaces, for older versions.
- No LocalDB, `AttachDbFilename`, notifications, or secure enclaves.

### The test server

- It takes one service principal name for Kerberos. It checks the channel binding of TDS 8.0 clients only.
- `RESETCONNECTIONSKIPTRAN` keeps the transaction, as SQL Server does.
- The server and the proxies end a connection only once the peer closed too, so that what they wrote last gets there: they
  wait five seconds for a peer that does nothing, and thirty in all. A stream of the caller that is TLS should be a
  `TlsStream` (`Devolutions.IronMeta.Core`), because an `SslStream` does not tell the peer. One that is neither these nor a
  `NetworkStream` is disposed at once.
- An exception of a handler closes the connection and goes to `SqlServerOptions.OnConnectionError`.
