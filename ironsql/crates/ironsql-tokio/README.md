# ironsql-tokio

Asynchronous SQL Server client built on [Tokio], the sans-I/O `ironsql-connector` and `ironsql-pdu`.

- SQL Server, Windows (NTLM, Kerberos, Negotiate via sspi-rs) and Microsoft Entra ID token authentication
- TLS: TDS 8.0 strict, full, login-only and no encryption
- Queries with parameters (`sp_executesql`), multiple result sets, stored procedures with output parameters
- Transactions (transaction manager requests), attention/cancellation and timeouts
- Bulk insert, table-valued parameters, routing (Azure SQL gateway, read-only routing), SQL Browser
- MARS sessions (`Client::new_session`) and connection pooling (`Pool`)

## Microsoft Entra ID

As Microsoft.Data.SqlClient: `Access Token` (or `Credentials::AccessToken`) sends a token acquired beforehand, and
`Authentication=` takes SqlClient's methods: `ActiveDirectoryPassword`, `ActiveDirectoryServicePrincipal`,
`ActiveDirectoryManagedIdentity` (or `ActiveDirectoryMSI`), `ActiveDirectoryDefault`, `ActiveDirectoryWorkloadIdentity`,
`ActiveDirectoryDeviceCodeFlow`, `ActiveDirectoryIntegrated` and `ActiveDirectoryInteractive` (spaces allowed). The
login carries SqlClient's FEDAUTH workflow byte for the method (MSAL library; password and service principal `0x01`,
integrated `0x02`, the rest `0x03`); the server answers with its authority and resource (FEDAUTHINFO), and
`Client::connect_with_entra(config, &authenticator)` gets the token from an `EntraTokenProvider` (SqlClient's
`SqlAuthenticationProvider`): it receives `AuthenticationParameters` (method, authority, resource and `scope()`
`<resource>/.default`, the `User ID` and `Password` of the connection string: a user, an application's client id and
secret, a user-assigned identity's client id). `EntraAuthenticator` caches tokens across connections and acquires a
new one within 10 minutes of expiry (`with_refresh_margin`).

Feature `entra-flows` adds `BuiltinTokenProvider`, which acquires tokens itself over the client's HTTP/1.1 client:
`ActiveDirectoryServicePrincipal` with a secret (client credentials grant to `{authority}/oauth2/v2.0/token`, scope
`<resource>/.default`). Not built in yet: certificate assertions, password, managed identity, workload identity and
device code; a provider does those. `ActiveDirectoryIntegrated` and `ActiveDirectoryInteractive` need the
Windows identity or a browser, which a provider has to bring. Sessions with Entra credentials are not recovered
automatically. None of this was tested against Microsoft Entra ID or Azure SQL: the tests use the test server's
FEDAUTHINFO, with the byte values checked against SqlClient's `TdsEnums`.

[Tokio]: https://tokio.rs
