# ironsql-tokio

Asynchronous SQL Server client built on [Tokio], the sans-I/O `ironsql-connector` and `ironsql-pdu`.

- SQL Server, Windows (NTLM, Kerberos, Negotiate via sspi-rs) and Microsoft Entra ID token authentication
- TLS: TDS 8.0 strict, full, login-only and no encryption
- Queries with parameters (`sp_executesql`), multiple result sets, stored procedures with output parameters
- Transactions (transaction manager requests), attention/cancellation and timeouts
- Bulk insert, table-valued parameters, routing (Azure SQL gateway, read-only routing), SQL Browser
- Named pipes, on Windows: an instance of this computer given without a port is reached through its pipe first, then
  TCP. SQL Server always has that pipe for local clients, even with TCP/IP and Named Pipes off, as SQL Server Express is
  installed. `np:` names a pipe of any computer, and `lpc:` (shared memory, whose protocol is not public) means the pipe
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

Feature `entra-flows` adds `BuiltinTokenProvider` (`from_environment()` reads Azure.Identity's variables), which
acquires tokens over the client's own HTTP/1.1 client:

| Method | Request |
| --- | --- |
| `ActiveDirectoryServicePrincipal` | client credentials grant to `{authority}/oauth2/v2.0/token`, `User ID` and `Password` the client id and secret; or with `client_certificate`, an RS256 client assertion (JWT with the certificate's `x5t`, signed through picky) |
| `ActiveDirectoryPassword` | resource owner password grant, through SqlClient's public client id |
| `ActiveDirectoryManagedIdentity` / `MSI` | App Service `IDENTITY_ENDPOINT` (`X-IDENTITY-HEADER`) or the instance metadata service (`Metadata: true`); `User ID` a user-assigned identity's client id |
| `ActiveDirectoryWorkloadIdentity` | `AZURE_FEDERATED_TOKEN_FILE` as a client assertion, for `AZURE_CLIENT_ID` (or `User ID`) in `AZURE_TENANT_ID` |
| `ActiveDirectoryDefault` | workload identity, then `AZURE_CLIENT_SECRET`, then managed identity |
| `ActiveDirectoryDeviceCodeFlow` | device authorization grant: `device_code_callback` shows the code, then the token endpoint is polled |

The authority comes from the SQL Server (the STS URL of FEDAUTHINFO). It must be `https://`, as for MSAL: no secret is
sent to an `http://` token endpoint, except on a loopback address. Its host is not checked against a list of known clouds:
connect only to servers whose certificate is validated, or give a provider that knows its authority.

Scopes are `<resource>/.default` (v2.0 endpoint); managed identity endpoints take the resource. Not built in:
Azure CLI and other developer credentials of `DefaultAzureCredential`,
`ActiveDirectoryIntegrated` and `ActiveDirectoryInteractive`; a provider does those. A refused request reports the identity platform's `error` and
`error_description` (such as an `AADSTS` code). `ActiveDirectoryIntegrated` and `ActiveDirectoryInteractive` need the
Windows identity or a browser, which a provider has to bring. Sessions with Entra credentials are not recovered
automatically. None of this was tested against Microsoft Entra ID or Azure SQL: the tests use the test server's
FEDAUTHINFO, with the byte values checked against SqlClient's `TdsEnums`.

[Tokio]: https://tokio.rs
