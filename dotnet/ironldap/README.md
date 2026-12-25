# ironldap for .NET

The C# implementation of [ironldap](../../ironldap/README.md): LDAP v3 (RFC 4511) and its Active Directory extensions
(MS-ADTS). It follows the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironldap/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronLdap.Pdu` | `ironldap-core`, `ironldap-pdu` | done: BER, messages, filters, URLs, controls, SDDL |
| `Devolutions.IronLdap.Connector` | `ironldap-connector` | done: binds, their acceptor, the SASL layer, StartTLS, rootDSE, the relay and its policy |
| `Devolutions.IronLdap.Adws` | `ironldap-adws` | sessions, binary XML, SOAP, searches, changes and custom actions |
| `Devolutions.IronLdap` | `ironldap-tokio` | done: the clients of LDAP and of Active Directory Web Services, over TCP or any `Stream`, and the referral follower |
| `Devolutions.IronLdap.Server` | `ironldap-server` | done: an in-memory server for tests, with Active Directory Web Services, and a KDC proxy |
| `Devolutions.IronLdap.Proxy` | `ironldap-tokio` (`proxy`) | done: a proxy that relays binds, or ends them and binds with credentials of its own |
| `Devolutions.IronLdap.Cli` | `ironldap-cli` | done: `ironldap`, the same commands and options but for those below |
| `Devolutions.IronLdap.Tests` | the tests of every crate | done, with each implementation against the other |

```sh
dotnet test ironldap/Devolutions.IronLdap.slnx --artifacts-path ../target/dotnet/ironldap
```

The live tests run against a domain controller when `IRONLDAP_TEST_SERVER`, `IRONLDAP_TEST_USER` (`DOMAIN\user`) and
`IRONLDAP_TEST_PASSWORD` are set, as those of the Rust client; the user must be allowed to create users. Those of Active
Directory Web Services (`--filter "FullyQualifiedName~Adws.LiveTests"`) only read.

To test binds as the current Windows user where Windows does not let the tests act as another one, start them as the test
user (`runas /netonly`) with `IRONLDAP_TEST_CURRENT_USER=1`. Those of `SecurityBackendTests`, on the test server, then run too.

On a computer of the domain, `IRONLDAP_TEST_IN_DOMAIN=1` has the discovery test find the domain by its short name with what
Windows knows alone, and an encrypted LAPS password decrypted by Windows as the current user.

The interop tests run the same commands with the C# and Rust tools, on the C# and Rust servers and through both proxies, and
compare what they print. They need the Rust programs:

```sh
cargo build -p ironldap-cli -p ironldap-server --example ldap_test_server --bin ironldap
export IRONLDAP_TEST_RUST_CLI=$PWD/target/debug/ironldap
export IRONLDAP_TEST_RUST_SERVER=$PWD/target/debug/examples/ldap_test_server
```

`AdwsInteropTests` does so for Active Directory Web Services, with one Rust program for the client and the server:

```sh
cargo build -p ironldap-server --example adws_interop
export IRONLDAP_TEST_RUST_ADWS=$PWD/target/debug/examples/adws_interop
```

## Client

```csharp
var options = new LdapClientOptions
{
    ServerName = "dc.example.com",
    Tls = LdapTlsMode.Ldaps,
    Authentication = LdapAuthentication.Sasl(new LdapCredentials { Credential = credential }),
};
await using var client = await LdapClient.ConnectAsync(options, cancellationToken);
var request = new SearchRequest(baseDn, SearchScope.WholeSubtree, Filter.Parse("(objectClass=user)"), "cn", "mail");
await foreach (var item in client.SearchPaged(request).WithCancellation(cancellationToken))
{
    // An entry, or a reference to another server.
}
```

- `LdapClientOptions.Connector` opens the connections (a tunnel, a gateway); `ConnectAsync` also takes a stream already
  open. Its reads must return what has arrived: a stream that waits until the whole buffer is full blocks the client.
- Certificates are checked. `LdapTlsOptions` takes other authorities, or a callback that decides; the connect timeout does
  not run while the callback waits for the user.
- To connect, read the rootDSE and bind as separate steps, leave `Authentication` out and call `BindAsync`.
- A search that ends with an error, such as the size limit, throws `LdapSearchException`, which has what was found.
- An operation with a result other than success throws `LdapResultException`: the code, the server's text and the controls.
- The account and the KDC that a connector returns with a connection (Devolutions Gateway's temporary ones) replace those of
  every bind on it but anonymous and `EXTERNAL` ones.
- `LdapCredentials.KdcCertificateAuthorities` are for the certificate of a KDC proxy that the system does not trust.
- `LdapCredentials.UseCurrentUser` binds as the current Windows user: that of the thread that makes the call, also when the
  bind comes later on another thread, as in a followed referral or a proxy that connects again.
- `LdapCredentials.Backend` chooses the security library at run time: `Portable` (sspi-rs, with an account and its password),
  `System` (the SSPI of Windows, for the current user or for an account with its password), or `Auto`, the default, which is
  Windows for the current user and portable for an account. Referrals, `DomainControllerLocator` and the connections of a
  terminating proxy to its server keep the choice. Windows finds the KDC itself, so `System` with a `KdcUrl` is an error, as
  is `Portable` with the current user. An account or a KDC that a connector gives with its connection is for the portable
  library. See [Portable or Windows SSPI](../README.md#portable-or-windows-sspi).
- TLS works while the caller impersonates a Windows user whom the thread may only identify, to whom Windows can refuse it:
  the handshake runs as the process, the certificate callback and the bind as the caller. With a client certificate, the
  handshake is the caller's too, as only they may have its key.
- `ReferralFollower` reuses a connection within one Windows logon session only, as an application can impersonate several
  users, and not for a user who is only identified when the same user opened it with all their rights.
- `ReferralFollower.Configure` gives each server its own credentials and connector, or refuses it; with a `Locator`, a URL
  that names a domain, as those of Active Directory do, reaches one of its domain controllers.
- `Filter.ParseLenient` takes the filters that users type: spaces between components, `&(a=1)(b=2)`, `(!a=1)`. What it does
  not understand is an error, never ignored.

### Servers you do not trust

A call that gathers results (`SearchAsync`, `ToResultsAsync`, `DirSyncAsync`, `ReadAllValuesAsync`, `ReferralFollower`, and
the others of the client that search) returns once the server ends the search. Without a limit, a server that never does fills
the memory: `OperationTimeout` is for each response, and the size limit of a request is for the server to respect. For a
server you do not trust, whose certificate is not checked, or to which referrals lead:

- Set `LdapClientOptions.MaxResults` and `MaxResultBytes` to the most that makes sense, such as 100,000 entries and 256 MiB.
  They hold for each call, with all its pages, rounds and followed servers together. Past one, the call gives the search up
  and throws `LdapLimitExceededException`. An entry takes more memory decoded than encoded, several times as much when its
  values are short.
- Or read the results one by one, with `await foreach` or `ReadAsync` on `Search` or `SearchPaged`, and stop when you want:
  leaving the loop, or disposing the search, abandons it. A search disposed before its end throws when it is read again.
- Set `MaxUnreadBytes` too, for the responses that come faster than they are read.
- Give the whole call a `CancellationToken` with a timeout: a server can also send little, slowly, without end.

### Finding a domain controller

```csharp
var locator = new DomainControllerLocator { Required = DomainControllerFlags.Writable };
await using var client = await locator.ConnectAsync(options with { ServerName = "example.com" }, cancellationToken);
```

It asks DNS for the controllers, orders them as RFC 2782 says, and sends each an LDAP ping until one is of the domain, has
what is required, and answers; then it moves once to one of the client's site, if there is one. `FindAsync` only gives the
names, and an overload of `ConnectAsync` takes a list of servers instead of a domain.

- It goes on to the next controller when one cannot be reached, is busy, or is not suitable: never after a refused
  certificate or a refused password, as trying a wrong password on each would lock the account out.
- DNS answers are not authenticated: only names inside the domain count. For controllers with names elsewhere, give the list.
- `DnsSrvResolver` asks the DNS servers of the system, or its own `Servers`, through a `Connector` too (DNS over TCP). It does
  not follow the name resolution policies of Windows, such as those of some VPNs. `ISrvResolver` takes another source.
- `LocateAsync` finds the same controller without a bind, as `DsGetDcName` does: its name and what it says of itself. Nothing
  is cached, so each call looks again, as with `DS_FORCE_REDISCOVERY`.
- `LdapClient.PingAsync` is the ping alone: the names of the domain and of the controller, its roles, the client's site.
  `NetlogonResponse.FindDnsDomain` gives the DNS name for a NetBIOS one.
- The domain may also be given by its short name (NetBIOS), one without a dot: `FindDomainAsync` finds its DNS name, and
  `ConnectAsync` and `LocateAsync` use it. Windows knows the domains of the computer's forest and those it trusts
  (`DsGetDcName`). Elsewhere, or on a computer outside of the domain, give `KnownDomains`: their controllers know their own
  short name, and, for an account that may read it, the domains of their forest and those they trust. `IShortNameResolver`
  takes another source.

### Synchronous applications

The client is asynchronous only. `LdapConnection` in the tests (`src/Devolutions.IronLdap.Tests/Adapter`) is an example of an
adapter for applications whose calls block and return result codes: separate steps to connect and bind, a choice of the next
bind when one fails, a lost connection opened again without making a change twice, connections through Devolutions Gateway,
certificates trusted by thumbprint. `AdapterTests` has a test for each need of the applications of Devolutions.

### Values of Active Directory

- `LapsPassword` reads `msLAPS-Password`. `LapsEncryptedPassword` gives the blob of `msLAPS-EncryptedPassword`, for
  `DpapiNg.UnprotectAsync` of `Devolutions.IronMeta.Security`; `LapsPassword.ParseDecrypted` reads the result.
  `LdapClient.ReadLapsPasswordAsync` does all of it, from the name of the computer to the clear password.
  Without a password to give, on a Windows computer of the domain, `DpapiNg.UnprotectAsCurrentUserAsync` has Windows decrypt
  it as the current user, or the one that the caller impersonates with `WindowsIdentity.RunImpersonatedAsync`. Windows then
  connects to a domain controller itself: use the other one through Devolutions Gateway or a KDC proxy.
  For a gateway, `DpapiNgOptions.GetConnectionUrl` gives the whole URL of each of the two connections, with the session ID and
  the token of whoever may authorize them. It may also give another address than the name that Kerberos authenticates.
  This is tested with blobs that the tests encrypt themselves, for a real domain in the live one, which asks for the key
  directly, with a KDC proxy, and through a tunnel like that of Devolutions Gateway: no value that Windows LAPS stored has
  been read.
- `LdapClient.GetLogonIdentityAsync` gives the SID of the account that the connection is bound as and those of all its
  groups, nested ones too, as Active Directory itself sees them. After a connection with a name and a password over TLS, that
  is the login check of an application; `LdapResultException.LogonError` tells why one was refused, such as an expired
  password. The local groups of a computer are not among them, nor are its local accounts.
- `LdapClient.FindPrincipalsByNameAsync` finds the account of an exact name, `DOMAIN\user`, `user@domain` or `user`;
  `GetForestDomainsAsync` lists the domains of the forest with both of their names, and `GetDomainTrustsAsync` the trusts
  of a domain, inside the forest and outside. `ForestDomain.OfEntry` tells the domain of an account found on a global
  catalog, whose own port does not list the domains: ask the LDAP port. They were tried on a forest of one domain without a trust: several domains
  and trusts are tested with the test server only.
- `LdapClient.GetSiteTopologyAsync` reads the sites of the forest, their controllers, subnets and links, and
  `SiteTopology.FindSite` tells the site of an address. `CreateSiteAsync` and `RemoveSiteAsync` change several entries; the
  types themselves make the requests for subnets and links, and for what a changed copy has different (`ChangesTo`).
  Changes were tried on the test server only.
- `LdapClient.FindPrincipalsAsync` finds the users, computers and groups that a typed name may mean, for a window to select
  one, in a domain or, on a global catalog, in the forest. The accounts local to a computer are not in the directory: for
  them, use MS-SAMR.
- `LdapClient.ReadManagedPasswordAsync` reads the password of a group managed service account over an encrypted connection,
  and `ManagedAccount` logs in with it: see below.
- `ActiveDirectory` converts security identifiers, dates and passwords, and finds the Win32 error in a diagnostic message;
  `UserAccountControl` names the flags; `DistinguishedName` splits, escapes and compares names.

### Group managed service accounts

`ManagedAccount` gives the credential to anything that logs in. Here, to SQL Server with `Devolutions.IronSql`:

```csharp
// An account that may read the password, over TLS or with a bind that encrypts.
using var account = new ManagedAccount(
    "CN=app,CN=Managed Service Accounts,DC=example,DC=com", "app$", "EXAMPLE.COM",
    token => LdapClient.ConnectAsync(ldapOptions, token));
await using var client = await account.LogOnAsync(
    (credential, token) => Client.ConnectAsync(
        config with
        {
            Credentials = new SqlCredentials.Integrated(new SspiCredentials
            {
                Package = SspiPackage.Kerberos,
                UserName = $"{credential.UserName}@{credential.Domain}",
                Password = credential.Password,
                KdcUrl = "tcp://dc.example.com:88",
            }),
        },
        cancellationToken: token),
    exception => exception.GetBaseException() is SecurityContextException { Error: SecurityError.LogonDenied },
    cancellationToken);
```

- It keeps the password until Active Directory says to read it again, and clears it. When a login is refused, it tries the
  password before, then reads again. A string made from a credential, as here, stays in memory until .NET collects it.
- The password is random UTF-16, nearly never valid text: do not convert it to UTF-8 and back, which NTLM would notice.
- Tested with invented passwords, not with an account of Active Directory.

### Active Directory Web Services

`AdwsClient` (`Devolutions.IronLdap.Adws`) reads the same directory over port 9389, for a network that lets only that port
through. It takes the searches and the changes of LDAP, and gives its entries.

```csharp
await using var client = new AdwsClient(new AdwsClientOptions
{
    ServerName = "dc.example.com",
    Credentials = new LdapCredentials { Credential = credential },
});
var domain = await client.GetAsync("DC=example,DC=com", ["objectSid"], cancellationToken: cancellationToken);
await foreach (var page in client.SearchPagesAsync(request, cancellationToken: cancellationToken))
{
    // page.Objects: the class, the GUID and the entry of each one.
}
```

- Every session is signed and encrypted, with NTLM or Kerberos. The credentials are those of the LDAP client.
- `AddAsync`, `ModifyAsync`, `RenameAsync` and `DeleteAsync` change it, with the requests of LDAP. A value that cannot be text is
  sent as bytes; write the attribute as `name;binary` when its values are bytes that could be text. Changes were tried on the
  test server only. After an exception that is not of the server, a change may have been made: it is not sent again.
- Unlike LDAP, the server refuses the name of an attribute that its schema does not have.
- `GetGroupMembersAsync` (nested or not), `GetDirectGroupsAsync`, `GetAuthorizationGroupsAsync`, `TranslateNamesAsync`,
  `GetDomainAsync`, `GetForestAsync` and `GetDomainControllersAsync` give in one request what takes many searches in LDAP.
  `GetOptionalFeaturesAsync` is a search, which `LdapClient` has too.
- `SetPasswordAsync` and `ChangePasswordAsync` are for passwords. `TransferOperationMasterRoleForGoodAsync`,
  `SeizeOperationMasterRoleForGoodAsync` and `EnableOptionalFeatureForGoodAsync` cannot be taken back lightly.
- `AdwsProxy` (in `Devolutions.IronLdap.Proxy`) serves one connection of a client, with credentials of its own at the server.
  The `Policy` of the LDAP proxy applies; an action that it does not know is always refused.
- A refused operation throws `AdwsFaultException`, whose `Fault.DirectoryError` has the result of LDAP, and refused
  credentials `AdwsLogonException`.
- The binary XML is that of .NET (`XmlDictionaryReader`), with limits on the depth, the strings and the size.

## Test server

```csharp
var directory = new LdapDirectory()
    .PutNamingContext("DC=example,DC=com", new PartialAttribute("objectClass", "domain"))
    .Put(
        "CN=Alice,DC=example,DC=com",
        new("objectClass", "user"),
        new("sAMAccountName", "alice"),
        new("userPassword", password));
var server = new LdapServer(
    directory,
    new LdapServerOptions { SecurityContextFactory = SspiSecurityContextFactory.Instance }); // for NTLM, simple binds aside
await server.ListenAsync(listener, cancellationToken: cancellationToken);
```

It is for tests, not production: it keeps passwords, has no access control but "bind before you write", and no schema. It
has Active Directory's extensions: ranged values, DirSync, change notifications, deleted objects, batches, dynamic objects
and passwords through `unicodePwd`, and LDAP pings with `LdapServerOptions.Netlogon`. With `LdapServerOptions.KerberosKey`, the name and password of an account that has the
server's service principal name, it accepts the Kerberos tickets of a real domain, in SPNEGO or not, for users of the key's realm. `LdapServerOptions`
also has the limits, the certificate and the channel binding check;
`LdapServer.Access` reads or changes the directory while it runs; `ServeAsync` serves any stream.

## Proxy

```csharp
var proxy = new LdapProxy(new LdapProxyOptions
{
    Upstream = upstreamOptions,         // the server, and the credentials for it
    Certificate = certificate,          // for StartTLS and LDAPS clients
});
var policy = new Policy { ReadOnly = true };
await proxy.ListenAsync(
    listener,
    (client, token) => proxy.TerminateAsync(client, authenticator, policy, cancellationToken: token));
```

- `RelayAsync` passes the client's binds to the server, and shows each message to an `IMessageFilter`. A SASL security layer
  hides what follows the bind from it: with a filter that must hold, set `AllowSaslLayer` to false.
- `TerminateAsync` ends the client's binds and binds to the server itself: credential injection. The
  `LdapProxyAuthenticator` accepts or refuses the client (simple binds, certificates, and the `ClientAccounts` with
  NTLM or, given `LdapProxyOptions.KerberosKey`, Kerberos, which both need a `SecurityContextFactory`; for Kerberos, an
  account without a domain is of the key's realm only) and picks the credentials for
  the server by the client's identity. The filter sees every message.
- Both take any stream for the client, and one already open to the server. The proxy opens its own connection on the
  first request that needs one, and again when the server closed it.

## Command-line tool

`dotnet run --project ironldap/src/Devolutions.IronLdap.Cli -- --help` lists the commands: those of the
[Rust tool](../../ironldap/crates/ironldap-cli/README.md), with the same output. `--sspi` takes the same
`auto`, `sspi-rs` and `system`, but it binds as the current Windows user only with `--current-user`, and `-v` only logs the messages of the proxy. `--insecure` does not concern
the KDC proxy, whose certificate the system or `--kdc-ca` must trust.

## BER

`System.Formats.Asn1` does not fit LDAP, so `BerReader` and `BerWriter` port the Rust layer. In its BER mode it accepts
indefinite lengths and constructed strings, which RFC 4511 section 5.1 forbids; it refuses integers with redundant octets,
which Rust accepts; and it does not tell a message not fully received (`LdapFormatException.IsIncomplete`) from a malformed
one.

## Differences from Rust

- Message IDs, limits and counts are `int`: their range is `0..maxInt` on the wire. Encoding a negative one is an
  `ArgumentException`.
- Messages are records, but values are arrays: `==` compares them by reference. Compare encoded messages, or filters as
  strings.
- `LdapUrl.Filter` is the parsed filter, not its text.
- The servers and the proxy resume no TLS sessions: Windows would mix up those of two servers in one process, of which only
  one asks for client certificates.
- To reach *any* controller of a domain by the domain's name without TLS, set `LdapCredentials.ServicePrincipalName`, or use
  `DomainControllerLocator`.
- The test server has no list of accounts of its own: NTLM accepts the entries with a `sAMAccountName` and a
  `userPassword`, in any domain.

## Left out

- Signing without encryption, in either direction: the security layer is sealed or absent.
- Accepting Kerberos tickets with other keys than AES ones.
- The current user anywhere but on Windows.
- A choice of post-quantum key exchange: TLS is the platform's.
