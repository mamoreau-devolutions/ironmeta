# ironmsrpc for .NET

The C# implementation of [ironmsrpc](../../ironmsrpc/README.md): MS-RPC over TCP and HTTP, DCOM and the interfaces of
Windows services. It follows the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironmsrpc/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronMsrpc.Ndr` | `ironmsrpc-ndr` | done: NDR 2.0 and NDR64, pipes, streaming |
| `Devolutions.IronMsrpc.Pdu` | `ironmsrpc-core`, `ironmsrpc-pdu` | done: every connection-oriented PDU, verification trailers, RTS |
| `Devolutions.IronMsrpc.Connector` | `ironmsrpc-connector` | done: bind, NTLM, Kerberos and SPNEGO, packet protection, calls, endpoint mapper |
| `Devolutions.IronMsrpc` | `ironmsrpc-async`, `ironmsrpc-tokio` | done: concurrent and streaming calls over TCP or any `Stream`, endpoint resolution, RPC over HTTP (v1, and v2 straight to a server or through an RPC proxy) |
| `Devolutions.IronMsrpc.NamedPipes` | `ironmsrpc-async`, `ironmsrpc-tokio` (feature `smb`) | done: calls over the named pipes of [ironsmb](../ironsmb/README.md) |
| `Devolutions.IronMsrpc.Dcom` | `ironmsrpc-dcom`, `ironmsrpc-tokio` (`dcom`) | done: object references, activation, ORPC, `IRemUnknown`, `IObjectExporter`, the client and its pings, the server's side of the messages |
| `Devolutions.IronMsrpc.Iis`, `.Iis.Server`, `.Iis.Tests` | `ironmsrpc-iisa` | done: IIS administration over DCOM: application pools, sites, virtual directories, the accounts that they use and their passwords, start, stop and recycle, any configuration section; a test server |
| `Devolutions.IronMsrpc.Certificates`, `.Certificates.Server`, `.Certificates.Tests` | `ironmsrpc-icpr`, `ironmsrpc-csra` | done: certificates from a Windows CA over RPC or DCOM, waiting requests, requests on behalf of someone, the properties and templates of the CA; the CAs and templates of a domain from entries of its directory; the administration of a CA (`CaAdministrationClient`): its database, approve, deny, revoke, CRLs, its templates, and its permissions read only, without archived keys and backups; a test CA. Its live tests read the CA `IRONMSRPC_TEST_CA_SERVER`; with `IRONMSRPC_TEST_CA_TEMPLATE`, they have it issue two certificates, and revoke them |
| `Devolutions.IronMsrpc.Interfaces` | the interface crates | done, a namespace for each: `TerminalServices` (`ironmsrpc-tsts`: all of MS-TSTS, that is sessions, their enumeration and notifications, connections, listeners, virtual IP addresses, shadowing and the legacy `IcaApi` with its typed information classes), `Accounts` (`ironmsrpc-samr`), `RemoteShutdown` (`ironmsrpc-rsp`), `TaskScheduler` (`ironmsrpc-tsch`), `Identities` (`ironmsrpc-identities`: where a machine uses an account, and its new password there), `Services` (`ironmsrpc-scmr`), `Registry` (`ironmsrpc-rrp`), `Shares` (`ironmsrpc-srvs`), `EventLog` (`ironmsrpc-even`), `WindowsEvents` (`ironmsrpc-even6`), `Printing` (`ironmsrpc-rprn`), `SecurityPolicy` (`ironmsrpc-lsa`), `Workstation` (`ironmsrpc-wkst`), `DirectoryReplication` (`ironmsrpc-drsr`), `DirectoryRoles` (`ironmsrpc-dssp`), `Netlogon` (`ironmsrpc-nrpc`: domain controllers and trusts, and with `SecureNetlogonClient` the secure channel of a computer, only with AES, over which a domain controller checks NTLMv2 logins; not tried with Windows yet), `GroupKeys` (`ironmsrpc-gkdi`: the messages of MS-GKDI, for servers and proxies), `DnsServer` (`ironmsrpc-dnsp`), `DhcpServer` (`ironmsrpc-dhcpm`), `Firewall` (`ironmsrpc-fasp`). For the rules of a proxy, an `InterfaceOperations` has the operations that read and those that act: `Operations` of `ServiceControl`, `RemoteRegistry`, `ServerService`, `EventLogService`, `WindowsEventService`, `PrintSystem`, `GroupKeyDistribution`, `DnsServerManagement`, `DhcpServerManagement` and `FirewallManagement`, and `TerminalServicesOperations` |
| `Devolutions.IronMsrpc.Server` | `ironmsrpc-server`, the server side of `ironmsrpc-tokio` | done: services over TCP, RPC over HTTP, an RPC proxy, named pipes or any `Stream`, authentication, streaming calls, the endpoint mapper, DCOM |
| `Devolutions.IronMsrpc.Proxy` | `ironmsrpc-proxy` | done: a filtering relay, credential injection, a policy of interfaces, operations and DCOM classes |
| `Devolutions.IronMsrpc.Tests` | the tests of every crate | follows |


```sh
dotnet test ironmsrpc/Devolutions.IronMsrpc.slnx --artifacts-path ../target/dotnet/ironmsrpc
```

Live tests run when the environment variables of the Rust ones are set: `IRONMSRPC_TEST_SERVER` (a domain controller),
`IRONMSRPC_TEST_USER`, `IRONMSRPC_TEST_PASSWORD` and, for Kerberos, `IRONMSRPC_TEST_KDC`. With `IRONMSRPC_TEST_SSPI=system`,
the account logs in through the SSPI of Windows. Those of `Services` also need
`IRONMSRPC_TEST_SCMR_TCP`, and a server whose firewall lets the service manager in over TCP; two that create a
service also need `IRONMSRPC_TEST_CREATE_SERVICES=1`. The one of `TerminalServices` that
disconnects and logs off a session needs `IRONMSRPC_TEST_SESSION_CLIENT`: the name of the client computer of a Remote Desktop
session that was opened for it. Those that clear an event log need `IRONMSRPC_TEST_EVENT_LOG`: the name of the log to clear.
The one of `DnsServer` that makes a zone of its own, changes it and deletes it needs `IRONMSRPC_TEST_DNS_CHANGES=1`.
Those of `Firewall` need a server that lets its firewall be managed over the network, and ran against Windows Server 2025; with
`IRONMSRPC_TEST_FIREWALL_WRITE=1`, one also adds a disabled rule, changes it and deletes it.
Those of `Iis` need `IRONMSRPC_TEST_IIS_SERVER`, a server with IIS, instead of `IRONMSRPC_TEST_SERVER`; with
`IRONMSRPC_TEST_IIS_CHANGES=1`, one also changes its configuration in the memory of the server, without a commit; with
`IRONMSRPC_TEST_IIS_POOL`, a free name that starts with `ironwmi-test-`, one creates, changes, runs and removes an application pool.

With `IRONMSRPC_TEST_GATEWAY`, such as `ws://127.0.0.1:7171`, they all go through that Devolutions Gateway, whose configuration
must have `disable_token_validation`. With `IRONMSRPC_TEST_GATEWAY_INJECTION=1` too, only the gateway gets the account: the
client has one that is made up for each connection. `FailureLiveTests` also check then that no error names the account.

The tests of the server with the Rust client run when `IRONMSRPC_TEST_RUST_CLIENT` has the path of its program, which
`cargo build -p ironmsrpc-tokio --example echo` builds as `target/debug/examples/echo`. The one of `ServerSessions` does with
`IRONMSRPC_TEST_RUST_SESSIONS`, for `cargo build -p ironmsrpc-tsts --example sessions`.

## Planned scope

The same as [in Rust](../../ironmsrpc/README.md#planned-scope): what is missing there is missing here, but for the sign-in as
the current Windows user, which C# has.

## Calling a server

```csharp
var options = new RpcConnectionOptions { Credential = new NetworkCredential(user, password, domain) };
await using var rpc = await RpcConnection.ConnectAsync("server.example.com", syntax, options, cancellationToken);
var count = await rpc.CallAsync(
    syntax, opnum: 3, e => e.WriteValue(NdrType.U32, 42u), d => d.ReadValue(NdrType.U32));
```

One connection serves any number of calls at once. `RpcConnectionOptions.Connector` opens the connections, to go through a
tunnel or Devolutions Gateway, which may give the credential and the KDC of each connection. It is asked for one to the endpoint
mapper first, on port 135, then for one to the port of the interface, which is only known then. The endpoint mapper is asked
without an account, unless the connection has one. `TargetName` is the SPN when the
host connected to is not the name of the server. `UseCurrentUser` authenticates as the current user, without a password: on Linux
and macOS the one of the Kerberos ticket that `kinit` got. On Windows it is the user of the thread that starts to connect, or that makes a DCOM client, also for the connections opened later;
`WithCapturedUser` keeps the user of a thread for connections made on another one.

`RpcConnectionOptions.Backend`, and `HttpProxyOptions.Backend` for an RPC proxy, choose the security library at run time: the
portable one or that of the system: Windows' also takes an account with its password. It holds for TCP, RPC over HTTP, DCOM and the
SMB session of named pipes. By default the system does the current user and the portable library does the accounts. What the
library cannot do, such as the URL of a KDC, not of a KDC proxy, with that of Windows, is an error.

Two things to know about Devolutions Gateway:

- Its KDC proxy compares the realm of a request with that of the token, so give the account as `user@realm.example.com`. The
  first request for a `DOMAIN\user` names the short domain, which is refused.
- Where it has the account and the client does not, it authenticates RPC over TCP, the SMB session of a named pipe and RPC
  inside the pipe. It does not do RPC over HTTP.

Some services answer on a named pipe only. `PipeConnection` opens the SMB session, or uses one that is open:

```csharp
await using var rpc = await PipeConnection.ConnectAsync("server.example.com", "winreg", RemoteRegistry.Interface, options);
var registry = new RegistryClient(rpc);
```

## DCOM

```csharp
await using var dcom = new DcomClient("server.example.com", options);
await using var login = await dcom.ActivateAsync(clsid, iid, cancellationToken);
var hresult = await login.CallAsync(opnum: 3, e => e.WriteValue(NdrType.U32, 1u), d => d.ReadValue(NdrType.U32));
```

`QueryInterfaceAsync` and `UnmarshalAsync` give other interfaces and objects. Disposing a `ComObject` releases it.

### IIS

`IisAdmin` of `Devolutions.IronMsrpc.Iis` finds the accounts that a web server uses, and gives them a new password:

```csharp
await using var iis = await IisAdmin.OpenAsync(dcom, cancellationToken);
var uses = (await iis.GetIdentitiesAsync(cancellationToken)).Where(used => used.UserName == account).ToList();
foreach (var used in uses)
{
    await iis.SetPasswordAsync(used.Place, password, cancellationToken);
}

await iis.CommitAsync(cancellationToken);
foreach (var pool in uses.Select(used => used.Place).OfType<IdentityPlace.Pool>())
{
    await iis.RecyclePoolAsync(pool.Name, cancellationToken);
}
```

Changes wait at the server until `CommitAsync`; starting, stopping and recycling happen at once. `IisAdmin.Manager` reads and
changes any section. A server gives passwords in clear to its administrators: `AppHostValue.Content` has the text, and
`ToString` does not show it.

## Describing an interface

Where Rust has the `ndr_struct!` and `ndr_union!` macros, a C# type has a static `Ndr` field that lists its members, with
the building blocks of `NdrType`. There is no reflection and no generated code, and one description serves both transfer
syntaxes and both directions:

```csharp
using static Devolutions.IronMsrpc.Ndr.NdrType;

public sealed class ShareInfo1
{
    public string? NetName { get; set; }
    public uint Type { get; set; }
    public string? Remark { get; set; }

    public static readonly NdrType<ShareInfo1> Ndr = Struct<ShareInfo1>()
        .Field(Unique(WideString), s => s.NetName, (s, v) => s.NetName = v)
        .Field(U32, s => s.Type, (s, v) => s.Type = v)
        .Field(Unique(WideString), s => s.Remark, (s, v) => s.Remark = v);
}
```

| IDL | `NdrType` |
| --- | --- |
| `[unique] T*`, `[ptr] T*`, embedded `[ref] T*` | `Unique`, `Full`, `Ref` (`UniqueValue` and `FullValue` for value types) |
| `[size_is(n)] T x[]`, `T x[N]` | `Conformant`, `Fixed` (`ConformantBytes`, `FixedBytes` for bytes) |
| `[size_is(m), length_is(n)] T x[]`, `[length_is(n)] T x[N]` | `ConformantVarying`, `Varying` |
| `[string] wchar_t*`, `[string] char*`, `RPC_UNICODE_STRING` | `WideString`, `AnsiString`, `UnicodeString` |
| `enum`, `[v1_enum] enum` | `Enum16`, `U32` |
| `[switch_is(...)] union` | `Union`, over an abstract record with a derived record for each arm |
| `[range(a, b)] T`, `pipe T` | `Ranged`, `Pipe` |
| a type that contains a pointer to itself | `Recursive` |

A static field is initialized in the order of the source: describe a type after those it uses within one class, and use
`Recursive` for cycles.

An operation is described once, with its parameters in both directions, for the client, the server and the proxy:

```csharp
public static readonly RpcOperation<ContextHandle, (int State, uint Status)> GetState =
    new(SessionInterface, 7, "RpcGetState", Parameters(ContextHandle.Ndr), Parameters(I32, U32));

var (state, status) = await rpc.CallAsync(GetState, session, cancellationToken);
```

`Parameters` takes up to eight types and gives a tuple; `ParametersOf<T>().With(...)` gives a class, for longer lists.

## Serving an interface

`RpcServer` serves these same operations, for tests and for the proxy:

```csharp
var service = new RpcService(SessionInterface)
    .Serve(GetState, (call, session) => (State: 4, Status: 0u));
var server = new RpcServer([service], new RpcServerOptions
{
    Accounts = [new NetworkCredential(user, password, domain)],
    SecurityContextFactory = SspiSecurityContextFactory.Instance,
});
await server.ListenAsync(listener, cancellationToken);
```

A service throws `RpcException.Fault` to fail a call. `OpenPipe` gives the server end of a named pipe, for an SMB server to
join to its own.

`DcomServer` adds classes and their objects: give its `CreateServices` to an `RpcServer`, and its endpoint to `SetEndpoint`.

## Standing between a client and a server

`RpcProxy` takes any two transports. The relay leaves the authentication to the client and the server, and sees what their
level lets it see:

```csharp
var policy = new RpcPolicy().AllowOperations(SessionInterface, 5, 7).RequireAuthLevel(AuthLevel.PacketPrivacy);
await RpcProxy.RelayAsync(client, server, new Relay(policy.CreateFilter(log)), cancellationToken);
```

The terminating proxy authenticates the client itself, then calls the server with credentials that the client never sees:

```csharp
await RpcProxy.TerminateAsync(
    client,
    (identity, interfaces, token) => ConnectAsync(CredentialFor(identity), interfaces, token),
    new RpcServerOptions
    {
        Accounts = proxyAccounts,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        MinimumAuthLevel = AuthLevel.PacketPrivacy,
    },
    policy.CreateFilter(log),
    cancellationToken);
```

A client has 45 seconds to log in (`LoginTimeout` of `RpcServerOptions` and `Relay`), and the server behind a terminating
proxy 30 seconds to bind (`OutboundTimeout`). Idle clients and long calls have no limit.

Derive from `RpcFilter` for other decisions, such as rewriting a request.

## Differences from Rust

- Decoding fails with `WireFormatException`, and with its subclass `NdrIncompleteException` when stub data ends early.
- A value that does not fit its IDL type (a string too long for an `RPC_UNICODE_STRING`, a value outside its `[range]`)
  fails to encode with an `ArgumentException`: it is the caller's mistake.
- The security provider is `ISecurityContext`, shared by every project, so the connector has no KDC client of its own.
- After a fault whose signature is wrong, Rust goes on; here the security context is of no more use, and the next protected
  message ends the connection.
- There is one client, where Rust has one for Tokio and one for any runtime. It authenticates with SPNEGO by default, and
  the Rust one with NTLM.
- Disposing a `ComObject` releases its references on the server; dropping one in Rust only stops its pings.
- `DcomClient` takes the same `RpcConnectionOptions` as any connection. An unauthenticated client is one without a
  credential.
- `HttpTransport` opens its connections itself, through an `IStreamConnector`, and always recycles its channels through a
  proxy; Rust can also take two open streams, and then does not recycle. Basic authentication needs an `https` URL.
- A stream with TLS that a caller passes in should be a `TlsStream` of `Devolutions.IronMeta.Core`. A mere `SslStream` cannot end
  its writing safely while it reads, so it is never told to: its peer does not learn that nothing more comes, and the end of
  the connection may take 5 seconds.
- `HttpProxyChannels` takes accounts and an `ISecurityContextFactory` where Rust has `HttpAuthenticator` and
  `HttpAcceptor`.
- `Accounts` returns a result for every name or RID looked up, however many. `SetUserPasswordAsync` needs a named pipe, whose SMB session
  gives the key, and a Windows server with its updates of July 2021: the older encryption is RC4, which .NET does not have.
- `Accounts` checks a login with a local account and gives the SIDs of all its groups (`GetLogonIdentityAsync`). The user logs in
  to a connection of its own; another account, an administrator, reads the groups. Null for the guest, an anonymous connection
  and an account of a domain, whose groups on this computer `GetLocalGroupsAsync` gives.
- `Accounts` changes the password of a user who knows the old one (`ChangePasswordAsync`), also one that has expired. The user does
  not log in for it: the connection is another account's, or an anonymous one to a domain controller. Servers without the call
  with AES are refused, unless `allowOlderServers` is true: the call with RC4 is then sent, over an encrypted connection only.
  A refusal is a `PasswordChangeException`. For an account of a domain, the Kerberos password change is the better way when a
  KDC is in reach.
- `Accounts` finds the accounts of a computer by a part of their names (`FindAccountsAsync`), in its own domain and in `Builtin`,
  without the accounts of computers. A SID, or a name of another domain, needs an `LsaClient` on a connection of its own. What
  the server refuses is in the `Failures` of the result. It reads every name: a domain with many accounts is for LDAP.
- `GroupKeys` has no client: `Devolutions.Sspi` has one, which also derives the keys. Its answers hold secret keys, so a proxy
  should let `GetKey` through only for clients that decrypt with it.
- `DnsServer` reads records page by page (`DnsClient.GetRecordPagesAsync`), and ends at the first error, where Rust can go on
  with the next node. The zones and trust points are read with opnum 7, which also has operations that act, so a proxy that
  only lets clients read looks at the name in the stub, in an `RpcFilter` of its own: `ComplexOperationName` and
  `IsReadingComplexOperation` of `DnsServerManagement`. A relay sees no name when the client seals its calls. Windows reports
  success when the record to delete is not there, and keeps the file of a zone that is deleted.
- `DhcpServer` has two interfaces on one connection: `options with { Bind = new BindConfig(DhcpServerManagement.Interface2) }`
  adds the second one. The values are the structures themselves, one class for the IPv4 and the IPv6 variant where the members
  are the same, and the enumerations give elements, not pages. The calls that give the shared secret of a failover relationship
  are in neither list of `Operations2` but in `SecretOperations`, and `DhcpClient` does not pass the secret on. It was not tried
  with a Windows server yet.
- `Printing` lists printers, drivers, ports and jobs, with their details, and pauses, resumes or empties a printer
  (`ControlAsync`) and pauses, resumes, restarts or deletes a job (`ControlJobAsync`). It adds and removes no printer, driver or
  port. A proxy counts the change notifications among what acts: they have the server connect to where the client says.
- A service of `RpcServer` is asynchronous, and a named pipe takes the same path as the other connections. A streaming service
  learns that its client left on every transport; in Rust, on named pipes only.
- The server and the proxies take Kerberos, alone or in SPNEGO, given a `KerberosKey`. The client must also be one of the
  `Accounts`, realm included, as in Rust. An account without a domain is of the service's own realm only, and
  `NetBiosDomainName` is the short name that accounts may have instead.
- `Services` sends the password of a service's account over a connection with `PacketPrivacy`, or over a named pipe that SMB
  encrypts, only, as Rust does. Over a named pipe the protocol itself has DES, and Windows refuses RPC authentication: use
  `EncryptionMode.Required`.
- `Firewall` has the calls on an open store in a `FirewallStore`, which disposing closes. What the server says about a rule is a
  `FirewallRuleException`; a refused setting is an `RpcException`, as elsewhere.
- `TaskScheduler` has a model of the XML of tasks, which keeps what it does not know. The last run of a task is in the local time
  of the server.
- `Registry` keeps every character of a string, where Rust stops at the first null, and at least doubles the room for a value
  each time that the server asks for more. `Shares` also closes open files and sessions.
- `Registry` deletes a key with its subkeys (`DeleteTreeAsync`): the error of a key that the server refuses to delete has its
  path. The protocol cannot delete a symbolic link: one is never followed or changed, and fails the call with a
  `NotSupportedException`. The keys deleted before stay deleted. `RenameValueAsync` writes a copy before it deletes anything.
- `Services` restarts a service with those that depend on it (`RestartServiceAsync`, `StopServiceAsync`), within one time
  limit whose `TimeoutException` tells what was waited for. After a failure, those that ran are started again.
- `EventLog` and `WindowsEvents` clear a log, after a backup to a file of the server if one is asked for. `EventLog` takes an
  ordinary path, and makes the NT object path that the protocol wants of it.
- `EventLog` ignores the offset of data that has no length, as MS-EVEN asks, and refuses records out of order. `EventLog` and
  `Printing` stop asking when a server wants a larger buffer each time.
- `WindowsEvents` gives the events of a channel as an `IAsyncEnumerable` of `WindowsEvent`, which has the fields of an event
  and its XML. Windows' firewall blocks the service until the rules "Remote Event Log Management" are enabled: its live tests
  are skipped then.
- `SecurityPolicy` looks up any number of names or SIDs, with a result for each, as `Accounts` does. Windows serves it on its
  named pipe only, and `Workstation` too, which refuses RPC authentication: bind it with `AuthLevel.None`.
- `TerminalServices` asks to shadow a session (`SessionEnvironmentClient.RequestShadowAsync`) and reads the invitation for the RDP
  client: addresses, authentication string and the hash of the server's key, which `SessionKeyHash.Matches` checks. A refusal is
  a `ShadowRefusedException` with its reason. What the RDP client has to do with the invitation is in the
  [README of `ironmsrpc-tsts`](../../ironmsrpc/crates/ironmsrpc-tsts/README.md#shadowing-a-session). It was not tried with a
  real session.
- `DfsNamespaces` (`ironmsrpc-dfsnm`) reads the DFS namespaces of a server or a domain, their folders and targets, with state,
  time to live, priority, properties and security descriptor, and changes them, also the namespaces themselves:
  `DfsNamespaceClient`. Bind to its named pipe without RPC authentication, which Windows Server refuses there, and require the
  encryption of SMB. The changes have only been tried with the test server.
- `DirectoryReplication` reads the state of the replication of a domain controller: its partners with the result of the last
  attempt, failures, the queue, how far it is up to date with the others, and when and where an attribute of an object or a
  member of a group changed last. `ReplicateAsync` makes it replicate from a partner now; it changes what the server has, so it
  is not in `ReadOnlyOpnums`. Sites, site links and subnets are objects of the configuration naming context: read them over LDAP.
- `DirectoryReplication` checks that it got a result for each name, and refuses the counts that MS-DRSR does not allow.
- `RpcProxy.TerminateAsync` stands for the three `reoriginate` functions: it always connects at the first call, and its
  clients use NDR 2.0 only. It runs on `RpcServer`, passes the answer of an operation on before the end of its request, and
  asks the filter about the client before it holds a request. A request too large to hold fails, and the connection goes on.
- A `PipeServer` can serve a proxy, where Rust has `PduFramer`.
