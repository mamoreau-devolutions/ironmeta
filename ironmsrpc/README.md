# ironmsrpc

A Rust implementation of MS-RPC: connection-oriented DCE/RPC ([C706]) with the Microsoft extensions
([MS-RPCE]), following the architecture of [IronRDP]: PDU encoding, NDR marshaling and the association
sequence are sans-I/O, and the I/O layer is a thin driver on top.

**Status: in progress.** Implemented: byte cursors (`ironmsrpc-core`), NDR20 and NDR64 marshaling (`ironmsrpc-ndr`), the
connection-oriented PDUs (`ironmsrpc-pdu`) and the association state machine (`ironmsrpc-connector`: bind and alter
context, NDR64 preference, bind time feature negotiation, NTLM, Kerberos and SPNEGO through sspi-rs, packet integrity
and privacy with header signing and verification trailers, fragmentation and reassembly, and an endpoint mapper client)
and DCOM (`ironmsrpc-dcom`: object references, activation through `IRemoteSCMActivator`, and `IActivation` for servers
older than COM 5.6, OXID resolution, `IRemUnknown`), and the Tokio driver (`ironmsrpc-tokio`: TCP with the endpoint
mapper, SMB named pipes through ironsmb, RPC over HTTP v2 through an RPC proxy or straight to the server's `ncacn_http`
endpoint, and a DCOM client with background pinging). The interface crates, read-only except for service management, the
registry, scheduled tasks, accounts, account rights, shares, event logs and DNS zones, are `svcctl`
(`ironmsrpc-scmr`), `samr` (`ironmsrpc-samr`), `lsarpc` (`ironmsrpc-lsa`), `srvsvc` (`ironmsrpc-srvs`), `wkssvc` (`ironmsrpc-wkst`), `winreg`
(`ironmsrpc-rrp`), Netlogon (`ironmsrpc-nrpc`), `eventlog` (`ironmsrpc-even`, and `ironmsrpc-even6` for the newer
protocol), the task scheduler (`ironmsrpc-tsch`), `drsuapi` without replication (`ironmsrpc-drsr`), `dssetup`
(`ironmsrpc-dssp`), terminal session enumeration (`ironmsrpc-tsts`), printers (`ironmsrpc-rprn`), remote shutdown
(`ironmsrpc-rsp`) and DNS server management (`ironmsrpc-dnsp`). `ironmsrpc-gkdi` has the messages of the group key
service for servers and proxies.

## Planned scope

- PDUs: bind, bind ack and nak, alter context, request, response, fault, auth3, shutdown; fragmentation
- Marshaling: NDR20 and NDR64, with the interface definitions written on top
- Authentication: NTLM, Kerberos and Negotiate through [sspi-rs], packet integrity and privacy; the KDC directly
  (`tcp://`, `udp://`) or through a KDC proxy (`https://.../KdcProxy`, [MS-KKDCP]). On Windows, the caller can choose
  Windows' own SSPI instead, for an account or for the current user (`Credentials::with_backend`,
  `Credentials::current_user`): over TCP, RPC over HTTP, DCOM and the SMB session of named pipes
- DCOM ([MS-DCOM]): ORPC headers, object references, activation, OXID resolution, `IRemUnknown`, pinging
- Transports: `ncacn_ip_tcp` with the endpoint mapper, `ncacn_np` over SMB named pipes (with [ironsmb]),
  `ncacn_http` ([MS-RPCH])
- A test server for self-tests, and integration tests against Samba
- Sign-in as the current Windows user, without a password, on Windows

## Testing

```sh
cargo test -p ironmsrpc-core -p ironmsrpc-ndr -p ironmsrpc-pdu -p ironmsrpc-connector -p ironmsrpc-dcom -p ironmsrpc-tokio -p ironmsrpc-scmr -p ironmsrpc-samr -p ironmsrpc-lsa -p ironmsrpc-srvs -p ironmsrpc-wkst -p ironmsrpc-rrp -p ironmsrpc-nrpc -p ironmsrpc-even -p ironmsrpc-even6 -p ironmsrpc-tsch -p ironmsrpc-drsr -p ironmsrpc-dssp -p ironmsrpc-tsts -p ironmsrpc-rprn -p ironmsrpc-rsp -p ironmsrpc-dnsp -p ironmsrpc-dhcpm -p ironmsrpc-dfsnm -p ironmsrpc-fasp -p ironmsrpc-gkdi -p ironmsrpc-iisa -p ironmsrpc-identities
```

The tests check round trips and known byte layouts: the examples of [MS-RPCE] section 4 (`RPC_UNICODE_STRING`,
the NDR64 trailing gap), an srvsvc `NetrShareEnum` call in NDR20 and NDR64, endpoint mapper bind and bind_ack
PDUs captured from Windows, authenticated PDUs and bind time feature negotiation. The connector is tested
against a mock security provider: context selection, three-leg (auth3) and four-leg (alter_context)
authentication, one alter_context per additional interface, fragmentation, reassembly, sealing, tampering and
downgrade detection, `ept_map` stubs. The DCOM tests cover the `OBJREF` formats, `DUALSTRINGARRAY`, type
serialization, the activation properties BLOB in both directions and the stubs of the object exporter and
`IRemUnknown`.

The live tests of `ironmsrpc-connector` (`tests/live.rs`) run an endpoint mapper lookup against a Windows domain
controller, without authentication and with NTLM, Kerberos and SPNEGO at each authentication level. Those of
`ironmsrpc-dcom` call `ServerAlive2`, activate the WMI service (`WbemLevel1Login`), resolve its OXID, and call
`RemQueryInterface` and `RemRelease` on its exporter, with NTLM (any Windows host where the user is an administrator).
Those of `ironmsrpc-tokio` map an endpoint over TCP and over the `epmapper` named pipe, and run concurrent calls on one
sealed connection, RPC over HTTP v2 and v1 to the endpoint mapper's port 593 (sealed, past the flow control window), RPC
over HTTP v2 through an IIS RPC proxy (`IRONMSRPC_TEST_RPC_PROXY`: plain HTTP, NTLM, SPNEGO or Kerberos to the proxy,
then a sealed bind to the server, recycling IN channels of 128 KiB; with `IRONMSRPC_TEST_RPC_PROXY_HTTPS`, a port, over
HTTPS with channel binding, which IIS with Extended Protection set to Require accepts while it refuses an unbound
client), and the DCOM client: activation (also through `IActivation`), concurrent `QueryInterface`, pings (`ComplexPing`
then `SimplePing`) and release. On Windows, `system_sspi_live.rs` does the same logins with Windows' own SSPI, as the account
and as a current user who has it for the network. Those of `ironmsrpc-scmr` create, change, query and delete a demand-start service that
never runs, and read its DACL and write it back, and enumerate the services and query `RpcSs` over the `svcctl` named
pipe, and over TCP when `IRONMSRPC_TEST_SCMR_TCP=1` (Windows Firewall blocks svcctl's dynamic port unless the "Remote
Service Management (RPC)" rule is enabled), and restart and stop a service that they create over the program of the RPC
locator; those that create a service need `IRONMSRPC_TEST_CREATE_SERVICES=1`, and those of `ironmsrpc-samr` and
`ironmsrpc-lsa` that create an account `IRONMSRPC_TEST_CREATE_ACCOUNTS=1`. Those of `ironmsrpc-samr` list the domains, read the password and lockout policies, list the users, groups and
aliases of the account domain, look names and RIDs up, and read the administrator's information and groups and the
members of its group and of `Administrators`, find accounts by SID and by a part of their names, and create, change and
delete a disabled account `irt<pid>`, an alias it joins and leaves, and on a domain controller a global group it joins
and leaves, over the `samr` named pipe, and those of `ironmsrpc-lsa` grant rights to a SID of no real domain and revoke
them, create its account object, set its logon rights, read its privileges and delete it, translate a privilege name to
its LUID and back, query the domain policy and translate names to SIDs and back and read who holds a privilege over the
`lsarpc` named pipe, and those of `ironmsrpc-srvs` add shares, change their remark, permissions and limit of users and
delete them, list the shares, read the server's information and clock, and find their own SMB session, open pipe and
tree connection over the `srvsvc` named pipe. The other interface crates test the same way over their named pipe, or
over TCP for `ironmsrpc-drsr`: `ironmsrpc-wkst` reads the workstation information, the logged-on users, the transports,
the domain joined and the computer's DNS name, `ironmsrpc-rrp` walks and reads registry keys, reads the security
descriptor of `HKLM\SOFTWARE` (retrying while RemoteRegistry starts on demand) and writes, reads back and deletes a
volatile key, renames a value and deletes a tree of keys, `ironmsrpc-nrpc` locates a domain controller and lists the
site and domain trusts, `ironmsrpc-even` reads the System event log backwards and by seeking and writes an event to the
Application log and finds it, and clears the log that `IRONMSRPC_TEST_EVENT_LOG` names, `ironmsrpc-even6` reads the
newest events of every channel with their messages (when the firewall lets it) and exports and clears the log of the
same variable, `ironmsrpc-tsch` lists task folders and tasks, reads the definition of each, creates and deletes a
folder, and registers, disables, enables, runs and deletes a task that runs `cmd /c exit 3` as Local System,
`ironmsrpc-drsr` cracks names both ways and lists the domain controllers (on a domain controller only), `ironmsrpc-dssp`
reads the machine role, `ironmsrpc-tsts` lists the terminal sessions and their users and opens each to read its state, and checks the errors of a
wrong password, of a pipe, an interface and a port that are not there, and clients that leave during a large answer,
`ironmsrpc-rprn` lists the printers, drivers and ports, opens each printer and starts, finds, pauses, resumes and aborts
a document on those that accept one, and `ironmsrpc-dnsp` reads the zones, their records and the trust points of a DNS
server, over TCP, and with its own variable makes a zone, changes records in it and deletes it. They pass without doing
anything unless configured:

| Variable | Value |
| --- | --- |
| `IRONMSRPC_TEST_SERVER` | a domain controller's host name or address |
| `IRONMSRPC_TEST_USER`, `IRONMSRPC_TEST_PASSWORD` | domain credentials: `DOMAIN\user` for NTLM, `user@REALM` for Kerberos |
| `IRONMSRPC_TEST_SESSION_CLIENT` | the client computer name of one RDP session that was opened for the tests: `ironmsrpc-tsts` shows messages in it, disconnects it and logs it off |
| `IRONMSRPC_TEST_EVENT_LOG` | a log that the tests of `ironmsrpc-even` and `ironmsrpc-even6` clear, such as one made for them: its events are lost |
| `IRONMSRPC_TEST_IIS_SERVER` | a server with IIS, whose configuration `ironmsrpc-iisa` reads; with `IRONMSRPC_TEST_IIS_CHANGES` at `1`, it also changes it in the memory of the server, without a commit; with `IRONMSRPC_TEST_IIS_POOL`, a free name that starts with `ironwmi-test-`, it creates, changes, runs and removes an application pool of that name |
| `IRONMSRPC_TEST_DNS_CHANGES` | `1` lets the tests of `ironmsrpc-dnsp` make a zone `ironmsrpc-<random>.test` in a file on the server, and delete it |
| `IRONMSRPC_TEST_GATEWAY` | `ws://127.0.0.1:7171`: a Devolutions Gateway with `disable_token_validation`, which the DCOM test of `ironmsrpc-async` goes through with JMUX, and those of `ironmsrpc-tsts`, `ironmsrpc-samr` and `ironmsrpc-lsa` with a WebSocket for each connection (the C# live tests all do) |
| `IRONMSRPC_TEST_GATEWAY_INJECTION` | `1`: only the gateway gets the account, and the clients of those three crates one that is made up |
| `IRONMSRPC_TEST_KDC`, `IRONMSRPC_TEST_SPN` | `tcp://dc:88` and `host/dc.example.com`: enable the Kerberos and SPNEGO tests (the KDC proxy test of ironmsrpc-tokio defaults them to the server) |
| `IRONMSRPC_TEST_KDC_PROXY`, `IRONMSRPC_TEST_KDC_PROXY_CA` | a KDC proxy URL (`https://dc.example.com/KdcProxy`) and a file with the root of its certificate: a Kerberos bind through it, trusting only that root |
| `IRONMSRPC_TEST_SERVICE_SPN`, `IRONMSRPC_TEST_SERVICE_ACCOUNT`, `IRONMSRPC_TEST_SERVICE_PASSWORD` | an SPN registered on a domain account (`account@REALM`, AES256 allowed) and its password: the test server, and the proxy in front of Windows, accept Kerberos for it (with the KDC proxy variables) |

## Known limitations

- Little-endian data representation only (which every Windows and Samba peer uses).
- NDR: full pointers are encoded without aliasing. Pipes stream across fragments in both clients
  (`RpcClient::start_call`, `AsyncRpcClient::start_call`), in the test server (`Service::call_streaming`, over
  TCP, RPC over HTTP and the sans-I/O `PipeServer`) and through the re-originating proxy. A streaming call reads
  its response only after sending its whole request, as DCE servers read `[in]` pipes before writing `[out]`
  ones: a service that writes early can stall a client whose request outgrows the buffers on the way.
- No connectionless (`ncadg_*`) PDUs: only Windows Server 2003 and earlier serve them ([MS-RPCE] 2.2.3).
- The test server removes a verification trailer from the stub, but not the 0 to 3 bytes of alignment padding
  before it (only unmarshaling would tell them from the stub data, and NDR ignores them).
- One security context per association (no security context multiplexing), and alter_context PDUs that add
  interfaces carry no authentication; client side only.
- DCOM: the test server's `dcom::DcomServer` reclaims unpinged objects only when a DCOM call comes in (or on
  `collect_unpinged`), not on a timer of its own. The DCOM client connects to the host it was given,
  on the port of the exporter's TCP binding (the bindings name the server by its own names). Like a Windows client
  it keeps one object resolver connection for activations and `ResolveOxid2` (the tokio client's pinger has its
  own; the async client pings on it too) and one connection per exporter (OXID) while one of its objects lives,
  adding presentation contexts with alter_context.
- TLS key exchange is post-quantum when the server allows it: `TlsProxyConnector` and the KDC proxy client offer
  TLS 1.3 with `X25519MLKEM768` first, then classical groups. A caller that brings its own TLS (a `ProxyConnector`,
  or streams for `HttpTransport::through_proxy` or ironmsrpc-async) gets what its stack offers: use one that offers
  `X25519MLKEM768`, as rustls 0.23.48 or later with aws-lc-rs does by default. Over plain TCP and named pipes, RPC
  makes no key exchange of its own.
- RPC over HTTP ([MS-RPCH]): channels are recycled only through a proxy reached with
  `HttpTransport::connect_proxy` (a virtual connection opened on two given streams, or direct to the server,
  ends when its IN channel's content length is used up or its OUT channel is recycled). `TlsProxyConnector`
  opens TLS connections (rustls, feature `kdc-proxy`); any `ProxyConnector` may, giving the proxy's
  certificate, to which the HTTP authentication of each channel is then bound (`tls-server-end-point`, for
  Extended Protection). `HttpTransport::through_proxy` takes streams without a certificate, hence unbound, and
  ironmsrpc-async (browsers do not expose the certificate) does not bind either. Flow control holds both ways: senders stay within the
  peer's receive window, and a sender left without an acknowledgment for 30 s (a peer that never sends one)
  goes on anyway, with a warning (not in ironmsrpc-async, which has no timer).
  OUT channel recycling is tested against the in-process proxy only: IIS recycles after 1 GiB of responses. The proxy path is
  tested against the in-process RPC proxy (`http::RpcProxyChannels`) and live against IIS. HTTP authentication
  to the proxy: Basic, NTLM, SPNEGO and Kerberos (`http::ProxyAuth`). The in-process proxy checks channel
  binding after `ChannelBinding` (none, when the client sends one, required); "required" knows whether an NTLM
  client sent one, but not a Kerberos one, which sspi-rs does not tell: a Kerberos client bound to another
  channel is refused, one with no binding is let in.

## Crates

| Crate | Purpose |
| --- | --- |
| `ironmsrpc-core` | byte cursors, encode and decode traits, UUIDs, errors |
| `ironmsrpc-ndr` | NDR20 and NDR64 marshaling |
| `ironmsrpc-pdu` | connection-oriented DCE/RPC PDUs |
| `ironmsrpc-connector` | sans-I/O bind, authentication, packet protection, fragmentation; endpoint mapper |
| `ironmsrpc-dcom` | [MS-DCOM]: object references, activation, OXID resolution, `IRemUnknown` |
| `ironmsrpc-tokio` | Tokio driver: TCP, named pipe and HTTP transports, endpoint mapper, DCOM client with pinging, KDC proxy ([MS-KKDCP]) |
| `ironmsrpc-server` | an RPC server for tests: binds, NTLM and SPNEGO acceptance, packet protection, fragmentation, endpoint mapper, dispatch to services |
| `ironmsrpc-proxy` | proxy building blocks: a sans-I/O relay with a filter (allow, deny, rewrite), its Tokio driver, terminate and re-originate with injected credentials |
| `ironmsrpc-async` | runtime-agnostic client over `futures` I/O (any executor, browser WebSockets), endpoint mapper, RPC over HTTP (direct or through an RPC proxy), JMUX client for Devolutions Gateway |
| `ironmsrpc-web` | WebAssembly bindings for browsers: binds over a gateway WebSocket or JMUX channel, Kerberos through a KDC proxy with `fetch` |
| `ironmsrpc-scmr` | [MS-SCMR] `svcctl`: enumerate and query services, create, configure (with their account), start, control and delete them, restart them with those that depend on them, read and write their security |
| `ironmsrpc-samr` | [MS-SAMR] `samr`: domains and their policies, users, groups and aliases, lookups, memberships both ways; the groups of a login with a local account; find accounts by a part of their names or by SID; create, change and delete users, groups and aliases, set passwords, change members |
| `ironmsrpc-lsa` | [MS-LSAT]/[MS-LSAD] `lsarpc`: domain information, name and SID translation, accounts and trusts, privileges; grant and revoke account rights, account objects |
| `ironmsrpc-srvs` | [MS-SRVS] `srvsvc`: shares (also added, with their permissions and limit of users, and deleted), server information, time of day, sessions, connections, open files, closing them |
| `ironmsrpc-wkst` | [MS-WKST] `wkssvc`, read-only: workstation information, logged-on users, transports, join status, computer names |
| `ironmsrpc-rrp` | [MS-RRP] `winreg`: open keys, query key information and values, enumerate subkeys and values, create, flush and delete keys, also with their subkeys, set, rename and delete values, key security, version |
| `ironmsrpc-nrpc` | [MS-NRPC] Netlogon: locate a DC, the site, the domain trusts; the secure channel of a computer (AES only), and network logons over it |
| `ironmsrpc-even` | [MS-EVEN] `eventlog`: open a classic event log, count and read its records, write events, clear it |
| `ironmsrpc-even6` | [MS-EVEN6] `IEventService`: query and subscribe to the event logs since Windows Vista, their events as XML, channels, publishers and rendered messages, clear and export logs |
| `ironmsrpc-tsch` | [MS-TSCH] `ITaskSchedulerService`: folders, tasks, task XML, last run, state, planned runs; `all_tasks` in one call; register, enable, run and delete tasks, create folders; a typed task definition |
| `ironmsrpc-identities` | Where a machine uses an account: the services and the scheduled tasks that run as it, in every spelling of its name, and its new password for them, with a dry run; other sources can be added |
| `ironmsrpc-drsr` | [MS-DRSR] `drsuapi` without reading the directory through it: DsBind, name cracking, domain controller information, the state of the replication, replicate now |
| `ironmsrpc-dssp` | [MS-DSSP] `dssetup`: the domain role of a machine and its domain's names and GUID |
| `ironmsrpc-tsts` | all of [MS-TSTS]: the sessions of a server, their states, users and clients, notifications, log-off, disconnection and messages, listeners, shadowing, processes and shutdown; `server_sessions` reads the sessions with their clients and processes in one call |
| `ironmsrpc-rprn` | [MS-RPRN] `winspool`: enumerate printers, drivers and ports, open a printer, read its configuration, pause, resume and purge it, list, start, pause, resume, restart and delete jobs |
| `ironmsrpc-rsp` | [MS-RSP] remote shutdown: shut a computer down, restart it, abort it, over TCP or a named pipe |
| `ironmsrpc-dnsp` | [MS-DNSP] `DnsServer`: zones (list, create, delete, pause, reload), their records page by page, typed by record type, add, replace and delete records, settings of zones and the server, trust points and anchors |
| `ironmsrpc-dhcpm` | [MS-DHCPM] `dhcpsrv` and `dhcpsrv2`: scopes with their ranges, exclusions, reservations and superscopes, leases page by page, options, filters, policies, the settings and statistics of the server, IPv4 and IPv6; failover relationships read only |
| `ironmsrpc-dfsnm` | [MS-DFSNM] `netdfs`: DFS namespaces, their folders and targets, with state, time to live, priority, properties and security descriptor |
| `ironmsrpc-fasp` | [MS-FASP] Windows firewall: whether it is on, the settings of its profiles, its rules with all their conditions in the structure of each version (list, add, change, enable, delete), networks, adapters and other firewalls; no IPsec rules |
| `ironmsrpc-iisa` | [MC-IISA] over DCOM: the application pools, sites and virtual directories of IIS, the accounts that they use and their passwords, start, stop and recycle, any configuration section; a test server |
| `ironmsrpc-icpr` | [MS-ICPR] and [MS-WCCE]: certificates from a Windows CA over RPC or DCOM, waiting requests, requests on behalf of someone, the properties and templates of the CA; the CAs and templates of a domain from entries of its directory; a test CA |
| `ironmsrpc-csra` | [MS-CSRA] over DCOM: the administration of a Windows CA: its requests and certificates page by page, approve, deny, revoke, publish CRLs, the list of its templates, its permissions read only; no archived keys, no backup |
| `ironmsrpc-gkdi` | [MS-GKDI] `ISDKey`: the messages of `GetKey`, for servers and proxies (the client is in [sspi-rs]) |
| `ironmsrpc` | meta crate |

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
[MS-RPCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpch/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[ironsmb]: ../ironsmb
[MS-SCMR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/
[MS-SAMR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/
[MS-LSAT]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsat/
[MS-LSAD]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsad/
[MS-SRVS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/
[MS-WKST]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wkst/
[MS-RRP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/
[MS-NRPC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/
[MS-EVEN]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even/
[MS-EVEN6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/
[MS-TSCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/
[MS-DRSR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/
[MS-RSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rsp/
[MS-DSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dssp/
[MS-TSTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/
[MS-DNSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dnsp/
[MS-DFSNM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsnm/
[MS-DHCPM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dhcpm/
[MS-FASP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fasp/
[MC-IISA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-iisa/
[MS-CSRA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/
[MS-ICPR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-icpr/
[MS-WCCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/
[MS-GKDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gkdi/
[MS-RPRN]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rprn/
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
