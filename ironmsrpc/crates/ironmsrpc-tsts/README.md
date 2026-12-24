# ironmsrpc-tsts

The Terminal Services Terminal Server Runtime Interface Protocol ([MS-TSTS]) on top of IronMSRPC: the sessions of a
server with their users, clients and times, what happens to them, and what an administrator does with them, as
`qwinsta`, `rwinsta`, `msg` and `mstsc /shadow` do.

Every method has a request and a response type (`GetUserNameRequest`, `GetUserNameResponse`, ...) in the transfer
syntaxes NDR20 and NDR64, which both sides can write and read: a client, a server, or a proxy that filters. They do no I/O
(traits `Message`, `Request` and `Response`). With the `tokio` feature, on by default, the clients make the calls on an
`ironmsrpc-tokio` connection, with an authenticated binding (`sspi_binder`): Windows refuses these calls on an
unauthenticated one.

| Interface | Pipe | Client | Methods |
| --- | --- | --- | --- |
| `TermSrvSession` | `LSM_API_service` | `TerminalServicesClient` | all: open and close, connect, disconnect, log off, user and terminal names, state, desktop lock, message box, times, counters, information (and Ex), number of users, type, activity ID |
| `TermSrvEnumeration` | `LSM_API_service` | `TerminalServicesClient` | all: open and close, filters by state, caller, type and another enumeration, results at levels 1 to 3, session IDs, all sessions (and Ex) |
| `TermSrvNotification` | `LSM_API_service` | `TerminalServicesClient` | all: wait for a state, register, wait for events, unregister |
| `RCMPublic` | `TermSrv_API_service` | `RemoteConnectionClient` | all: client, configuration, protocol status, last input, remote address, listeners, certificates, session data |
| `RCMListener` | `TermSrv_API_service` | `RemoteConnectionClient` | all: open and close, stop, start, is listening |
| `IcaApi` | `Ctx_WinStation_API_service` | `WinStationClient` | all that the specification describes: enumerate, names, information, messages, connect, disconnect, reset, shutdown, events, remote control, processes and their SIDs, counters, settings, and the obsolete ones |
| `TSVIPPublic` | `TSVIP_Service` | `VirtualIpClient` | all: the IP address of a session |
| `SessEnvPublicRpc` | `SessEnvPublicRpc` | `SessionEnvironmentClient` | all: an invitation to see or control a session |

`RpcWinStationQueryInformation` and `RpcWinStationSetInformation` carry C structures in a buffer. Those that the
specification lays out implement `Information`: `client.query::<WinStationInformation>(session_id)`. For the others,
`query_information` and `set_information` take the bytes.

```rust,ignore
let binder = sspi_binder(BindConfig::new(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]), &credentials, "host/server")?;
let ts = TerminalServicesClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await?);
for s in ts.user_sessions().await? {
    println!("{} {} {:?}", s.session.session_id, s.session.name, s.information.user_name);
}
```

## All the sessions in one call

`server_sessions` reads the sessions of a server with their times, users, clients, addresses and processes, and the names
of the owners of the processes, from the four interfaces that each know a part. It takes a closure that connects to a pipe.
A caller who is not an administrator sees less: what the server refuses is in `failures`, and the rest is read.

```rust,ignore
let connect = async |pipe: &'static str, interfaces: Vec<SyntaxId>| {
    let binder = sspi_binder(BindConfig::new(interfaces), &credentials, "host/server")?;
    RpcClient::connect_pipe(&ipc, pipe, binder).await
};
let ServerSessions { sessions, failures } = server_sessions(connect, Processes::Read).await?;
```

The example `sessions` prints them, and the listeners: `cargo run -p ironmsrpc-tsts --example sessions -- server`, with
`IRONMSRPC_USER` and `IRONMSRPC_PASSWORD`.

## Waiting

The server answers `wait_for_session_state`, `wait_notification`, `wait_system_event` and
`SessionEnvironmentClient::shadow` and `request_shadow` late. They are ordinary calls:

- Put `tokio::time::timeout` around them. A future that is dropped leaves the connection usable, and its answer is
  discarded when it comes.
- The client sends other calls meanwhile, but a server may answer the calls of a connection one after the other. Give
  a wait a connection of its own.
- The server still has a wait that the client gave up. End it with `unregister_notification`, with
  `wait_system_event` for `system_event::NONE`, or by closing the connection.

## Shadowing a session

`SessionEnvironmentClient::request_shadow` asks to view a session, or to control it too, with or without asking its user:

```rust,ignore
let request = client.request_shadow(session_id, ShadowControl::View, ShadowPermission::RequestPermission);
match timeout(Duration::from_secs(60), request).await? {
    Ok(invitation) => connect_rdp(&invitation).await?,
    Err(ShadowError::Refused(refusal)) => println!("{refusal}"),
    Err(error) => return Err(error.into()),
}
```

A `ShadowRefusal` is there for each answer of the specification: the user declined, the policy of the server wants the user to
be asked, allows viewing only or nothing, or somebody else controls the session already. The call asks once: to ask for less
after a refusal is up to the caller.

The `Invitation` is what the RDP client connects with. It is not the usual port and logon, so an RDP client such as IronRDP has
to do this ([MS-RA] 2.2.7.2, 3.1.5 and 3.5.5):

1. Try the `listeners()` and keep the first that connects. The server chose them: connect only to where the user may go anyway.
2. Fill the Client Info PDU: `authentication()` in `WorkingDir`, `*` in `AlternateShell` and in `Password`, and any name in
   `UserName`. The authentication string takes the place of a logon.
3. When the server chooses RDP encryption (a nonzero `encryptionMethod` in `TS_UD_SC_SEC1`), hash the `PublicKeyBlob` of its
   certificate with the algorithm of `key_hash()`, compare the digest, and disconnect if it is another one.
4. Take part in the `remdesk` channel, whose handshake proves that the client has the whole invitation (`text()`), and in
   `encomsp` ([MS-RDPEMC]), where the client asks for control.

IronRDP has both channels in `ironrdp-assistance`, which also reads the same text; it keeps the key hashes as text, and step 3
is left to the program that uses it. None of these steps was tried with a real session here.

An invitation lets whoever has it into the session: `Debug` leaves out its secret parts, so do not log `text()` either.

## Reading and acting

For each interface, a list has the opnums that read and another those that act (`TERMSRV_SESSION_READS`,
`TERMSRV_SESSION_ACTIONS`, ...). The `Policy` of `ironmsrpc-proxy` refuses what it does not allow, so this lets a client
look at the sessions and no more:

```rust,ignore
Policy::new()
    .allow_operations(TERMSRV_SESSION, TERMSRV_SESSION_READS.iter().copied())
    .allow_operations(TERMSRV_ENUMERATION, TERMSRV_ENUMERATION_READS.iter().copied())
```

## Windows and the specification

What Windows Server 2025 does, as seen by an administrator:

- A method with an HRESULT may succeed with another value than 0: only a negative one is a failure.
- `connect_session(session, target, ..)` and `WinStationClient::connect(session, target, ..)` both bring the client of
  the target to the session, which becomes active.
- The listeners are in no enumeration of `TermSrvEnumeration`, and the session type of its levels 2 and 3 is empty.
- `query` of `WinStationClient` gives `None` for the transport driver, and many information classes fail with 0x80070001.
- `ping`, `shadow`, `shadow_stop`, `lan_adapter_name`, `read_registry`, `update_settings` and `reinitialize_security` of
  `WinStationClient` are gone: the error says that the server does not support them. For remote control there is
  `SessionEnvironmentClient::shadow`. `machine_policy`, `enumerate_processes` and `session_ids` fail too.
- `query_session_data` answers for the driver configuration and the device ID only.
- A disconnected session has no client name, and `last_input_time` fails for it with 0x800708CA (not connected).
- `remote_address` gives the port 0, and faults with 0x1C000006 for a session without a remote client.
- `TSVIPPublic` is there only with IP virtualization.

## Live tests

`tests/live.rs` needs `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`, and reads only. With
`IRONMSRPC_TEST_SESSION_CLIENT`, the client computer name of one RDP session that was opened for it, it also shows
message boxes in that session, disconnects it and logs it off.

## Not covered

- The layout of `WINSTATIONINFORMATIONEX`, of the process buffers of Windows NT 4.0, and of the data that a protocol
  driver returns: the specification has none, so they are bytes.
- The opnums that the specification marks as not used on the wire.

[MS-RA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ra/
[MS-RDPEMC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpemc/
[MS-TSTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/
