# ironmsrpc-tsts

The sessions of a server, from the Terminal Services Terminal Server Runtime Interface Protocol ([MS-TSTS]) on top of
IronMSRPC, as `qwinsta` does: `RpcOpenEnum`, `RpcGetEnumResult` (level 1: session ID, state and WinStation name)
and `RpcCloseEnum` of `TermSrvEnumeration`, and `RpcGetSessionInformation` of `TermSrvSession` (the user, domain
and client of a session, and its connect, disconnect and logon times), `RpcGetSessionType`, and on a session
handle `RpcOpenSession`, `RpcGetState`, `RpcIsSessionDesktopLocked`, `RpcLogoff`, `RpcDisconnect`,
`RpcShowMessageBox` and `RpcCloseSession`.

Two more interfaces, each on its own named pipe and with its own client:

- `RCMPublic` on `TermSrv_API_service`, `RemoteConnectionClient`: `RpcGetClientData` (the name of the client's
  computer, which tells whose session it is before a log-off), `RpcGetLastInputTime` and `RpcGetRemoteAddress`.
- `IcaApi` on `Ctx_WinStation_API_service`, `WinStationClient`: `RpcWinStationGetAllProcesses_NT6`,
  `RpcWinStationTerminateProcess` and `RpcWinStationShutdownSystem`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `TerminalServicesClient` makes the calls on an `ironmsrpc-tokio` connection bound to the first two
interfaces, usually the `\PIPE\LSM_API_service` named pipe, with an authenticated binding (`sspi_binder`): Windows refuses
these calls on an unauthenticated one.

```rust,ignore
let binder = sspi_binder(BindConfig::new(vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]), &credentials, "host/server")?;
let ts = TerminalServicesClient::new(RpcClient::connect_pipe(&ipc, PIPE, binder).await?);
for s in ts.user_sessions().await? {
    println!("{} {} {:?}", s.session.session_id, s.session.name, s.information.user_name);
}
```

[MS-TSTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/
