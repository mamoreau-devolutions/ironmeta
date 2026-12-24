# ironmsrpc-scmr

The Service Control Manager Remote Protocol ([MS-SCMR], interface `svcctl` v2.0) on top of IronMSRPC:
`ROpenSCManagerW`, `ROpenServiceW`, `RCloseServiceHandle`, `RQueryServiceStatus`, `RQueryServiceConfigW`,
`REnumServicesStatusW`, `RQueryServiceStatusEx` (with the process), `REnumDependentServicesW`,
`RGetServiceDisplayNameW`, `RGetServiceKeyNameW` and `RQueryServiceConfig2W` (the raw buffer of any level, and
the description and delayed automatic start parsed), `RQueryServiceObjectSecurity` (the self-relative security
descriptor, as bytes), and to change services `RCreateServiceW`, `RDeleteService`, `RStartServiceW`,
`RControlService`, `RChangeServiceConfigW`, `RChangeServiceConfig2W` (description and delayed automatic start)
and `RSetServiceObjectSecurity`.

What takes several calls: `restart_service` stops the services that depend on one, then it, and starts them again;
`stop_with_dependents` only stops, and `wait_for_state` waits. Each has one time limit for all that it does, and its
error says what it was waiting for. The first two open every service before they stop one, so that a missing right stops
nothing, and after a later failure they start again what ran, for up to 30 seconds more. They look at the
service again and again, from every 50 ms to every second.

`SVCCTL_READS` and `SVCCTL_ACTIONS` have the opnums that read and those that act, for the `Policy` of `ironmsrpc-proxy`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `ScmClient` makes the calls on an `ironmsrpc-tokio` connection, over TCP (the endpoint mapper gives
the port) or the `\PIPE\svcctl` named pipe.

```rust,ignore
let binder = ironmsrpc_tokio::sspi_binder(BindConfig::new(vec![SVCCTL]), &credentials, "host/server")?;
let scm = ScmClient::new(ironmsrpc_tokio::epm::connect_tcp_mapped("server", SVCCTL, binder).await?);
let manager = scm.open_sc_manager(access::SC_MANAGER_CONNECT | access::SC_MANAGER_ENUMERATE_SERVICE).await?;
for service in scm.enum_services(&manager, service_type::WIN32, service_state::ACTIVE).await? {
    println!("{} ({})", service.service_name, service.display_name);
}
scm.close(&manager).await?;
```

A new service, or a change of its configuration, can have an account and its `ServicePassword`. The password is only sent
with packet privacy, or over a named pipe that SMB encrypts: over TCP it is clear text inside the call. Over the named pipe
the protocol only encrypts it with the session key of SMB, with DES, and allows about 250 characters. Windows refuses RPC
authentication there, so connect with `EncryptionMode::Required`. Windows does not check the password, and it does not
give the account the right to log on as a service: `ironmsrpc-lsa` does (`SeServiceLogonRight`).

[MS-SCMR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/
