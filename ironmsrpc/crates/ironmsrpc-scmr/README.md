# ironmsrpc-scmr

The Service Control Manager Remote Protocol ([MS-SCMR], interface `svcctl` v2.0) on top of IronMSRPC:
`ROpenSCManagerW`, `ROpenServiceW`, `RCloseServiceHandle`, `RQueryServiceStatus`, `RQueryServiceConfigW`,
`REnumServicesStatusW`, `RQueryServiceStatusEx` (with the process), `REnumDependentServicesW`,
`RGetServiceDisplayNameW`, `RGetServiceKeyNameW` and `RQueryServiceConfig2W` (the raw buffer of any level, and
the description and delayed automatic start parsed), `RQueryServiceObjectSecurity` (the self-relative security
descriptor, as bytes), and to change services `RCreateServiceW`, `RDeleteService`, `RStartServiceW`,
`RControlService`, `RChangeServiceConfigW`, `RChangeServiceConfig2W` (description and delayed automatic start)
and `RSetServiceObjectSecurity`.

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

[MS-SCMR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/
