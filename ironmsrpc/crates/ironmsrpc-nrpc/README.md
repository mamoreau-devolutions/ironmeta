# ironmsrpc-nrpc

The Netlogon Remote Protocol ([MS-NRPC], interface `logon` v1.0) on top of IronMSRPC: `DsrGetDcNameEx2` (the DC
locator), `DsrGetSiteName` and `DsrEnumerateDomainTrusts`, which need no secure channel, and the secure channel of a
computer, over which a domain controller checks NTLM logins.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `NetlogonClient` makes the calls on an `ironmsrpc-tokio` connection, usually the `\PIPE\netlogon`
named pipe of a domain member or controller.

```rust,ignore
let netlogon = NetlogonClient::new(RpcClient::connect_pipe(&ipc, PIPE, Binder::new(BindConfig::new(vec![NETLOGON]))?).await?);
let dc = netlogon.get_dc_name(None, None, dc_flags::DIRECTORY_SERVICE_REQUIRED | dc_flags::RETURN_DNS_NAME).await?;
println!("{} at {} in {}", dc.name, dc.address, dc.dc_site_name);
```

[MS-NRPC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/

## Secure channel

A server that takes NTLM logins of domain users has a domain controller check them, with the account of its computer:

```rust,ignore
let account = ComputerAccount::new("CONTOSO", "WEB1", password_of_the_computer);
let channel = NetlogonClient::new(rpc_without_authentication).secure_channel("DC1", &account).await?;
let client = SecureNetlogonClient::connect(another_transport, channel).await?;
let logged_in = client.network_logon(&NetworkLogon { domain, user, challenge, nt_response, ..Default::default() }).await?;
logged_in.account.group_sids; // the type of `ironmsrpc_samr::SamClient::logon_identity`
```

Only the strong forms exist, on both sides: AES-128 and HMAC-SHA256, packet privacy, and responses of NTLMv2. DES, RC4 and
the session key of MD5 are not here, and challenges and credentials whose first bytes are all the same are refused. The key is
negotiated with `NetrServerAuthenticate3`; the newer `NetrServerAuthenticateKerberos` ([MS-NRPC] 3.5.4.4.3) is not implemented.

The feature `server` has a domain controller in memory, for tests. The secure channel has not been tried with Windows yet: the
tests use that server and the values of the specification.
