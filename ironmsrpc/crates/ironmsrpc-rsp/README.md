# ironmsrpc-rsp

The Remote Shutdown Protocol ([MS-RSP]) on top of IronMSRPC: shut a computer down, restart it, or abort a shutdown that
waits. Windows serves it three times: `WindowsShutdown` (`WsdrInitiateShutdown`, `WsdrAbortShutdown`) over TCP, since
Windows Vista; `InitShutdown` (`BaseInitiateShutdownEx`, `BaseAbortShutdown`) on the named pipe `\PIPE\InitShutdown`; and
`winreg` (`BaseInitiateSystemShutdownEx`, `BaseAbortSystemShutdown`), which only Windows XP, Windows Server 2003 and what
came before answer.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by default),
`ShutdownClient` makes the calls on an `ironmsrpc-tokio` connection bound to any of the three. The caller needs the right
to shut the computer down from the network.

```rust,ignore
let binder = sspi_binder(BindConfig::new(vec![WINDOWS_SHUTDOWN]), &credentials, "host/server")?;
let client = ShutdownClient::connect_tcp("server", binder).await?;
client
    .initiate(&ShutdownOptions { message: Some("Back in a minute"), delay: 60, restart: true, ..Default::default() })
    .await?;
client.abort().await?;
```

The firewall of Windows blocks `WindowsShutdown`, unless its rules "Remote Shutdown" are enabled; the named pipe only
needs SMB. Windows registers the TCP endpoint under an object UUID (`WINDOWS_SHUTDOWN_OBJECT`), without which the
endpoint mapper does not find it; [MS-RSP] does not mention it.

The protocol has no way to document an unexpected shutdown, which `shutdown /e` does on Windows: that is not a call of
[MS-RSP].

[MS-RSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rsp/
