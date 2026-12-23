# ironssh-async

A runtime-agnostic SSH client over `futures` I/O (`AsyncRead + AsyncWrite`): the same connection runs over a
Tokio socket (through a compatibility wrapper), any other runtime's stream, or a browser WebSocket to
[Devolutions Gateway]'s `/jet/fwd/tcp/{id}` route (see `ironssh-web`).

```rust,ignore
let (client, connection) = ironssh_async::connect(stream, config, &ironssh_async::NoNetwork).await?;
// tokio::spawn, wasm_bindgen_futures::spawn_local, or join with the work below. Or `run()`, without a timer.
spawn(connection.run_with_timer(tokio::time::sleep));
let output = client.exec("whoami").await?;
let sftp = client.sftp().await?;
let data = sftp.read_file("/etc/hostname").await?;
```

- `connect` runs the key exchange and authentication inline, then returns a `Client` (cloneable handles) and
  the `Connection`, which the caller drives. Nothing is spawned and no timer is kept: keepalives are sent with
  `Client::keepalive` from the caller's timer, and timeouts are the caller's. With the timer given to
  `Connection::run_with_timer`, a disconnect also waits, within limits, for a server whose window is full.
- Logins: password, private keys, `keyboard-interactive` and `gssapi-with-mic`. Kerberos's KDC exchanges go
  through an `AsyncNetworkClient` (a KDC proxy over HTTP; `fetch` in a browser); `NoNetwork` refuses them.
  Agent-held keys are not supported here. When the settings are for Windows' own SSPI (`KerberosSettings::backend`,
  `KerberosSettings::current_user`), which blocks and does not use that client, each step runs on a thread of its own.
- Channels: sessions (`exec`, `shell`, `pty-req`, `env`, `window-change`, `signal`, subsystems) and
  `direct-tcpip` / `direct-streamlocal@openssh.com`, with flow control both ways. Remote forwarding
  (`forward_remote`, `forward_remote_socket`) hands each connection the server accepts to a `RemoteListener`
  as a channel; local listening sockets and agent and X11 forwarding stay in `ironssh-tokio`.
- Host key rotation (`hostkeys-00@openssh.com`): `host_keys()` / `wait_host_keys()`.
- SFTP: `SftpClient` (stat, directories, rename, links, files), with whole-file reads and writes keeping 16
  requests in flight. Calls from clones run one after the other, since the client has no task of its own.

`ironssh-tokio` remains the full client for Tokio (agents, forwarding listeners, the proxy relay).

The tests run the client through an in-process stand-in for the gateway's `/jet/fwd/tcp` WebSocket route to
a test server.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway
