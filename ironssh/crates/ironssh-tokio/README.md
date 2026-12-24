# ironssh-tokio

The Tokio client of IronSSH, on top of `ironssh-connector`. A background task owns the TCP stream and the
connector; `Client` and `Channel` are handles that talk to it.

- `Client::connect` (or `connect_stream` over any `AsyncRead + AsyncWrite`) runs the key exchange and
  authenticates (`publickey`, `password`, `keyboard-interactive`, and Kerberos `gssapi-with-mic` when
  `Config::kerberos` is set and the method is listed; its KDC exchanges run on a blocking thread). The KDC may be a KDC proxy (MS-KKDCP, `http://` or
  `https://host/KdcProxy`): the POSTs are made on the runtime, over TLS with rustls and aws-lc-rs trusting
  the system's roots plus `KerberosSettings::kdc_proxy_ca_certificate` (or that CA alone,
  `kdc_proxy_exclude_system_roots`), within 15 s and 1 MiB per exchange. On Windows, `KerberosSettings::backend` can choose its own
  SSPI instead of sspi-rs, and `KerberosSettings::current_user` logs in as the current user (see `ironssh-connector`); so can the
  login of the proxy to the server. The examples have `--kerberos`, `--current-user`, `--kdc URL`, `--delegate` and
  `--sspi auto|sspi-rs|system`.
- `Client::connect_with` and `connect_stream_with` take `ConnectOptions`: async callbacks that decide on the host key
  (`on_host_key`, with `HostKeyPolicy::Ask`), give the password (`on_password`, again when it was refused) and answer the prompts of
  `keyboard-interactive` (`on_prompts`), an agent, and the time that connecting and logging in may take (`timeout`, 30 s by
  default, for every way to connect). The time stands still while the application or the agent is asked. To record an accepted
  key: `KnownHosts::remember`.
- `Algorithms::known` gives every algorithm, with those of a default connection marked. `ConnectOptions::address_order` tries IPv4 or
  IPv6 first, and `tcp_keepalive` turns on the keepalive of TCP. `HostKey::to_public_file` writes public keys as OpenSSH, RFC 4716
  or PEM. `Channel::request_pty_with` takes terminal modes, and `Channel::send_break` sends a break.
- `Agent`, a client of an SSH agent (`Agent::connect_default`: `SSH_AUTH_SOCK`, or on Windows the OpenSSH
  agent's `\\.\pipe\openssh-ssh-agent`; `Agent::connect_pageant` on Windows: PuTTY's agent, by its pipe or its window;
  any stream with `Agent::new`). `Agent::from_signer` does the same for keys that sign in this process: `Pkcs11Keys`, a
  smart card or another token through the PKCS#11 library of its maker (RSA and ECDSA), `WindowsKeys`, the certificates of the
  user's store, where Windows puts those of a smart card, or an own `Signer`. The server gets the plain public key, not the
  certificate. `Client::connect_with_agent` tries
  the keys it holds for `publickey`, after the configured ones; a key the agent refuses to use is skipped,
  and a signature with another algorithm than asked (SHA-1 `ssh-rsa` from an agent ignoring the RSA flags)
  counts as a refusal.
- `Client::exec` runs a command and collects standard output, standard error and the exit status.
- `Client::open_session` gives a `Channel`: channel requests (`exec`, or any `ChannelRequestKind` such as a
  pseudo-terminal, shell or subsystem), `write` with flow control, `eof`, `close`, and the events in order
  from `next_event`. Any number of channels share one connection, and `Client` clones freely.
- Session helpers on `Channel`: `request_pty`, `shell`, `subsystem`, `env`, `window_change` and `signal`.
- `Channel::into_stream` gives a `ChannelStream`: `AsyncRead` over standard output, `AsyncWrite` to
  standard input, shutdown sends EOF.
- Flow control both ways: the server may send at most the 2 MiB channel window beyond what the application
  has read, and writes wait while more than 256 KiB is queued for lack of the server's window.
- Agent forwarding: `Channel::request_agent_forwarding` on a session and `Client::forward_agent(connect)`,
  which joins each `auth-agent@openssh.com` channel the server opens to a new agent connection (such as
  `Agent::connect_default`). Windows OpenSSH's sshd refuses the request.
- Jump hosts: `Client::connect_via(host, port, config)` connects to another SSH server through this one,
  over a `direct-tcpip` channel (OpenSSH's `ProxyJump`), with its own key exchange, host key check and
  authentication.
- Proxies on the way to the server: `OutboundProxy` (SOCKS 4, 4a and 5, HTTP `CONNECT`, Telnet, with and without a login) and
  `ProxyCommand` (a program of this machine) give a stream for `Client::connect_stream`; `connect_over` makes chains. The
  proxy resolves the name of the server unless `resolves_locally` is set, and a refusal is a `TokioError::Proxy` with its
  answer. HTTP proxies get a `Basic` login only.
- Local port forwarding: `Client::forward_local(listener, host, port)` forwards each accepted connection
  through its own `direct-tcpip` channel; `Client::open_direct_tcpip` opens one channel directly.
- Remote port forwarding: `Client::forward_remote(address, port)` gives a `RemoteListener` whose `accept`
  yields a channel per connection to the server's port; `forward_remote_to` joins them to a local service.
- `Client::rekey` and `Client::disconnect`. The connection closes when the last handle goes away.

The `exec` example runs one command, with the server and credentials taken from environment variables.

- SFTP: `Client::sftp` (or `SftpClient::start` on a channel) gives a cloneable `SftpClient`: `stat`,
  `lstat`, `setstat`, `realpath`, `read_dir`, `mkdir`, `rmdir`, `remove`, `rename`, `readlink`, `symlink`,
  `read_file` / `write_file` with pipelined requests, and `open` for an `SftpFile` (ranged `read` / `write`,
  `stat`, `close`). OpenSSH's extensions, used only when the server announces them (`has_extension`;
  otherwise `OP_UNSUPPORTED` without a round trip): `posix_rename`, `hardlink`, `lsetstat`, `statvfs`,
  `limits`, `expand_path`, `home_directory`, `copy_data` (server-side copy between open files), and
  `SftpFile::fsync` / `statvfs`. `SftpClient::start_on` runs over any async byte stream; the `sftp_mock` test uses it
  with an in-memory server that returns short reads, pages directory listings and answers out of order.

## Tests without a server

`tests/server.rs` runs the client against the connector's in-process `ServerConnector` over
`tokio::io::duplex` (harness in `tests/common`): exec output and exit codes, a refused password,
`publickey`, 8 MiB down through a `ChannelStream` and 3 MiB echoed back with a rekey every MiB, 16
concurrent channels, keepalives, and local port forwarding from a real TCP listener to an echo target
(an unknown target refused with `CONNECT_FAILED`), and remote port forwarding (`forward_remote` with a
server-chosen port, `forward_remote_to` a local TCP server). `sftp_mock`'s `over_an_ssh_channel` runs `Client::sftp` through the test
server's `subsystem` support to the in-memory SFTP server. `tests/agent.rs` also logs in through a mock agent against it, and forwards the mock agent to it (the
lab's Windows OpenSSH refuses agent forwarding, so this is where its success path runs). The
live tests cover the same ground against a real server.

## Proxy building blocks

`proxy::relay` runs one proxied connection: the client logs in to the proxy (a `ServerConnector` in
delegate mode) and the proxy logs in to the real server with the connection and credentials its
`ProxyFilter::authenticate` returns (credential injection). Channel opens of any type in both directions,
channel requests with their replies, global requests (`tcpip-forward`) with the forwarded channels that
follow, data, EOF, close, `exit-status` and `exit-signal` are carried across; the filter can refuse opens
and requests, and sees every byte each way (`ProxyFilter::data`, with the server's standard error told apart) and how
commands end (`channel_exit`). `proxy::AsciicastRecorder` turns what the filter sees of a session channel
into an asciicast v2 recording (terminal size and type from `pty-req`, resizes, output; input only when
asked, as it holds passwords typed at prompts). On a channel running the `sftp`
subsystem, each SFTP request goes to `ProxyFilter::sftp_request` (a refused one is answered
`SSH_FX_PERMISSION_DENIED` by the proxy and never reaches the server) and each response to `sftp_response`;
a client SFTP stream that does not parse closes the channel. `sftp_mock`'s `through_the_proxy` checks it. Data
is credited to each side only as the other side takes it, so a slow reader holds the writer back. Agent forwarding is relayed: the server's
`auth-agent@openssh.com` channels go back to the client through the session that asked. The upstream login may use
passwords, private keys, an SSH agent's keys (`Upstream::agent`) or Kerberos (`Config::kerberos`, KDC
proxies included); when it fails, the client's attempt is refused as an ordinary authentication failure
and `ProxyFilter::upstream_login_failed` hears why. The client may log in to the proxy with a password, a public key or
`keyboard-interactive` (the answers to the proxy's `ServerConfig::keyboard_interactive` prompts), among
the methods the proxy offers (`ServerConfig::auth_methods`: others are refused before the filter). `tests/proxy.rs`: client -> proxy -> test
server (injection, publickey to the proxy, refusals, 6 MiB down and 3 MiB echoed, local and remote
forwarding) and, live, to the lab's OpenSSH (exec and SFTP).

`examples/proxy.rs` is a runnable proxy built from these pieces: password login to the proxy, injected
credentials upstream, every channel and request logged, `exec` commands refused by substring, and session
channels recorded as asciicast files.

A client that does not log in within `ServerConfig::login_grace_time` is disconnected, and so is one with more than 1024
requests that the server does not answer. `ServerConfig::login_slots` limits the clients that are not logged in yet: give
the configuration of each connection a clone of the same one, as the example does. `ServerConfig::max_channels` and
`max_forwards` hold for the client, whatever the server allows.

## OpenSSH configuration files

`load_ssh_config(path)` reads a client configuration file and parses it with the connector's
`SshConfig::parse_with_includes`, loading `Include` files from disk: `~` expanded (`expand_home`), relative
paths taken from `~/.ssh`, `*` and `?` in the file name matched in sorted order, unreadable files skipped.
It blocks; `SshConfig::resolve` and `HostConfig::apply` then give the `Config` for a host. The `exec`
example uses it for `IRONSSH_CONFIG`.

## Keepalives

With `Config::keepalive_interval` set, the driver sends a `keepalive@openssh.com` request whenever nothing
has arrived from the server for that long, and closes the connection after `keepalive_count_max` (3)
unanswered ones in a row, like OpenSSH's `ServerAliveInterval` / `ServerAliveCountMax`. Off by default.
