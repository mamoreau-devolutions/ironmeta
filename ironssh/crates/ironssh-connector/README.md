# ironssh-connector

The SSH client sequence, and that of a server for tests and proxies, without I/O:

- Version exchange, algorithm negotiation ([RFC 4253] section 7.1), the post-quantum
  hybrids (`mlkem768x25519-sha256` first, `sntrup761x25519-sha512` after the ML-KEM ones), then `curve25519-sha256`, `ecdh-sha2-nistp*` and `diffie-hellman-group14/16/18` key exchanges with host key checking by SHA-256 fingerprint or against an OpenSSH
  `known_hosts` file (`KnownHosts`: wildcard and negated patterns, `[host]:port`, hashed names,
  `@revoked`, and `@cert-authority` for host certificates, checked for host type, principal and validity;
  the host key types it lists are offered first, and the certificate algorithms when a CA covers the host), `NEWKEYS` and the switch to the packet ciphers of
  `ironssh-crypto`.
- Compression ([RFC 4253] section 6.2): `zlib@openssh.com` (from the login on) and `zlib` (from the first
  `NEWKEYS`), negotiated per direction, both sides, with flate2's pure-Rust miniz_oxide backend. One zlib
  stream per direction and per set of keys, a sync flush per packet, and a payload that expands past 256 KiB
  refused. `none` comes first by default; `Algorithms::prefer_compression` (or `Compression yes` in an
  OpenSSH config) asks for `zlib@openssh.com`. Plain `zlib` is not offered unless listed. Checked against
  OpenSSH for Windows 9.5 and OpenSSH 10.6's client.
- Strict key exchange (`kex-strict-c-v00@openssh.com`), `ext-info-c` and the server's `server-sig-algs`
  ([RFC 8308]), rekeying started by either side.
- OpenSSH client configuration files (`SshConfig`, `ssh_config(5)`): `Host` sections with wildcards and
  negation (case-sensitive), quoting and escapes as OpenSSH's, first value wins, `%h` / `%n` / `%p` / `%r` tokens; `SshConfig::resolve(host)` gives a
  `HostConfig` (host name, port, user, identity and certificate files, `ProxyJump`, known hosts files,
  keepalives, algorithm lists, ...), and `HostConfig::apply` sets what maps onto `Config` (algorithm lists
  with the `+` / `-` / `^` modifiers, `PreferredAuthentications`, `GSSAPIAuthentication`, keepalives,
  `RekeyLimit`, `Compression`). `Include` is followed through a callback that loads the files (`parse_with_includes`, read in place as
  OpenSSH does, 16 levels deep at most); `Match` takes `all`, `host` (against
  the `HostName` set so far, as OpenSSH's does), `originalhost`, `user` and `localuser` (case-sensitive,
  against the users of a `MatchContext` given to `resolve_with`: the remote user is the caller's, else `User`
  so far, else the local one), `tagged` (against the caller's tag, else `Tag` so far), `final`
  (which brings about a second pass, matching `Host` against the host name, and holds only in it) and
  `canonical` (which holds in it too), each
  negatable with `!`; a `Match exec` is reported and its section skipped.
- `ServerConnector`: a sans-I/O SSH server for tests (every key exchange method of the client, Ed25519,
  ECDSA and RSA host keys, OpenSSH host certificates (`host_certificates`, offered first as OpenSSH's sshd
  does), strict key exchange, rekeying either way, host key rotation, `password`,
  `publickey` (authorized keys, or user certificates from `trusted_user_ca_keys`), `keyboard-interactive`
  (configured prompts) and
  `gssapi-with-mic` (Kerberos with a service key: `ServerConfig::kerberos`, principals allowed per user in
  `kerberos_principals`) against fixed credentials, the
  methods offered chosen by `ServerConfig::auth_methods`, session channels whose
  `exec`, `shell` and `subsystem` requests the application answers (with `pty-req`, `env`, `window-change` and `signal` reported as events), `direct-tcpip` channels to allowed targets, `tcpip-forward` with `forwarded-tcpip` channels the application
  opens back (`open_forwarded`), agent forwarding with agent channels opened back (`open_agent`). In delegate mode (`ServerConfig::delegate`,
  for proxies) logins, channel opens, channel requests and global requests become events the application
  answers (`accept_auth`, `accept_channel`, `request_reply`, `global_reply`, ...); it can also send standard
  error and any channel request with data, EOF and exit status, window flow control both ways). The
  `server_pair` test runs `ClientConnector` against it in memory. A test double, not a server to expose.
- Agent forwarding: after an `auth-agent-req@openssh.com` session request (`AUTH_AGENT_REQUEST`), the
  `auth-agent@openssh.com` channels the server opens are accepted and reported as
  `Event::AgentChannelOpened`; before, they are refused like any other channel the server opens.
- User authentication ([RFC 4252]): `publickey` with each configured key in turn, then each of
  `Credentials::external_keys` (public blobs whose signatures the application provides on
  `Event::SignRequest`, from an SSH agent say, with `sign_response` or `sign_failed`), `password` and
  `keyboard-interactive` ([RFC 4256]), with banners; `gssapi-with-mic` ([RFC 4462]) with the application
  running the GSS-API context, and `KerberosContext`, a Kerberos context through [sspi-rs] that builds the
  MIC token itself. `KerberosContext::step` reaches the KDC over TCP or UDP (`KdcClient`); `step_with` takes
  any sspi-rs network client, such as ironssh-tokio's, which also reaches KDC proxies (MS-KKDCP,
  `https://host/KdcProxy` in `KerberosSettings::kdc_url`, with `kdc_proxy_ca_certificate` as an extra CA, or the only one
  with `kdc_proxy_exclude_system_roots`).
- Questions to the application: `HostKeyPolicy::Ask` (`Event::HostKeyReceived`, with what the known hosts say of the key and
  the line that says it, before any credential is sent; `accept_host_key` or `reject_host_key`), `Config::ask_password`
  (`Event::PasswordRequest` for a missing or refused password) and `Config::ask_prompts` (`Event::PromptRequest`), each up to
  `Config::max_password_attempts` times. A refused key is in the error, with its line.
- `KerberosSettings::backend` chooses the security library of that context at run time: `Portable` (sspi-rs), `System` (Windows'
  own SSPI, for its current user or an account with its password) or `Auto`, the default, which is Windows for the current user
  and sspi-rs for an account. `KerberosSettings::current_user` logs in as the user that the calling thread runs as; the
  settings and their clones keep that user, for later connections too. Only that asks for it: a missing user name is an error.
  With `delegate`, Windows lets the server act as the user, if the domain trusts the server for it
  and the machine has no Credential Guard (`KerberosContext::is_delegated`; after a login, `ConnectionInfo::is_delegated` of the clients, and `ProxyFilter::upstream_logged_in`).
  What a library cannot do is an error with the reason, never a change of library: Windows finds the KDC itself and takes no
  `kdc_url`; sspi-rs has no current user and does not delegate; other systems have only sspi-rs. The steps of Windows always block
  (`KerberosContext::is_blocking`).
- `KerberosAcceptor`: the server side of that context, with the service principal's long-term key
  (`KerberosAcceptorSettings`, `kerberos_key_from_password` for an AES256 key from a password and salt): it
  checks the AP-REQ (no KDC needed), answers with an AP-REP and verifies the client's MIC.
- Global requests, and remote forwarding: `tcpip_forward`, then the `forwarded-tcpip` channels the server
  opens for the bound port.
- Channels ([RFC 4254]): `session`, `direct-tcpip` (local forwarding) or any type with `open_channel`;
  `exec` and other channel requests, data and extended data with window
  flow control, EOF, close, exit status and exit signal.

- Automatic rekeying after `Config::rekey_after_bytes` (1 GiB by default), or 2^31 packets; the server side
  does the same (`ServerConfig::rekey_after_bytes`).
- At most 256 channels open at once on each side (`Config::max_channels`, `ServerConfig::max_channels`); a
  channel the peer opens past that is refused with `SSH_OPEN_RESOURCE_SHORTAGE`.
- The test server disconnects after `ServerConfig::max_auth_tries` failed authentication requests (6, like
  OpenSSH's `MaxAuthTries`; a first `none` is free) or 1024 requests in all, and holds at most `max_forwards` remote
  forwards (64).
- `ServerConfig::login_slots` limits the connections that are not logged in yet, 100 by default: `ServerConnector::new` fails
  with `ConnectorError::TooManyLogins` past it. The clones of a `ServerConfig` share it.
- `ServerConfig::login_grace_time` (120 s, OpenSSH's `LoginGraceTime`): how long a client may take to log in;
  the connector keeps no time, the I/O layer (the proxy's `relay`) disconnects the client when it runs out.
- `keepalive()` sends a `keepalive@openssh.com` global request; `Config::keepalive_interval` and
  `keepalive_count_max` tell the I/O layer when to send them and when to give up (the connector keeps no
  time).

Shells, pseudo-terminals and subsystems go through `channel_request` (helpers in ironssh-tokio).

```rust,ignore
let mut connector = ClientConnector::new(config)?;
loop {
    stream.write_all(&connector.take_output())?;
    while let Some(event) = connector.poll_event() { /* ... */ }
    let n = stream.read(&mut buf)?;
    connector.receive(&buf[..n])?;
}
```

This crate performs no I/O.

[RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252
[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7.1
[RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254
[RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256
[RFC 8308]: https://www.rfc-editor.org/rfc/rfc8308
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462
