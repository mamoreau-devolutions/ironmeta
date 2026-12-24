# ironssh

A Rust implementation of the SSH-2 protocol ([RFC 4251] to [RFC 4254]), following the architecture of
[IronRDP]: message encoding and the connection sequence are sans-I/O, and the I/O layer is a thin driver on
top.

It has a client (commands, shells, SFTP, forwardings, agents), the building blocks of a filtering proxy with
credential injection, a client for the browser, and a server for tests. The [C# implementation](../dotnet/ironssh/README.md)
follows it layer by layer. [ARCHITECTURE.md](ARCHITECTURE.md) describes both.

## Features

- Transport: version exchange, binary packets, strict key exchange, extension negotiation, rekeying from either side
  (after 1 GiB by default), compression with `zlib@openssh.com`.
- Key exchange, post-quantum first: `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`,
  `sntrup761x25519-sha512` (and its `@openssh.com` name), then `curve25519-sha256`, `ecdh-sha2-nistp256` / `384` / `521` and
  `diffie-hellman-group16-sha512` / `group18-sha512` / `group14-sha256`. sntrup761 comes from RustCrypto's `sntrup-kem`, a
  pre-release without a security audit: it is always combined with X25519, and its version is pinned until a stable release.
- Keys: `ssh-ed25519`, `ecdsa-sha2-nistp*`, RSA with SHA-2, and their OpenSSH certificates.
- Ciphers: `chacha20-poly1305@openssh.com`, AES-GCM, and AES-CTR with HMAC-SHA2 (`-etm@openssh.com` or not).
- Logins: `publickey` (OpenSSH files, certificates, keys of an agent), `password`, `keyboard-interactive`, and Kerberos with
  `gssapi-with-mic` ([RFC 4462]) through [sspi-rs], KDC proxies included.
- Host keys: `known_hosts`, `@cert-authority`, SHA-256 fingerprints, key rotation (`hostkeys-00@openssh.com`).
- Sessions with commands, shells on pseudo-terminals and subsystems; local, remote and dynamic (SOCKS) forwarding, Unix sockets,
  X11 and agents; jump hosts; `ssh_config` files.
- SFTP version 3 with OpenSSH's extensions: a client, and a server over any file system. File names keep their bytes
  (`SftpPath`), UTF-8 or not, so everything listed can be used.
- The server's `scp`, for servers without SFTP: files and directory trees both ways, with their times and permissions
  (`Client::scp_upload`, `Client::scp_download`), or one by one from and to any stream (`ScpSender`, `ScpReceiver`).
- Proxy (`ironssh_tokio::proxy`): it ends both connections, logs in to the server with credentials of its own, and asks a filter
  about logins, channels, requests, data and SFTP operations; a declarative policy (`ProxyPolicy`), and asciicast recordings.

Keys and signatures come from [picky], and nothing uses `ring`.

## Crates

| Crate | Purpose |
| --- | --- |
| `ironssh-core` | byte cursors, SSH data types (`mpint`, `name-list`, ...), errors |
| `ironssh-pdu` | version exchange, binary packet framing, transport, authentication and connection messages |
| `ironssh-crypto` | key exchange, host keys, ciphers, MACs |
| `ironssh-connector` | sans-I/O key exchange, authentication and channels |
| `ironssh-sftp` | SFTP version 3 messages and framing, and a sans-I/O SFTP server over a `FileSystem` trait (in memory, or a local directory as the root) |
| `ironssh-tokio` | Tokio client, SFTP and SCP clients |
| `ironssh-async` | runtime-agnostic client over `futures` I/O (sessions, exec, shells, SFTP): any runtime, and the browser |
| `ironssh-web` | WebAssembly bindings (wasm-bindgen) over a WebSocket to Devolutions Gateway's `/jet/fwd/tcp`, Kerberos through a KDC proxy with `fetch` |
| `ironssh` | meta crate |
| `ironssh-fuzzing` | fuzzing oracles (messages, packets, keys, `known_hosts`, `ssh_config`, SFTP, the client and test-server sequences, the client after login), run by the cargo-fuzz targets of [`fuzz/`](fuzz) and by a stable smoke test |

## Limits against hostile peers

The server side and the proxy have the same limits in both languages:

| | Limit |
| --- | --- |
| Connections that are not logged in yet | 100 together (`ServerConfig::login_slots`, OpenSSH's `MaxStartups`) |
| Time to log in | 120 s (`login_grace_time`, `LoginGraceTime`), kept by the proxy and by the C# test server |
| Failed logins | 6 (`max_auth_tries`, `MaxAuthTries`); a first `none` is free. 1024 login requests in all |
| Packets | 256 KiB, also once decompressed |
| Messages that wait for the end of a key exchange | 1 MiB |
| Channels | 256 (`max_channels`), those that the server opens included |
| Remote forwardings | 64 (`max_forwards`), those that wait for the server behind a proxy included |
| Requests without an answer from the server behind a proxy | 1024, and 1024 for each channel |
| Output that a side does not read | 16 MiB in the proxy, then nothing more is read from the side that makes it; 1 MiB for the data of a channel |
| SFTP server | 512 open handles, 1 MiB of replies |

The clients accept 256 channels from the server, and read nothing more from a server that leaves 4 MiB of answers unread.

## Speed

Uploads and downloads of 200 MB, and messages of 64 bytes, with both ends in one process, in memory, on the development
machine. They compare the ciphers and the languages with one another, and say little about a network.

| | Upload | Download | Small messages |
| --- | --- | --- | --- |
| Rust, `chacha20-poly1305@openssh.com` | 450 MB/s | 350 MB/s | 270 000/s |
| Rust, `aes256-gcm@openssh.com` | 500 to 550 MB/s | 400 to 445 MB/s | 535 000 to 600 000/s |
| C#, `aes256-gcm@openssh.com` | 510 to 590 MB/s | 680 to 770 MB/s | 780 000 to 840 000/s |

## Live tests

The live tests are skipped unless `IRONSSH_TEST_SERVER` is set to `host` or `host:port`; the connector's
also need `RDP_USERNAME` and `RDP_PASSWORD`, which are only sent to the server:

- `ironssh-pdu`: the version exchange and the server's `KEXINIT`.
- `ironssh-crypto`: a whole `curve25519-sha256` key exchange, checking the server's signature of the exchange
  hash once per host key algorithm it offers (`ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`), then an
  encrypted service request once per cipher and MAC it offers.
- `ironssh-connector`: `password` login, `whoami` and a second command after a rekey, a login falling back
  from `keyboard-interactive` to `password`, a command over each cipher and each MAC, and a login with each key exchange
  method and each host key algorithm the server offers (expecting `ecdh-sha2-nistp256`, `diffie-hellman-group14-sha256` and an ECDSA key),
  and a `known_hosts` policy accepting the learned key and refusing another. With `IRONSSH_TEST_HOST_CA`
  (the public key file of a CA that signed the server's `HostCertificate` for the name in
  `IRONSSH_TEST_SERVER`), a `@cert-authority` line for it negotiates and trusts the certificate, and one
  for another CA is refused.
- `ironssh-tokio`: `exec` with standard output, standard error and exit status, four concurrent channels and
  a rekey, 40 KB streamed to a command's standard input, 8 MiB read through a `ChannelStream` after a
  stall, and a wrong password (one failed login per run). With `IRONSSH_TEST_KEYS` (OpenSSH private key
  files authorized for the user, separated like `PATH`), a `publickey` login with each key and no
  password. With `IRONSSH_TEST_CERT_KEY` (an unencrypted private key file, not itself authorized, whose
  certificate is `<path>-cert.pub`, signed by a CA in the server's `TrustedUserCAKeys` for the user), the
  key refused alone and accepted with its certificate. The agent tests (`tests/agent.rs`) run against an
  in-memory agent; with `IRONSSH_TEST_KEYS` that agent also holds those keys for a `publickey` login
  through it, after a key it refuses, and agent forwarding (`ssh-add -l` on the server listing that agent's
  key; Windows OpenSSH's sshd refuses the request, which is all the test checks there). With `IRONSSH_TEST_KERBEROS_HOST` (the server's DNS name, for the `host/` service principal) and
  `IRONSSH_TEST_KERBEROS_REALM`, a `gssapi-with-mic` login as the account of `RDP_USERNAME` at that realm,
  with the KDC at `IRONSSH_TEST_KDC` (`tcp://host:88`, by default port 88 of the realm's name). The server
  needs `GSSAPIAuthentication yes` (off by default in OpenSSH, Windows included). With the same variables,
  `ironssh-tokio`'s `kdc_proxy` test logs in through an in-test MS-KKDCP forwarder to that KDC, over HTTP and
  over HTTPS (trusted through a test CA, refused without it). With `IRONSSH_TEST_KDC_PROXY` (`https://host/KdcProxy`,
  a real KDC proxy such as the Windows KDC Proxy Server service; `IRONSSH_TEST_KDC` is then not needed) it
  also logs in through that proxy, trusting only the CA certificate at `IRONSSH_TEST_KDC_PROXY_CA` (a DER
  or PEM file; `kdc_proxy_exclude_system_roots`), and checks it is refused with no CA or another one. Local port forwarding
  to the server's own SSH port, twice through one listener, and a `direct-tcpip` channel to a closed port.
  A second connection through the first to the server's own SSH port (a jump host).
  On Windows, with the Kerberos variables, `tests/system_sspi_live.rs` logs in through its own SSPI, as the account and as
  the current user: several connections with one configuration, a jump host, the proxy, and a request for delegation.
  Host key rotation: every host key the server lists after the login, proven. Keepalives on an idle connection, and a connection closed after its keepalives go unanswered (through a
  local proxy that stops relaying the server's bytes).
  Remote port forwarding from a loopback port the server chooses to a service on the test machine, which
  PowerShell on the server connects to (so this one assumes a Windows server). Automatic rekeying with a
  128 KiB limit over 4 MiB of output and 256 KiB echoed through `findstr`. An interactive shell on a
  pseudo-terminal, with a `window-change` and `exit`. SFTP in a scratch directory of the user's home: a
  file over 1 MiB written and read back twice at once, attributes, listing, ranged reads, rename, a missing
  file, and cleanup; then each OpenSSH extension the server announces (posix-rename over an existing file,
  hardlink, copy-data and fsync, statvfs, limits, expand-path, home-directory).
  Then each key exchange method the server offers (`mlkem768x25519-sha256` needs OpenSSH 9.9, `sntrup761x25519-sha512@openssh.com` 8.5;
  `IRONSSH_TEST_EXPECT_KEX` lists methods that must be among them), and `zlib@openssh.com` compression
  over 400 KB of command output.
- `ironssh-tokio`'s `tests/live_endings.rs`: how things end with a Windows server, straight and through the proxy, with the
  bytes compared: commands that print up to 9 MB and exit at once, 24 MB copied both ways by a slow reader under new keys,
  4 MB of input up to its end, and clients that leave in the middle, after which no command of theirs may be left.

```sh
IRONSSH_TEST_SERVER=ssh.example.test cargo test -p ironssh-pdu -p ironssh-crypto -p ironssh-connector -p ironssh-tokio --test live
IRONSSH_TEST_SERVER=ssh.example.test cargo test -p ironssh-tokio --test live_endings
```

### Against the OpenSSH tools

`ironssh-tokio`'s `tests/openssh_client.rs` runs OpenSSH's own client tools against the test server when
`IRONSSH_TEST_OPENSSH` names an `ssh` executable (`sftp`, `scp`, `ssh-add` and `ssh-agent` are taken
from its directory; Git for Windows ships them all). It checks the server side with a real peer:
- every key exchange method (`mlkem768x25519-sha256` needs OpenSSH 9.9, `sntrup761x25519-sha512@openssh.com` 8.5), cipher, MAC and host key
  algorithm, and `zlib@openssh.com` compression;
- exit statuses, standard input, and a shell on a pseudo-terminal;
- `ssh -W`, `ssh -L` and `ssh -R`;
- agent forwarding through `ssh-agent`;
- a host certificate signed by `ssh-keygen -h`, trusted through `@cert-authority` alone;
- `password` and `keyboard-interactive` (answers through `SSH_ASKPASS`), and a user certificate signed by
  `ssh-keygen -s` against a server trusting only the CA;
- Unix socket forwarding both ways (`-L port:/socket`, `-R /socket:host:port`);
- `sftp` in batch mode (including `df`), and `scp` both ways with directory trees.
- the proxy (`relay` with the test filter) in front of the test server, with OpenSSH's client: key login
  with injected upstream credentials, compression, a refused command, a recorded pty session, SFTP removals
  under `/protected` refused, and `direct-tcpip` / `tcpip-forward` refused by policy.

```sh
IRONSSH_TEST_OPENSSH=/usr/bin/ssh cargo test -p ironssh-tokio --test openssh_client
```

`tests/openssh_server.rs` is the other way round: the client and the proxy with OpenSSH's `sshd`, which each test starts
as the current user on a port of 127.0.0.1, with its configuration and keys in a temporary folder. It covers each
algorithm, user and host certificates, the agent, key exchanges in the middle of transfers, forwardings, SFTP, `scp`, sessions, and
transfers given up half-way. Unix only, with the paths of both programs (`ssh`, `sftp`, `ssh-add` and `ssh-agent` are taken
from the folder of `ssh-keygen`):

```sh
IRONSSH_TEST_SSHD=/usr/sbin/sshd IRONSSH_TEST_SSH_KEYGEN=/usr/bin/ssh-keygen cargo test -p ironssh-tokio --test openssh_server
```

`IRONSSH_TEST_SOFTOKN`, the absolute path of NSS's `libsoftokn3.so`, has the unit tests of `ironssh-tokio` sign with the keys of a
PKCS#11 token, made in a temporary folder (Unix only).

`ironssh-connector`'s `tests/ssh_config_openssh.rs` reads random `ssh_config` files (sections, `Match`, `Include`,
quoting, algorithm lists) and compares every option with what `ssh -G` prints, with the same variable;
`IRONSSH_SSH_CONFIGS` sets how many files. `ironssh-sftp`'s
`tests/sftp_server_openssh.rs` does the same for its SFTP server, sending random requests to OpenSSH's `sftp-server` too
(`IRONSSH_TEST_SFTP_SERVER`, its path; `IRONSSH_SFTP_SESSIONS`). `ironssh-crypto`'s `tests/keys_openssh.rs`
loads keys and certificates of every kind made by `ssh-keygen` (`IRONSSH_TEST_SSH_KEYGEN`, its path). `ironssh-tokio`'s `tests/simulation.rs` runs random sessions between the
client and server connectors, directly and through the proxy (`IRONSSH_SIMULATIONS`), and needs nothing.

Windows OpenSSH lists `keyboard-interactive` but has no device behind it (no PAM), so it rejects the method
without prompting; the prompts are tested against the in-memory server of `ironssh-connector`'s
`mock_server` test. The SFTP client is also tested against an in-memory SFTP server (`ironssh-tokio`'s
`sftp_mock` test: short reads, paged listings, replies out of order, a server that ends mid-request), and the whole stack runs in CI against `ironssh-connector`'s in-process
`ServerConnector` (`ironssh-tokio`'s `server` test, and SFTP over an SSH channel in `sftp_mock`).

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251
[RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254
[RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462
[IronRDP]: https://github.com/Devolutions/IronRDP
[picky]: https://github.com/Devolutions/picky-rs
[sspi-rs]: https://github.com/Devolutions/sspi-rs
