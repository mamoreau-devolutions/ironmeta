# ironssh

A Rust implementation of the SSH-2 protocol ([RFC 4251] to [RFC 4254]), following the architecture of
[IronRDP]: message encoding and the connection sequence are sans-I/O, and the I/O layer is a thin driver on
top.

**Status: in progress.** `ironssh-core` (SSH data types) and `ironssh-pdu` (binary packet framing and the
messages of the transport, authentication and connection layers) are implemented. `ironssh-crypto` has the
post-quantum `mlkem768x25519-sha256` (preferred), `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512`, then `curve25519-sha256`, `ecdh-sha2-nistp*` and `diffie-hellman-group14/16/18` key exchanges, the key derivation, the `ssh-ed25519` /
`ecdsa-sha2-nistp*` / `rsa-sha2-*` host key signatures and the packet ciphers (ChaCha20-Poly1305, AES-GCM, AES-CTR with HMAC-SHA2, EtM or not).
`ironssh-connector` runs a client connection up to session channels: key exchange (strict, with rekeying),
`publickey` (Ed25519, RSA, ECDSA keys from OpenSSH files, optionally with an OpenSSH user certificate, or
keys held by an SSH agent), `password`, `keyboard-interactive` and Kerberos
`gssapi-with-mic` (through sspi-rs) authentication, `exec`, flow-controlled channel data, `direct-tcpip`
channels, `tcpip-forward` with the `forwarded-tcpip` channels the server opens, and host key rotation
(`hostkeys-00@openssh.com`, keys proven before they are reported).
`ironssh-tokio` is the async client on top: `Client::connect`, `exec` with standard output, standard error
and exit status, any number of concurrent channels on one connection, local, remote and dynamic (SOCKS4/4a/5) port forwarding, forwarding to and from Unix sockets on the server (`direct-streamlocal` and `streamlocal-forward@openssh.com`), X11 forwarding (the real cookie kept local), shells on pseudo-terminals, and an SFTP client (`ironssh-sftp` holds the
protocol). `ironssh_tokio::proxy` holds the building blocks of a filtering proxy: a relay that terminates both
sides with credential injection, a filter trait over logins, channels, requests, data and SFTP operations,
a declarative policy (`ProxyPolicy`: allow lists of channel types, commands, subsystems and forwarding
targets; read-only SFTP confined to some directories), and asciicast recording.

## Planned scope

- Transport: version exchange, binary packet protocol, key exchange and rekeying, strict key exchange
- Algorithms: post-quantum key exchange first (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512` and its `@openssh.com` name), then `curve25519-sha256` and ECDH;
  sntrup761 comes from RustCrypto's `sntrup-kem`, a pre-release without a security audit: it is always combined with X25519, and
  its version is pinned until a stable release;
  Ed25519, ECDSA and RSA (SHA-2) keys; `chacha20-poly1305`, AES-GCM and AES-CTR ciphers. Keys and signatures
  with [picky], no `ring`
- Authentication: password, public key (including OpenSSH certificates), keyboard-interactive, and
  Kerberos (`gssapi-with-mic`, [RFC 4462]) through [sspi-rs]
- Connection: sessions (exec, shell, subsystems), pseudo-terminals, local and remote port forwarding
- SFTP version 3 client
- An in-process test server (`ServerConnector`, sans-I/O) for self-tests without a live server

## Crates

| Crate | Purpose |
| --- | --- |
| `ironssh-core` | byte cursors, SSH data types (`mpint`, `name-list`, ...), errors |
| `ironssh-pdu` | version exchange, binary packet framing, transport, authentication and connection messages |
| `ironssh-crypto` | key exchange, host keys, ciphers, MACs |
| `ironssh-connector` | sans-I/O key exchange, authentication and channels |
| `ironssh-sftp` | SFTP version 3 messages and framing, and a sans-I/O SFTP server over a `FileSystem` trait (in memory, or a local directory as the root) |
| `ironssh-tokio` | Tokio client, SFTP client |
| `ironssh-async` | runtime-agnostic client over `futures` I/O (sessions, exec, shells, SFTP): any runtime, and the browser |
| `ironssh-web` | WebAssembly bindings (wasm-bindgen) over a WebSocket to Devolutions Gateway's `/jet/fwd/tcp`, Kerberos through a KDC proxy with `fetch` |
| `ironssh` | meta crate |
| `ironssh-fuzzing` | fuzzing oracles (messages, packets, keys, `known_hosts`, `ssh_config`, SFTP, the client and test-server sequences, the client after login), run by the cargo-fuzz targets of [`fuzz/`](fuzz) and by a stable smoke test |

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

```sh
IRONSSH_TEST_SERVER=ssh.example.test cargo test -p ironssh-pdu -p ironssh-crypto -p ironssh-connector -p ironssh-tokio --test live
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
