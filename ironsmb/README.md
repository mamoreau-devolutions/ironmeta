# ironsmb

A Rust implementation of [MS-SMB2], the SMB 2 and SMB 3 file sharing protocol spoken by Windows, Samba and
most NAS devices, following the architecture of [IronRDP]: message encoding, cryptography and the connection
sequence are sans-I/O, and the I/O layer is a thin Tokio driver on top.

## Features

- **Dialects**: SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1, with negotiate contexts and preauthentication
  integrity (3.1.1) and `FSCTL_VALIDATE_NEGOTIATE_INFO` (whenever a client that offers SMB 3.x
  gets less than 3.1.1, so that a downgrade to SMB 2.x is noticed)
- **Signing**: HMAC-SHA256 (2.x), AES-128-CMAC (3.x), AES-128-GMAC (3.1.1); signing is used whenever a session
  key exists, and required when the client, the server or the session asks for it
- **Encryption**: AES-128-CCM, AES-128-GCM, AES-256-CCM, AES-256-GCM, per session or per share, with a policy
  of `disabled`, `auto` (when the server asks) or `required`
- **Compression** (3.1.1): LZ77, LZ77+Huffman and LZNT1 ([MS-XCA]), LZ4 and Pattern_V1, chained or not, negotiated
  with `ClientConfig::compression`; WRITE requests are compressed and READ responses asked for compressed on the
  shares that ask for it (`SMB2_SHAREFLAG_COMPRESS_DATA`), or on all of them with `ClientConfig::compress_data`
  (`--compress` in the CLI), before encryption when both apply. The test server decompresses requests and
  compresses the READ responses asked for, and the relay proxy reads compressed frames
- **Authentication**: NTLM, Kerberos and Negotiate (SPNEGO). The security library is chosen for each session:
  [sspi-rs] (portable, explicit credentials) or the system's (Windows SSPI, for an account or for the current
  user, by default only for the latter; it finds the KDC by itself, and refuses a KDC URL). `Credentials::anonymous` (`--anonymous` in the CLI) logs in as nobody, on every platform, and
  a user the server does not know may get a guest's session (`SessionInfo::is_guest`): nothing signs or encrypts
  either, so a client that requires that refuses them. `Error::is_logon_failure` tells a refused user from other
  failures
- **Kerberos through a KDC proxy** ([MS-KKDCP]): a `https://` KDC URL (`Credentials::kdc_url`, or `--kdc` in
  the CLI) sends the Kerberos exchanges over HTTPS, as through a Devolutions Gateway or a Windows KDC proxy.
  `Client::with_kdc_proxy(KdcProxyOptions)` adds a trusted CA, or trusts only that CA (`exclude_system_roots`;
  `--kdc-ca` and `--kdc-ca-only` in the CLI), with a timeout and a response size cap. TLS is rustls with the
  aws-lc-rs provider, which negotiates the post-quantum hybrid key exchange X25519MLKEM768 when the proxy offers
  it. The `kdc-proxy` feature of `ironsmb-tokio`, on by default, brings this in; ring is never a dependency. In
  the browser, `ironsmb-web` reaches the proxy with `fetch`.
- **Runtime-agnostic client** (`ironsmb-async`): the same protocol code over `futures` I/O, with no spawn, timers
  or blocking threads, for any executor and for WebAssembly; files and named pipes (`transact`, and the pipe as
  an `AsyncRead + AsyncWrite` stream for DCE/RPC)
- **Browser** (`ironsmb-web`): the runtime-agnostic client in WebAssembly over a Devolutions Gateway WebSocket
  (`/jet/fwd/tcp`), Kerberos through a KDC proxy with `fetch`; files, directories and named pipes from
  JavaScript, tested in Node.js against the test server and, live, against Windows
- **Proxy building blocks** (`ironsmb-proxy`): a sans-I/O relay that follows trees and opens and applies a
  per-request filter (allow, deny, rewrite by command, share, path, create options, FSCTL), with a rule-based
  `Policy` and a Tokio driver over two caller-provided streams; and a terminate-and-reoriginate mode that
  authenticates the client to the proxy and makes each request again on the proxy's own session (credential
  injection), seeing every request in the clear whatever the signing and encryption
- **Client**: concurrent requests on one connection, credit management, multi-credit (large MTU) reads and
  writes, pipelined transfers, compound responses, interim `STATUS_PENDING` responses; open, read, write,
  list (with wildcards), stat, rename, delete, truncate, flush, query and set information, FSCTLs; copies made by the
  server within a share (`Tree::copy_file`, `FSCTL_SRV_COPYCHUNK`), with progress; any request
  as it is (`Session::request_raw`); requests of an authenticated session are signed even when neither side
  requires it, unless `ClientConfig::always_sign` is off (then only when required, as Windows clients do, and the
  requests that always are, such as the TREE_CONNECTs of SMB 3.1.1)
- **Sessions**: reauthentication when the server reports `STATUS_NETWORK_SESSION_EXPIRED` (the failed request
  is sent again), or on demand with the same or new credentials
- **Locks and cancel**: byte-range locks (shared or exclusive, blocking or not); dropping a request future,
  or a request timeout, sends SMB2 CANCEL
- **Timeouts** (`ironsmb-tokio`): a request that the server does not answer fails after a minute
  (`ClientConfig::request_timeout`). The time starts again as the server answers the requests ahead of it, so a
  slow link is no failure. A connection has 30 seconds to be made and negotiated
  (`ClientConfig::connect_timeout`). Locks that wait, change notifications, what is done with a named pipe and
  `Session::request_raw` have no timeout: drop their future. `ironsmb-async` has no timer, and so no timeout
- **Access control lists**: `File::security` and `File::set_security` read and replace the owner, the group and the
  lists of a file or directory, as a self-relative security descriptor ([MS-DTYP] 2.4.6). The test server keeps
  them without enforcing them
- **DFS**: DFS shares (`SMB2_FLAGS_DFS_OPERATIONS` paths), referrals (`FSCTL_DFS_GET_REFERRALS`, versions 1
  to 4) and a resolver that follows links across shares and servers, and domain-based namespaces
  (`\\domain\namespace`: a DC referral to the domain, then a root referral from one of its DCs; `SYSVOL` and
  `NETLOGON` of a domain go to a DC). Referrals are cached for their time to live (`clear_cache` forgets
  them), and when a target does not answer the next one is tried, the one that worked first next time. The
  test server answers domain, DC and root referrals as a DC
  (`ServerConfig::with_dfs_domain`)
- **Share enumeration**: srvsvc `NetrShareEnum` over DCE/RPC on the `\PIPE\srvsvc` named pipe (`Session::list_shares`), which an ordinary
  user may do; `ShareInfo1::is_disk` and `is_special` tell the shares apart, `Error::is_access_denied` a refusal
- **Change notifications**: `Tree::watch` reports what changes in a directory (and its subdirectories); a
  `Watcher::next` dropped while waiting (in a `select!`, under a timeout) leaves its request on the server, and
  the next call takes its answer, so no change is lost between calls
- **Oplocks and leases**: opens can ask for an oplock or a lease (version 1 or 2, shared by opens with the
  same key); the client acknowledges breaks, `File::caching` shows the current state and `Client::breaks`
  reports each break. Directories get leases too on SMB 3.x (read, or read and handle caching): an open below a
  leased directory names that lease as its parent (`ParentLeaseKey`, filled in from the directory leases of the
  tree, or `OpenOptions::parent_lease_key`), so the client's own changes do not break it
- **Durable handles**: `OpenOptions::durable` asks for one (version 1, or version 2 on SMB 3.x); after the
  loss of its session's last connection, the next request on the file connects again to the server (same `ClientConfig`, same
  credentials, the new session naming the lost one in `PreviousSessionId` so that the server lets go of it
  even if it has not noticed the loss), reclaims every durable handle of the tree there and goes again (`Tree::recover`; a LOCK is not
  resent), so the `File` carries on with a new FileId. `Tree::reconnect` reopens one by hand. On continuously
  available shares, `OpenOptions::persistent` asks for a persistent handle, which needs no oplock or lease; a
  CREATE sent again with `SMB2_FLAGS_REPLAY_OPERATION` and the same `CreateGuid` gets the first open back
- **SMB over QUIC** (`quic` feature of `ironsmb-tokio` and `ironsmb`): `Client::connect_quic` runs SMB 3.1.1 on
  a QUIC stream (ALPN `smb`, UDP 443) with quinn and rustls (aws-lc-rs), the server authenticated by its
  certificate (`QuicOptions`: extra root, system roots or not); `QuicOptions::with_client_certificate` presents
  a client certificate to servers with client access control. `QuicOptions::with_accept_transport_security`
  offers QUIC's TLS in place of SMB encryption (`SMB2_TRANSPORT_CAPABILITIES`): when the server accepts,
  sessions and shares are not SMB-encrypted (`ConnectionInfo::accept_transport_security`; not offered when
  encryption is required). The test server listens on QUIC too
  (`Server::with_quic`, `quic` feature) and accepts the offer with
  `ServerConfig::disable_encryption_over_secure_transport`; `Server::with_quic_client_auth` lets in only clients
  whose certificate chains to the roots it is given
- **Multichannel** (SMB 3.x): `Session::network_interfaces` lists the server's interfaces
  (`FSCTL_QUERY_NETWORK_INTERFACE_INFO`), `Session::add_channel` binds another connection to the session with
  its own signing key, and `Session::connect_interfaces` adds channels on the reachable interfaces (the
  fastest first, up to four on an RSS-capable one). `Session::refresh_channels` asks for the interfaces again,
  drops the channels on addresses the server no longer reports and adds channels on new ones, and
  `Session::watch_interfaces` does it periodically (Windows asks every `INTERFACE_QUERY_PERIOD`, 600 s; the test
  server changes its list with `ServerHandle::set_network_interfaces`). Each request goes on the channel with the
  fewest requests in flight for its link speed. When a channel is lost, the session counts it in its
  `ChannelSequence`, and the requests lost with it go again on another channel with
  `SMB2_FLAGS_REPLAY_OPERATION` (a CREATE only with a `CreateGuid`; never a LOCK, a directory
  listing or a request on a pipe); a request answered
  `STATUS_FILE_NOT_AVAILABLE` is replayed too. The test server counts the outstanding requests of each open by
  ChannelSequence ([MS-SMB2] 3.3.5.2.10) and refuses a replayed WRITE, SET_INFO or IOCTL while requests of an
  older sequence are still pending
- **Test server**: a small SMB2/SMB3 server backed by local directories, with pluggable named pipes, used for end-to-end tests of every
  dialect, signing algorithm and cipher, and of session expiry, locks, DFS namespaces, share enumeration,
  change notifications, oplocks, leases, durable handles and multichannel. A pipe is a `PipeHandler` that
  answers at once, or an `async_pipe`: a task per open that receives what the client writes and answers when it
  likes (a gateway relaying to another server), the READ or `FSCTL_PIPE_TRANSCEIVE` waiting for the answer

## Crates

| Crate | Description |
|---|---|
| [`ironsmb-core`](crates/ironsmb-core) | Cursors and `Encode`/`Decode` traits |
| [`ironsmb-pdu`](crates/ironsmb-pdu) | SMB2 header, commands, negotiate contexts, transform header, file information classes |
| [`ironsmb-crypto`](crates/ironsmb-crypto) | Key derivation, signing, encryption and the preauthentication hash |
| [`ironsmb-connector`](crates/ironsmb-connector) | Sans-I/O NEGOTIATE and SESSION_SETUP state machines, configuration, SSPI |
| [`ironsmb-tokio`](crates/ironsmb-tokio) | Asynchronous client on Tokio, KDC proxy client |
| [`ironsmb-async`](crates/ironsmb-async) | Runtime-agnostic client over `futures` I/O (any executor, WebAssembly) |
| [`ironsmb-web`](crates/ironsmb-web) | WebAssembly bindings: SMB from the browser over a Devolutions Gateway WebSocket |
| [`ironsmb-proxy`](crates/ironsmb-proxy) | Proxy building blocks: filtering relay, terminate and re-originate |
| [`ironsmb`](crates/ironsmb) | Meta crate re-exporting the above |
| [`ironsmb-server`](crates/ironsmb-server) | Directory-backed SMB2/SMB3 server for end-to-end testing |
| [`ironsmb-cli`](crates/ironsmb-cli) | Command-line client |
| [`ironsmb-testsuite`](crates/ironsmb-testsuite) | End-to-end tests against the test server and real servers |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design.

## Example

```rust,no_run
use ironsmb::tokio::{ClientConfig, Credentials, EncryptionMode, connect_share};

# async fn example() -> ironsmb::tokio::Result<()> {
let config = ClientConfig {
    encryption: EncryptionMode::Required,
    ..ClientConfig::default()
};
let share = connect_share(r"\\fs.example.com\data", &Credentials::new(r"EXAMPLE\alice", "..."), config).await?;

for entry in share.list_directory("reports").await? {
    println!("{} {}", entry.file_name, entry.end_of_file);
}
let bytes = share.read_file(r"reports\q3.csv").await?;
share.write_file(r"reports\copy.csv", &bytes).await?;
# Ok(())
# }
```

Command line:

```sh
cargo run -p ironsmb-cli -- ls '\\fs.example.com\data\reports' -u 'EXAMPLE\alice' -p '...'
cargo run -p ironsmb-cli -- info '\\localhost\IPC$' --sspi system   # Windows: as the current user
cargo run -p ironsmb-cli -- shares '\\localhost' --sspi system
cargo run -p ironsmb-cli -- watch '\\localhost\D$\projects' --sspi system
cargo run -p ironsmb-cli -- resolve '\\example.com\namespace\link\file.txt' -u 'EXAMPLE\alice' -p '...'
```

Following DFS links in code:

```rust,no_run
use ironsmb::tokio::{ClientConfig, Credentials, DfsResolver};

# async fn example() -> ironsmb::tokio::Result<()> {
let resolver = DfsResolver::new(Credentials::new(r"EXAMPLE\alice", "..."), ClientConfig::default());
let resolved = resolver.resolve(r"\\example.com\namespace\reports\q3.csv").await?;
let bytes = resolved.tree.read_file(&resolved.path).await?;
# Ok(())
# }
```

## Testing

`cargo test --workspace` runs the unit tests and the end-to-end tests, in which the client talks to the
in-process `ironsmb-server` with every dialect, signing algorithm and cipher. Each test starts its own server
and reaches it in memory (`ServerHandle::serve_stream`), but for those of what needs addresses, on an ephemeral port. The tests wait for events rather than for fixed delays, give the client a 60-second request
timeout so that a hang fails, and expire sessions on demand (`ServerHandle::expire_sessions`), so a loaded
machine slows them down without failing them.

The same suite runs against a real server when `IRONSMB_TEST_SERVER` is set, for example Samba in Docker (from the `ironsmb/` directory):

```sh
docker compose -f testsuite/docker-compose.yml up -d --build --wait
IRONSMB_TEST_SERVER=localhost:4445 IRONSMB_TEST_SHARE=data IRONSMB_TEST_USER=alice \
  IRONSMB_TEST_PASSWORD=Wonderland-2026 cargo test -p ironsmb-testsuite remote
```

`samba-guest` of the same file lets in guests and anonymous users: `IRONSMB_TEST_GUEST_SERVER=localhost:4447
IRONSMB_TEST_GUEST_SHARE=public`.

The tests of the current Windows user (`current_user`) need one whom the test server knows: they run in a process that
`runas /netonly /user:EXAMPLE\alice` started, with the password above and `IRONSMB_TEST_CURRENT_USER=1`.
That of two users at the same time runs in such a process too, or in an elevated one, and passes without doing anything
in another. `IRONSMB_TEST_SYSTEM_SSPI=1` and `IRONSMB_TEST_SYSTEM_CURRENT_USER=1` check Windows' own SSPI against the
server of `IRONSMB_TEST_SERVER`, by Kerberos too: see `remote.rs`.

With the same variables, `cargo test -p ironsmb-proxy --test proxy live_` goes to that server through the relay
and the terminating proxy.

`hostile.rs` in the end-to-end tests plays clients that break the rules (credits they were not granted, frames
announced and never sent). [`fuzz/`](fuzz/README.md) holds cargo-fuzz targets (nightly) for every decoder of peer
data, decompression and the relay proxy.

## Post-quantum key exchange

SMB over QUIC (client and test server) and the TLS of the KDC proxy client negotiate the hybrid X25519MLKEM768 by
default, and fall back to X25519, P-256 or P-384 with a peer that does not have it. The tests check the group that was
negotiated. The proxy does no TLS or QUIC of its own: it runs on the streams it is given.

Over TCP there is nothing to add: SMB negotiates hashes, ciphers and signing and compression algorithms, but no public
key exchange ([MS-SMB2] 2.2.3.1). Its signing and encryption keys come from the session key of the authentication
(Kerberos or NTLM), and AES-256 ciphers can be negotiated.

## Known limitations

- SMB Direct (RDMA) is not implemented. Over QUIC, client certificates were tested against the test server only;
  the test server allows named pipes over QUIC.
- Persistent handles live in the test server's memory: they survive lost connections, not a restart.
- A parent lease key travels in a lease request only: an open without a lease of its own breaks the
  directory leases of its client like any other change.
- Compression: nothing but READ and WRITE data is compressed (as Windows does).
- Multichannel: RDMA is not supported, and interface changes are seen when the interfaces are asked for again
  (`refresh_channels`, `watch_interfaces`), not as they happen.
- Durable handles are reclaimed on their own only by a client made with `Client::connect` or
  `Client::connect_quic` (or given an address with `Client::with_reconnect_address`), when a request on one of
  them finds its connection lost; trees without a durable open are not reconnected.
- The client caches no data or handles: it holds oplocks and leases for the application to use, and
  acknowledges breaks at once.
- DFS: targets are tried in the server's order (it applies site costing and priorities), and a refreshed
  referral keeps its hint while its target sets are the same, or goes back to the first set with
  `TargetFailback`; failback happens only at refresh. The DC referral goes to the host the domain name resolves
  to (no bootstrap DC or domain referral).
- DCE/RPC is limited to share enumeration, without RPC-level authentication.
- Logging in as the current user needs the system security library, which is Windows SSPI only: GSSAPI is not
  supported yet, so elsewhere sspi-rs with explicit credentials is used.
- The test server is meant for tests: simplified oplock and lease rules, and blocking file I/O.

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE) or [MIT license](../LICENSE-MIT) at your
option.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
[MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/
