# Architecture

ironsmb follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver.

```text
ironsmb-cli ──► ironsmb (meta) ──► ironsmb-tokio ──► ironsmb-connector ──► ironsmb-crypto ──► ironsmb-pdu ──► ironsmb-core
                                                     ▲      │                    │
                                   ironsmb-async ────┘      └──► sspi-rs         └──► picky, RustCrypto
                                   (futures I/O, no runtime) ◄── ironsmb-web (wasm-bindgen, gloo-net WebSocket, fetch)

ironsmb-server ──► ironsmb-crypto, ironsmb-pdu, sspi-rs        (test server)
ironsmb-proxy ──► ironsmb-pdu, ironsmb-crypto; tokio driver ──► ironsmb-tokio, ironsmb-server (inbound authentication)
ironsmb-testsuite ──► ironsmb-tokio + ironsmb-server
```

## ironsmb-core

`ReadCursor` / `WriteBuf` and the `Encode` / `Decode` traits, plus the UTF-16LE and offset helpers that SMB2
bodies need (buffer offsets are relative to the start of the SMB2 header).

## ironsmb-pdu

Wire formats of [MS-SMB2] section 2 and [MS-FSCC]:

- `header`: the 64-byte SMB2 header (sync and async forms), Direct TCP framing, compound chains
- `negotiate`, `session`, `tree`, `create`, `io`, `ioctl`, `query`, `error`: request and response bodies
- `message`: `RequestBody` / `ResponseBody` and `Message`, which pick the body from the command, the status and
  the direction (an error status carries an ERROR body, except the documented cases such as
  `STATUS_MORE_PROCESSING_REQUIRED` for SESSION_SETUP or `STATUS_BUFFER_OVERFLOW` for READ)
- `transform`: the TRANSFORM_HEADER of encrypted messages
- `compression`: the COMPRESSION_TRANSFORM_HEADER (chained and unchained) and the [MS-XCA] codecs (plain LZ77,
  LZ77+Huffman, LZNT1), the LZ4 block format, all behind one hash-chain match finder, and Pattern_V1; `compress_message` keeps a prefix
  uncompressed, cuts runs of one byte at both ends into Pattern_V1 payloads when chained, and gives up when the
  result is not smaller
- `fscc`: file information classes, directory entries, file system information, FSCTL codes
- `copychunk`: what a copy made by the server takes and answers: resume key, chunks, limits
- `dfs`: DFS referral requests and responses ([MS-DFSC] 2.2)
- `rpc`: connection-oriented DCE/RPC PDUs (bind, request, response, fault) and the NDR of srvsvc
  `NetrShareEnum`
- `oplock`: lease create contexts and OPLOCK_BREAK notifications, acknowledgments and responses
- `durable`: durable handle request, response and reconnect create contexts (versions 1 and 2)
- `network`: NETWORK_INTERFACE_INFO, the output of `FSCTL_QUERY_NETWORK_INTERFACE_INFO`

## ironsmb-crypto

- `kdf`: SP800-108 counter-mode KDF with HMAC-SHA256, with the 3.0 and 3.1.1 labels
- `PreauthHash`: the SHA-512 preauthentication integrity hash (SHA-512 from [picky])
- `Signer`: HMAC-SHA256, AES-CMAC and AES-GMAC signatures (GMAC nonces from the message id and direction)
- `EncryptionKey`: AES-CCM and AES-GCM encryption of whole messages behind a TRANSFORM_HEADER
- `SessionKeys::derive`: the signing, encryption, decryption and application keys of a session, for each
  dialect and cipher (AES-256 ciphers use the full session key)

picky exposes hashing but no MAC or AEAD primitives, so those come from the RustCrypto crates (`hmac`, `cmac`,
`aes`, `aes-gcm`, `ccm`) at the versions picky itself depends on.

## ironsmb-connector

Sans-I/O state machines for the parts of the connection that are a sequence of messages:

| Type | Role |
|---|---|
| `Negotiator` | builds the NEGOTIATE request, validates the response, records the preauth hash |
| `SessionSetup` | runs SPNEGO through SSPI (`SessionStep::Send` / `Established`), derives and checks session keys |
| `ClientConfig`, `Credentials` | dialects, signing and encryption policy, ciphers, security package and library |
| `UncPath` | `\\server\share\path`, `//server/share` and `smb://` parsing |
| `copy` | `ServerCopy`: the requests of a copy made by the server, within the limits it tells when it refuses one |
| `codec` | message protection shared by the drivers: `seal_request_with` (sign, compress, encrypt, in that order), `open_frame_with` (decrypt, decompress), `verify_response` |
| `OpenOptions`, `Metadata` | what an open asks for and returns, shared by the drivers |
| `AsyncNetworkClient` | sspi-rs's network requests sent asynchronously; `start_async` / `response_received_async` drive the SSPI generator with awaits (the sync methods run the same code polled once) |

The SSPI layer wraps sspi-rs (`Negotiate`, with NTLM and Kerberos, and a blocking KDC client) and, on Windows,
the system SSPI, through the shared crate [`system-sspi`](../common/system-sspi) (also for the current user,
whom `Credentials::with_current_logon` captures). An anonymous login needs neither: `anonymous` holds the two
constant tokens of its NTLM exchange. Steps of Kerberos and Negotiate may block on the KDC with either library, and with
the system's any login may wait for another one of the same account, already when its context is made
(`Credentials::may_block`). So the Tokio driver does all of that on a blocking thread; the futures driver uses the async
steps instead, which still block with the system's library.
`KdcClient` reaches the KDC over TCP or UDP; KDC proxy URLs need an HTTP client: ironsmb-tokio's
`KdcNetworkClient` (rustls with aws-lc-rs), or `fetch` in the browser.

## ironsmb-tokio

- `Connection`: one TCP connection, a reader task and a fair writer lock. Requests get message ids in order
  and wait for credits; responses (single or compound, plain or encrypted) are verified, matched to their
  request by message id and delivered through a oneshot channel. Interim `STATUS_PENDING` responses are
  skipped, unsolicited oplock breaks are ignored. The client asks for credits up to a target balance, and
  fails a request that needs more credits than the server will ever grant instead of waiting forever.
- `Client` (connection + negotiation), `Session` (keys, signing and encryption policy), `Tree` (share,
  encryption, VALIDATE_NEGOTIATE_INFO), `File` (handle; pipelined reads and writes in negotiated-size chunks).
- Reauthentication: a `Session` keeps its credentials. A request that fails with
  `STATUS_NETWORK_SESSION_EXPIRED` reauthenticates (once, however many requests failed at the same time; new
  requests wait meanwhile) and is sent again. The session keys do not change.
- Cancel: a request whose future is dropped before its response arrives is cancelled with SMB2 CANCEL, using
  the `AsyncId` of its interim response when it got one.
- Timeouts: each request has a deadline among the state of its connection, put off when a request with a lower
  message id is answered. A request that waits for something else than the server (`Request::waits`) has none;
  `rpc` times its exchanges itself.
- `DfsResolver`: referral requests over `IPC$` and one session per server, following links until a share
  that is not DFS, or the DFS root itself, holds the path. A first component that answers a DC referral is a
  domain (kept in a DomainCache with its DCs): the root referral goes to one of its DCs, and the root target
  it names starts the walk. A ReferralCache maps the consumed prefix of each referral (lower case) to its
  targets, until its time to live; the longest live prefix of a path skips the referral round trip. Every
  target is a candidate: the first whose share answers wins and becomes the entry's hint.
- `rpc`: DCE/RPC over a named pipe with `FSCTL_PIPE_TRANSCEIVE` and reads, for `Session::list_shares`.
- Oplocks and leases: opens granted one are registered with their connection. The reader task matches break
  notifications (`MessageId` 0xFFFFFFFFFFFFFFFF) to them by `FileId` or lease key, updates their state and
  sends the acknowledgment from a spawned task; a break that arrives before its CREATE response reached the
  caller is kept for a moment. A `Tree` remembers the leases its opens hold on directories (by path, weakly):
  a lease request below one of them carries it as `ParentLeaseKey`.
- Durable handles: a durable `File` keeps what its CREATE asked for (path, options, `FileId`, `CreateGuid`);
  `Tree::reconnect` sends it back with a reconnect context and the lease key. A `File` holds its binding (tree,
  `FileId`, oplock record, durable handle) in a shared slot that its tree registers when the open is durable;
  a request failing with the session's last connection makes the tree `recover` (one reconnection per tree, behind
  an async mutex, in a task that outlives the caller), which reclaims every registered slot on the new tree and rebinds it, then the request goes
  again with the new binding.
- Multichannel: a `Session` keeps its channels, each a `Client` with its own signing key (the encryption keys
  are the session's), and picks the next open one for each request. Binding runs a SESSION_SETUP with the
  BINDING flag through the connector's `SessionSetup::bind`, signed with the session's key; the channel key
  comes from the new authentication (and, on 3.1.1, the new connection's preauthentication hash). The
  channels share one break registry, so a break reaches the open whatever connection it arrives on.
  Each channel carries its link speed and a count of requests in flight, from which the session picks the
  least loaded. The session's `ChannelSequence` goes in the Status field of every SMB 3.x request (multichannel
  or persistent handles): `send_inner` counts a lost channel once and resends a request that failed with its
  connection on another channel, flagged as a replay (`Session::replays` decides which requests may go twice).
- Cancel ordering: the CANCEL of a dropped request is queued and written before the next request, so a
  cancelled CHANGE_NOTIFY cannot be completed by what a later request changes.

- `kdc_proxy` (feature `kdc-proxy`): `KdcNetworkClient`, an MS-KKDCP client (HTTP/1.1 POST over rustls) with
  `KdcProxyOptions` (extra CA, `exclude_system_roots`, timeout, response cap). From the blocking SSPI thread it
  runs the request on the runtime and waits; as an `AsyncNetworkClient` it is awaited.
- `quic` (feature `quic`): SMB over QUIC. A quinn client endpoint per connection (TLS 1.3, ALPN `smb`, a
  10 s keep-alive) opens one bidirectional stream, which `Client::connect_stream` runs on like a TCP stream
  (the Direct TCP framing is kept). The test server's `serve` is generic over the stream, so its QUIC
  endpoint (`Server::with_quic`) hands each connection's first stream to the same loop.

## ironsmb-async

The client over `futures` I/O. `Connection::new(stream)` returns a handle and a `Driver` future: the driver
splits the stream, writes the frames queued by the requests (an unbounded channel) and dispatches each frame read
to the request waiting for it (a oneshot per message id). Requests take message ids and credits under one lock and
queue their frame under it, so they leave in order; a request short of credits waits for the next response. A
dropped request queues its CANCEL; a dropped `File` queues its CLOSE without waiting. Nothing spawns, sleeps or
blocks, so the client runs on any executor and in a browser (`Connection::new_local` for a stream that is not
`Send`). `Pipe` adapts a named pipe to `AsyncRead + AsyncWrite` with one READ or WRITE per call.

## ironsmb-proxy

`Relay` is sans I/O: frames in, frames out (`Output`), with the trees, opens and pending requests it saw, so a
`Filter` gets the share and path of each request. A denied request that is not signed goes to the server as an
ECHO with the same message ID and credit charge, and its response becomes the client's error response, so both
sides keep one message sequence and one credit count; a denied signed request ends the connection, since only the
two endpoints can sign. `Terminator` is the client side of a terminated connection, sans I/O too: it negotiates,
authenticates (an `Authenticator`), verifies, decrypts, signs and encrypts, and yields the other requests as
`Call`s that `reoriginate` makes again with `Session::request_raw` of ironsmb-tokio, one task per call (one per
related chain), with an interim response after half a second. A named pipe that a `PipeInterceptor` takes has its READs,
WRITEs, transceives and peeks answered from two bounded channels to its service (`pipe.rs`); its CLOSE still goes to the
server, once the service ended. A READ that waited at the server from before is cancelled first, and the service starts
after that, so that nobody else reads the server's pipe. See the crate's README for what a relay sees at
each protection level.

A socket that is closed before everything was read, or that gets something afterwards, resets the connection and drops what
is still on its way. So whoever ends a connection after a write that nobody answers ends its sending half, and reads until the
peer closes too, as long as something moves (five seconds at most without anything, thirty in all): the relay in both
directions, the terminated session once the calls that the server answers by itself are answered (those that wait for others
are cancelled), and the test server, which also waits for a QUIC client to close the connection. Once the client left and the
server answered every request, the relay does not wait for the server to close; it cannot tell when the client sent anything
encrypted. The clients need none of this: every request gets an answer, and the connection stays
until a dropped `File` has that of its CLOSE.

## ironsmb-server

A test server: a Tokio listener, one task per connection processing its requests in order, plus a lock
table shared by the connections. A blocked LOCK stays pending in its connection, which tries it again each
time a lock is released. Two more shared tables work the same way: change notifications (a broadcast of the
changes made through the server, buffered by each watching handle) and oplocks and leases (a CREATE that has
to wait for breaks stays pending; break notifications reach the holder's connection through a channel). Directory
leases live in the same table: a change to an entry (create, delete on close, rename, size or attributes) breaks
the read caching of the directory's leases, except the one the changing open names as its parent. Durable opens of a connection that ends move to a fourth table until they are
reclaimed, broken or expired. Sessions live in a fifth table, as multichannel binds them to more than one
connection: a connection works on them while it handles a frame, and each open records the connection that
holds its locks and oplock, which another channel takes over when that connection ends. Named pipes of `IPC$` are pluggable (`ServerConfig::with_pipe`, a `PipeHandler` per open, message mode):
`srvsvc` is built in, `EchoPipe` serves tests. A READ on a pipe with no message gets an interim response and
waits in the connection's pending pipe reads, which the loop completes once the handler has a message (after
the client's next write, for request/response RPC), on CANCEL, or with `STATUS_PIPE_BROKEN` when the handle
closes. It negotiates
every dialect (with configurable signing algorithms, ciphers and compression algorithms), authenticates users with the sspi-rs
Negotiate acceptor (NTLM, and Kerberos with a service key), signs and encrypts per session or per share, and serves directories with
`std::fs`, confining paths to the share. It exists so the client can be tested end to end in CI without a
Windows or Samba server; `ironsmb-testsuite` drives both against each other, and against real servers.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[MS-FSCC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/
[IronRDP]: https://github.com/Devolutions/IronRDP
[picky]: https://github.com/Devolutions/picky-rs
[MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/
