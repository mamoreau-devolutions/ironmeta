# Architecture

ironssh follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. The [C# implementation](../dotnet/ironssh/README.md) has the same layers, and its
README lists the differences.

```text
ironssh (meta) ──► ironssh-tokio ──► ironssh-connector ──► ironssh-crypto ──► ironssh-pdu ──► ironssh-core
                                            │                    │
                                            └──► sspi-rs         └──► picky, RustCrypto
```

- `ironssh-core`: `ReadCursor` / `WriteBuf` (big-endian), the `Encode` / `Decode` traits, and the SSH data
  types of RFC 4251: `NameList` (validated, with the RFC 4253 negotiation rule) and `Mpint` (minimal two's
  complement, no arithmetic).
- `ironssh-pdu`: the messages of the three SSH layers, the version exchange, and the binary packet framing
  (length, padding, MAC bytes).
- `ironssh-crypto`: key exchange methods, host key and user key algorithms (with picky), packet ciphers and
  MACs, and the key derivation of [RFC 4253] section 7.2.
- `ironssh-connector`: a sans-I/O state machine for the transport (algorithm negotiation, key exchange,
  rekeying), user authentication, and the connection layer (channel IDs, windows, requests).
- `ironssh-tokio`: the TCP transport and the session API, and the proxy.
- `ironssh-async`: the client over any `futures` stream, without a runtime; `ironssh-web` puts it in the browser.
- `ironssh-sftp`: SFTP version 3 messages, and `SftpServer`, a sans-I/O server that keeps the handles
  and leaves the work to a `FileSystem` (one in memory for tests). Handles are 4-byte counters, so they can
  be recognized and freed without asking the file system; an unknown packet type is answered by its id.

## ironssh-pdu

- Every message is a struct implementing `Encode` and `Decode`, including its message number byte; most are
  declared with the crate-private `ssh_message!` macro from their fields' wire types. `Message` dispatches on
  the number.
- Numbers 30 to 49 and 60 to 79 change meaning with the negotiated key exchange method and the current
  authentication method. `Message` cannot know which, so it returns them as `RawMessage`, and the connector
  decodes them with the type it expects (`KexEcdhReply`, `UserauthPkOk`, ...). The key exchange messages with
  the `Q_C` / `K_S, Q_S, signature` layout cover ECDH, curve25519 and the post-quantum hybrids.
- Requests and channel types the crate does not know (`gssapi-keyex`, `keepalive@openssh.com`,
  `auth-agent@openssh.com`, ...) keep their name and undecoded data, so they round-trip and can be handled
  above.
- `packet` frames plaintext packets: `Framing` holds the block size, MAC length and whether `packet_length`
  counts towards the alignment (not with AEAD ciphers and EtM MACs). The caller supplies the random padding,
  so the crate needs no random number generator; the crypto layer encrypts, decrypts and checks the MAC around
  it. `decode_packet` reports an incomplete packet as a "not enough bytes" error, for streaming.
- The exchange hash covers the identification lines and the `KEXINIT` payloads exactly as sent: keep the raw
  bytes rather than re-encoding the decoded structures.
- Text fields are `String` and must be UTF-8; binary fields (keys, signatures, data) are `Vec<u8>`. Decoding
  copies into owned values.

## ironssh-crypto

- A key exchange method is a value the connector drives with messages: `Curve25519::client_finish` takes the
  `Transcript` (`V_C`, `V_S`, `I_C`, `I_S` as raw bytes) and the server's reply, and returns the host key
  and a `KexOutput` (`K`, `H`, the hash function). Checking the host key against known hosts is left to the
  caller. `server_reply` is the server side, for the test server and the proxy.
- `SharedSecret` stores `K` already in its wire encoding, because the exchange hash and the key derivation
  both take it that way, and because the methods differ: an `mpint` for curve25519 and ECDH, a `string` for
  the post-quantum hybrids. Secrets and derived keys are `Zeroizing` and their `Debug` output is redacted.
- Host key and signature blobs are parsed here with `ironssh-core` and handed to picky as keys
  (`PublicKey::from_ed_encoded_components`, `from_rsa_components`), a two-field parse that does not need
  picky's SSH key parser.
- User keys (`UserKey`) do use picky's `ssh` feature: it reads OpenSSH private key files, encrypted ones
  included (bcrypt-pbkdf), and signs. ECDSA signatures come from picky in DER and are rewritten as the two
  `mpint`s of RFC 5656. RSA keys sign with `rsa-sha2-512` when the server lists it in `server-sig-algs`,
  else `rsa-sha2-256`; never SHA-1.
- The signature algorithm must be the negotiated one: an `rsa-sha2-512` blob is refused when `rsa-sha2-256`
  was negotiated, and SHA-1 `ssh-rsa` signatures are refused outright.
- Randomness comes from `getrandom`; `Curve25519::from_secret_bytes` makes tests deterministic.

## ironssh-connector

- `ClientConnector` is one state machine for the whole client connection: `receive` takes the server's bytes,
  `take_output` gives the bytes to write, `poll_event` the `Event`s (key exchange done, banner,
  authenticated, channel events). Every error is fatal to the connection.
- The identification line and the first `KEXINIT` are queued by `new`, before anything is received. The
  `KEXINIT` payloads are kept as sent for the exchange hash.
- While a key exchange runs, only transport messages (1 to 4, 20 to 49) go out; anything else (a channel
  open, a request) waits in a queue and is sent, in order, once the server's `NEWKEYS` arrives. Channel
  data is not queued there: it stays in its channel's pending buffer, so the application's writes keep their
  backpressure during the exchange, and every channel is flushed after the queue.
  A server `KEXINIT` outside a key exchange starts a rekey; `rekey()` starts one from the client. The
  host key must stay the same across rekeys, and the session identifier is the first exchange hash.
- Strict key exchange (`kex-strict-*-v00@openssh.com`): when both sides announce it, sequence numbers reset at
  each `NEWKEYS`, and any message other than the key exchange's own during the first one is an error. Only the first
  `KEXINIT` announces it, and it holds for the whole connection.
- The queue of a key exchange holds 1 MiB at most, on both sides: a peer that never ends the exchange and goes on asking
  would fill the memory with the answers. The server's `SSH_MSG_DISCONNECT` does not wait there, since nobody waits for the
  end of the exchange then.
- Authentication starts with `none` to learn the server's methods, then tries the configured methods in
  order among those it accepts (by default `publickey`, `password`, `keyboard-interactive`). `publickey`
  sends each key signed right away, without first asking whether the server would take it. `keyboard-interactive` answers hidden prompts with the password and echoed
  ones with the user name; a password change request moves on to the next method.
- `gssapi-with-mic` ([RFC 4462]) offers the Kerberos mechanism only and is not in the default list. The
  connector stays sans-I/O: when it needs a context token it emits `Event::GssapiStep` with the server's token
  and waits for `gssapi_step(token, mic)` (or `gssapi_failed`, which moves on to the next method). The MIC is
  over `gssapi_mic_data()` (session identifier, user, service, method).
- Keys held elsewhere (`Credentials::external_keys`, an SSH agent's) follow the same pattern: for each one the
  connector builds the `publickey` request, emits `Event::SignRequest` with the data to sign, and sends the
  request once `sign_response` gives the signature (`sign_failed` skips the key). It never sends an unsigned
  query first, so a key the agent will not use costs no round trip.
- `KerberosContext` runs that context with sspi-rs, whose KDC exchanges go through a small blocking TCP/UDP
  client (`std::net`); `step_with` takes another network client, such as that of `ironssh-tokio`, which knows KDC
  proxies. sspi-rs has no `GSS_GetMIC` for Kerberos, so the MIC token
  ([RFC 4121] section 4.2.6.1) is built from the context's key with picky-krb's `MicToken` and keyed checksum:
  sspi-rs always protects per-message tokens with the acceptor's subkey from the AP-REP, so the token carries
  the `AcceptorSubkey` flag and the sequence number the authenticator announced (`next_seq_number`).
- User certificates on the server side: `check_user_certificate` does what sshd does with
  `TrustedUserCAKeys` (CA signature, a trusted CA, validity, the user among the principals, which must not be
  empty) and refuses critical options the caller does not say it honours. `ServerConnector` uses it with
  `ServerConfig::trusted_user_ca_keys` and honours none; in delegate mode the certificate blob reaches the
  application in `AuthAttempt::PublicKey`, for it (a proxy filter) to check the same way.
  The certificate's extensions limit the login as in sshd: without `permit-pty`, `permit-port-forwarding`,
  `permit-agent-forwarding` or `permit-X11-forwarding`, the server refuses that. A proxy filter sees to it itself.
- After a partial success, the client tries the keys and methods refused before again, as OpenSSH does, except the
  keys that the server took; the method that it took comes last. Eight times at most.
- `KerberosAcceptor` is the other side, for the test server and the proxy: sspi-rs's Kerberos server with the
  service key checks the AP-REQ (ticket, authenticator, clock skew, a replay cache shared by the clones of one
  `KerberosAcceptorSettings`) and builds the AP-REP; it needs no KDC, so `ServerConnector` runs it inline and
  stays sans-I/O. sspi-rs has no public `GSS_VerifyMIC` either, so the MIC is checked here: the initiator's
  token with the `AcceptorSubkey` flag, its checksum recomputed with the context key and compared in constant
  time. The verified principal is the login (`AuthAttempt::GssapiWithMic` in delegate mode, else
  `ServerConfig::kerberos_principals`); user-to-user Kerberos is refused.
- Automatic rekeying: the connector counts the payload bytes of non key exchange messages both ways and
  starts a key exchange past `Config::rekey_after_bytes` (1 GiB by default, as [RFC 4253] section 9
  suggests). Time-based rekeying is left to the application (`rekey`), since the connector has no clock.
- Host key rotation (`hostkeys-00@openssh.com`, with `Config::update_host_keys`): the server's first list
  after the login is parsed (unsupported types and certificates dropped), the keys besides the key exchange's
  are sent back in `hostkeys-prove-00@openssh.com`, and each signature (over the session identifier and the
  key; SHA-2 only for RSA) must verify before `Event::HostKeys` reports the whole list; one bad proof
  discards it, as OpenSSH does. The connector has no file to update: the application records the keys.
  `ServerConnector` lists `host_key` and `extra_host_keys` after a login (not in delegate mode) and signs
  for them.
- Global requests get their answers in order (`Event::GlobalRequestResult`). Some servers answer those they do not know
  with `SSH_MSG_UNIMPLEMENTED`: the connector keeps the sequence numbers of its requests, and takes that for a refusal.
  After a successful `tcpip-forward` the connector accepts the server's `forwarded-tcpip` opens for that bound port, as
  `Event::ForwardedChannelOpened` on an already open channel, and refuses other ports and channel types.
- Channels: the client grants 2 MiB of window and tops it up when half is used (as data arrives, or as the
  application reports it consumed with `consume` when `auto_window_adjust` is off); outgoing data is split to
  the server's maximum packet size and queued while its window is exhausted, and EOF goes out after the
  queue drains. Requests from the server with `want_reply` (keep-alives) are refused; `exit-status` and
  `exit-signal` become events. The channels that the server opens are refused unless the client asked for them (a
  forwarding, X11, an agent), and so are its global requests, except the list of its host keys.
- `control_output_len` counts the output besides channel data. Data waits for the peer's window, but nothing holds the
  answers to a server that asks without reading them: the drivers read no more while 4 MiB of them wait.
- What takes no window could pile up in the client's events: data without a byte gives none, the end of the data and the exit
  status are told once per channel, and banners are dropped after 1 MiB of them, and after the login.
- The host key check is a policy in the configuration (`AcceptAny` for tests, SHA-256 fingerprints, or
  `KnownHosts`). The connector parses `known_hosts` text it is given and never reads files: loading the
  file, and asking the user about an unknown or changed key, belong to a higher layer.
- `ServerConnector` (`server.rs`) is the server side of the same machinery, kept to what tests and the proxy need: it
  reuses `negotiate`, `PacketLayer` and the crypto crate (`EcdhExchange::server_reply` for every method,
  and the first host key that signs with the negotiated algorithm), so a client bug and a server bug in shared code would cancel out only there;
  the live tests guard against that. Messages written during a key exchange wait in a queue, channel data
  waits for the client's window, and `close` sends EOF and CLOSE only once queued data is out. Exec,
  subsystem and `direct-tcpip` channels and `tcpip-forward` requests are reported as events, and channels it
  opens (`open_forwarded`, `open_agent`) hold their data until the client confirms them; the application (the tests' harness)
  produces their output, so the server has no processes, sockets or files of its own. The client's answers to its channel
  requests are events too (`ServerEvent::ChannelRequestResult`).
- `LoginSlots` counts the connections that are not logged in yet. It is shared by the clones of a `ServerConfig`; a connector
  takes a slot when it is created and gives it back at the login, or when it is dropped, so no I/O layer can forget it.
  The [limits](README.md#limits-against-hostile-peers) are all listed in the README.

## ironssh-tokio

- `proxy::relay` owns both connectors and both streams in one task, like the client driver, and maps
  channels by pairs (client-side number, upstream number); the client side's numbers are what the filter
  sees. A client channel is confirmed only once its upstream twin is open, and a request is answered with
  the upstream answer, so the client sees the real server's decisions unless the filter refuses first.
  `auto_window_adjust` is off on both sides: server data is credited upstream once the client side's queue
  for that channel (`ServerConnector::queued_len`) is under 1 MiB, and client data is credited to the client
  once the upstream queue (`ClientConnector::pending_data`) is under 1 MiB. A side with a large window has nothing queued
  for it: what waits for the connection itself (`output_len`, and what the relay has not written) counts too. Neither do the
  SFTP requests that the filter refuses reach the upstream queue: their answers hold the client back instead.
- Requests need no window. The relay reads nothing more from a side that leaves 16 MiB of output unread, nor from the client
  while as much waits for the server, where its requests go. It remembers the requests that wait for an answer, and
  disconnects a client with more than 1024 of them.
- The upstream connection exists only after the filter accepts a login, and the client's login is answered
  with the upstream outcome. Until the upstream login succeeds, any upstream error (I/O, refused
  credentials, a failed Kerberos step) is turned into a refusal of the client's attempt and dropped with the
  upstream connection, so a client may try again; afterwards errors end the session. The upstream login's
  Kerberos steps reuse the client driver's `gssapi_step` (with its KDC proxy network client), and agent
  signatures go to `Upstream::agent`.
- SFTP inspection parses packets only on channels whose `sftp` subsystem request was let through. Client
  bytes are re-framed packet by packet, so a refused request can be answered by the proxy and removed from
  the stream; a client stream that does not parse closes the channel (fail closed). Responses are parsed
  for the filter but passed on byte for byte, and inspection stops (not the data) if they do not parse.
- `PolicyFilter` puts a declarative `ProxyPolicy` in front of any filter, so the common rules need no code:
  channel types, `exec` commands, subsystems, `env` names, `direct-tcpip` destinations and `tcpip-forward`
  binds as wildcard allow lists, and `SftpPolicy` (read-only, roots). Hosts and ports are matched apart, at the last colon of the
  pattern, since an IPv6 address has colons too. It fails closed where it can: unknown
  channel types and requests are refused under `deny_all` (window changes, signals and keepalives always
  pass), commands with line breaks never match, and SFTP extensions it cannot decode are refused once any
  SFTP restriction is set. Under roots, SFTP paths are checked lexically (relative ones only against
  a configured home), and paths and link targets with a `..` are refused: past a symbolic link the client
  made, or once a link is moved, only the server knows where it leads (`REALPATH`, always let through,
  tells). Links are not followed, so roots confine names, not what a link already under them points to. Paths are
  compared as bytes, the same the server gets: decoded as text, two names that are not UTF-8 could be one to a rule.
  Socket patterns do not match a path with `..` either. Handle operations (read, write, readdir) are judged at the open.
- Agent channels from the server have no session in the protocol; they go back through the client
  session that last asked for agent forwarding.
- When one side leaves, what is queued still goes to the other one, however slow it is: it has two minutes in all, but
  not five seconds without any progress. What waits for a window of that side goes out as it opens it. The Tokio and C#
  clients close within the same limits. After the last write they and the proxy only end their sending half, and read until
  the peer closes too: a socket that is closed before resets the connection, and drops what is still on its way.
  `ironssh-async` has no timer of its own: given one (`Connection::run_with_timer`, as in the web client), it waits for
  windows within the same limits, and otherwise drops what waits for them. Its stream sees to the closing, as a WebSocket does.
- One spawned task per connection owns the stream and the `ClientConnector`. `Client` and `Channel` send it
  commands over an unbounded channel, with a oneshot for each reply; it `select!`s between commands and
  reads. It takes up to 64 commands that already wait before it writes, so small messages share a write.
- After authentication the task never blocks on a write: it keeps the connector's output in a buffer and
  `select!`s between commands, reads and partial writes (on the halves of `tokio::io::split`), so a server
  that stops reading until it can send cannot deadlock the connection.
- Each channel has its own event queue, so a slow reader of one channel does not hold up the others. The
  driver turns the connector's `auto_window_adjust` off and credits the window (`ClientConnector::consume`)
  as `Channel::next_event` or `ChannelStream` hands data to the application, so a queue never holds more than
  the 2 MiB window. Write acknowledgements are held while more than 256 KiB waits for the server's window,
  or more than 1 MiB for the connection, where a server with a large window leaves it.
- During authentication the driver answers `Event::GssapiStep` itself: it builds a `KerberosContext` from
  `Config::kerberos` and runs each step on `spawn_blocking`, since the steps talk to the KDC. A context error
  abandons the method, and is reported instead of the bare authentication failure if nothing else succeeds.
  The context is of sspi-rs or of Windows' SSPI (the workspace's `system-sspi`, which only Windows builds), as
  `KerberosSettings::checked_backend` says. It is made on that blocking thread too: Windows may wait there for another
  login of the same account. `ironssh-async`, without a runtime, starts a thread for each step of Windows. The current
  user is captured with the settings, so threads and later connections do not matter.
- It answers `Event::SignRequest` with the `Agent` given to `connect_with_agent` (whose identities were
  appended to the external keys), or with `sign_failed` when there is none or the agent refuses.
- Local port forwarding: `Client::open_direct_tcpip` opens a `direct-tcpip` channel, and `forward_local`
  accepts on a `TcpListener` and joins each connection to its own channel with `copy_bidirectional` over a
  `ChannelStream`, so EOF passes both ways and the window follows what the socket takes. A channel the server
  refuses only drops that connection. (Windows OpenSSH confirms a channel to a closed port, then closes it.)
- X11 forwarding: `forward_x11` makes a random fake cookie for `x11-req` and joins each `x11` channel the
  server opens to the local display (the Unix socket of `:N`, else TCP port 6000 + N). The X client's
  connection setup is read first and its cookie, which must be the fake one, is replaced with the real one
  (`rewrite_x11_setup`, sans-I/O in the connector), so the real cookie never leaves the client. The client
  connector accepts `x11` channels only after an `x11-req`; `ServerConnector::open_x11` is the server side.
- Dynamic port forwarding: `forward_dynamic` reads a SOCKS5 (`CONNECT`, no authentication) or SOCKS4/4a
  handshake on each accepted socket (`socks.rs`), opens a `direct-tcpip` channel to the named destination
  (host names go to the server unresolved), answers the handshake with the outcome, then joins the two like
  local forwarding.
- Remote port forwarding: `Client::forward_remote` gives a `RemoteListener` (bound port, `accept` of
  channels; dropping it sends `cancel-tcpip-forward`); the driver routes each forwarded channel to the
  listener of its port and closes it if that listener is gone. `forward_remote_to` joins each one to a new
  TCP connection to a local target.
- SFTP (`SftpClient`, on the `sftp` subsystem): after the version exchange, a writer task assigns request
  ids and registers each reply sender before the request leaves, and a reader task hands each response to
  its sender, so any number of requests from any clone run at once. Separate tasks keep reading while a
  write waits for window. `read_file` / `write_file` keep 16 requests of 32 KiB in flight; a short read is
  completed with a read of the rest before the next queued one is used. A status other than OK is
  `TokioError::Sftp`.
- SFTP names and paths are `SftpPath`, the bytes of the wire: version 3 names no encoding, and on Unix a file may have a name
  that is not UTF-8. Methods take `impl AsRef<[u8]>`, so text works as before, and `join` puts a listed name behind its
  directory. `Display` escapes what is not UTF-8 (`caf\xE9`) so that no two names are shown alike; it is not for sending.
- `Channel::request` with `want_reply` waits for the answer and keeps the events that arrive meanwhile for
  `next_event`. Dropping a `Channel` closes it; the connection ends when the last handle is dropped.
- Errors that end the connection reach the authentication caller directly and later callers as
  `TokioError::Closed`.

[IronRDP]: https://github.com/Devolutions/IronRDP
[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
[RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462
[RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121
