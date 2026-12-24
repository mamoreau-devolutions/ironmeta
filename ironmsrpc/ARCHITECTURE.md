# Architecture

ironmsrpc follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. `ironmsrpc-core`, `ironmsrpc-ndr` and `ironmsrpc-pdu` are
implemented; the layers above them are planned.

```text
ironmsrpc (meta) ──► ironmsrpc-tokio ──► ironmsrpc-dcom ──► ironmsrpc-connector ──► ironmsrpc-pdu ──► ironmsrpc-ndr ──► ironmsrpc-core
                            │                                        │
                            └──► ironsmb (named pipes)               └──► sspi-rs
```

- `ironmsrpc-core`: `ReadCursor` / `WriteBuf` (with the alignment helpers NDR needs), the `Encode` / `Decode`
  traits, `Uuid` and the errors.
- `ironmsrpc-ndr`: NDR20 and NDR64 transfer syntaxes. Interface crates (for example the SAMR, LSA or
  service control manager interfaces) build their stubs on it. See [NDR marshaling](#ndr-marshaling).
- `ironmsrpc-pdu`: the connection-oriented PDUs, presentation contexts, bind time feature negotiation and
  `sec_trailer`. See [PDUs](#pdus).
- `ironmsrpc-connector`: a sans-I/O state machine for the association: bind (with multiple presentation
  contexts and bind time feature negotiation), the SSPI exchange, signing and sealing of request and response
  bodies, fragmentation and reassembly, call ID tracking.
- `ironmsrpc-dcom`: [MS-DCOM] on top of the association: the `ORPCTHIS` / `ORPCTHAT` headers that start
  every DCOM call, object references, and sans-I/O sequences for activation (`IRemoteSCMActivator` on the
  endpoint mapper port), OXID resolution (`IObjectExporter`), `IRemUnknown` (QueryInterface, reference
  counting) and pinging. DCOM interface crates (the WMI interfaces of ironwmi, for example) use it.
- `ironmsrpc-tokio`: transports and the endpoint mapper, and the DCOM client: connections to the object
  exporters that activation returns, and the background pings that keep remote objects alive.
- `ironmsrpc-async`: the runtime-agnostic client over `futures` I/O, one call at a time, no spawning or timers,
  cancel-safe (it buffers what it reads and writes, and abandons a dropped call at the next operation);
  `jmux` multiplexes TCP channels over one Devolutions Gateway connection. See [Gateway and browser](#gateway-and-browser).
- `ironmsrpc-web`: the WebAssembly bindings of `ironmsrpc-async` for browsers.
- `ironmsrpc-server`: an RPC server for tests (sans-I/O `ServerConnection`, NTLM and SPNEGO acceptance,
  endpoint mapper, dispatch to `Service`s), with a Tokio driver for TCP and RPC over HTTP.
- `ironmsrpc-proxy`: the sans-I/O `Relay` and its `Filter`, the Tokio `relay` driver and `reoriginate`
  (terminate and re-originate with injected credentials), `reoriginate_streams` and `reoriginate_to` (the
  outbound association bound at the client's first call: by a binder over a stream, or by the caller's
  connector over any transport, given the verified `ClientIdentity`).

## NDR marshaling

One set of Rust types describes the IDL types, and an `NdrSyntax` value picks NDR20 or NDR64 at run time, so
an interface crate writes each stub once and the connector uses whichever transfer syntax the bind accepted.
The differences between the two (counts and pointers of 4 or 8 bytes, 16- or 32-bit enums, the trailing padding
of NDR64 structures and the alignment of NDR64 union arms) live in `NdrEncoder` / `NdrDecoder` and the macros.

Every type is marshaled in three parts, as in MIDL and Samba's PIDL:

1. **Conformance**: the maximum count of a conformant array, which NDR moves to the front of the outermost
   structure that ends with it. A structure writes the conformance of its members before itself.
2. **Inline**: primitives, the referent IDs of pointers, array elements.
3. **Deferred**: the referents of embedded pointers, after the whole construct, in pointer order, depth first.

A top-level parameter is all three in a row (`write_value` / `read_value`), which also puts the referent of a
top-level pointer right after its referent ID. Structures and unions get the three methods from `ndr_struct!`
and `ndr_union!`, declarative macros rather than a derive so that the crate has no proc-macro dependency.

Decoding cannot know a referent before the deferred phase, so pointer types decode a `Default` placeholder
inline and fill it afterwards; full pointers keep their referent ID between the two phases and share referents
through a table in the decoder. Counts read from the wire are bounded by the remaining input before anything
is allocated.

## PDUs

A `Pdu` is the common header fields that vary (`pfc_flags`, `call_id`), a `PduBody` per packet type, and an
optional `AuthVerifier` (the `sec_trailer` and the token). Encoding computes `frag_length` and `auth_length`;
decoding finds the `sec_trailer` at `frag_length - auth_length - 8` as [MS-RPCE] 2.2.2.11 requires, then
parses the body before it. The PDU layer stays a codec:

- The stub data of request, response and fault PDUs includes the authentication padding, because sealing
  encrypts the stub and the padding together; the connector computes the padding (`AuthVerifier::pad_length_for`)
  and signs or seals the encoded bytes in place, using the exported header offsets.
- Fragmentation and reassembly, `alloc_hint` bookkeeping and call IDs are the connector's.
- Bind time feature negotiation is a presentation context like the others; `ContextElement` and
  `ContextResult` have constructors and accessors for its bitmasks.

## Connector

`ironmsrpc-connector` is sans-I/O: the caller moves bytes, the connector says what to send.

- `Binder` runs the bind. `start` returns the bind PDU; `step` takes each answer and returns `Send` (PDUs to
  send, the last of which is answered) or `Done` with the `Association` and, for three-leg NTLM, the auth3 PDU to
  send (which the server does not answer). The bind offers the first interface twice, NDR20 then NDR64, as
  Windows does, plus one bind time feature negotiation context; the association keeps NDR64 when accepted.
  Windows treats the contexts of one bind or alter_context as alternatives and accepts at most one
  ([MS-RPCE] 3.3.1.5.6), so every other interface gets an alter_context of its own once the authentication is
  done (sent after the auth3, unauthenticated: the association's security context covers it).
- Authentication goes through the `SecurityProvider` trait (token exchange, token size, protect, unprotect);
  `SspiProvider` implements it with sspi-rs (NTLM, Kerberos, SPNEGO, with `KdcClient` reaching the KDC over TCP
  or UDP) and the tests use a mock. The provider gets each PDU split into header, body (stub and padding),
  `sec_trailer` and token ([MS-RPCE] 3.3.1.5.2.2): NTLM always signs the header and trailer, Kerberos and SPNEGO
  only when header signing (`PFC_SUPPORT_HEADER_SIGN`) was negotiated. Sealed PDUs go through `EncryptMessage`;
  signed-only ones (`PKT_INTEGRITY`) through `EncryptMessage` with read-only buffers for NTLM, and through
  `MakeSignature` / `VerifySignature` (an RFC 4121 MIC token over the `Data` buffers) for Kerberos and SPNEGO.
  The test server's `SspiAcceptor` does the same.
- `security_provider` makes the provider that `Credentials::backend` names: `SspiProvider`, or on Windows
  `SystemProvider`, which calls Windows' own SSPI through the `system-sspi` crate. The choice is made at run time
  (`SspiBackend`), sspi-rs unless the caller says otherwise. What the system's library cannot do, such as
  the URL of a KDC (it takes that of a KDC proxy) or another system than Windows, is an error and never a change of library. The current user is that of the
  thread that calls; `DcomClient` and `ProxyAuth` capture it when they are made, as their logins run on other threads
  later. Windows' Negotiate sends raw NTLM messages, without SPNEGO, when only NTLM can do: `SspiAcceptor`
  accepts both.
- `Association::request` assigns the call ID, splits the stub into fragments that fit `max_xmit_frag` (a
  multiple of 16 bytes when protected, so that only the last fragment is padded), and protects each fragment in
  place. Fragments carry sequence numbers and are sent in order.
- On a protected association, requests end with a verification trailer ([MS-RPCE] 2.2.2.13), as Windows
  clients send it: the header signing offer on the first request, the presentation context on the first request
  of each context, and the request header on every request when the header is not signed. Binds and the
  unauthenticated alter_contexts are not protected; the server compares the trailer with what it received, so a
  context or header signing offer changed on the way fails the call (Windows answers `ERROR_ACCESS_DENIED`). The
  trailer goes whole into the last fragment. `ironmsrpc-server` checks it the same way and removes it.
- `Association::receive` takes one PDU: it verifies and unseals responses (an unprotected response on a
  protected association is rejected as a downgrade), reassembles fragments per call ID, and reports faults,
  alter_context answers and shutdown. Faults are verified when they carry a verifier, and reported either way.
- `epm` holds the endpoint mapper client: towers and `ept_map`, whose parameters are marshaled one by one (a
  parameter list is not a structure: conformance is not hoisted).

## DCOM

`ironmsrpc-dcom` builds and reads the stubs of the DCOM calls; the connector carries them. `OBJREF` and
`DUALSTRINGARRAY` are hand-marshaled byte layouts (`ObjRef`); everything else is NDR20 through `ndr_struct!`.
Parameter lists are marshaled one parameter at a time with `NdrEncoder::write_value`, and `ORPCTHIS` /
`ORPCTHAT` frame every ORPC call (`orpc_request`, `OrpcResponse`). The activation properties BLOB is a
`CustomHeader` and properties, each serialized on its own with NDR type serialization version 1; the request
holds `InstantiationInfoData`, `ActivationContextInfoData`, `LocationInfoData` and `ScmRequestInfoData`, and
the response is read by CLSID (`ScmReplyInfoData`, `PropsOutInfo`).

Kerberos may block in `Binder::start` and `step` (sspi-rs calls the KDC through the `NetworkClient`); the Tokio
layer runs those steps on a blocking thread. Its `KdcNetworkClient` serves KDC proxy URLs ([MS-KKDCP]): it spawns
the HTTP(S) POST on the runtime and waits for it on that blocking thread; the sans-I/O connector's `KdcClient`
only speaks TCP and UDP.

## Tokio driver

- `Transport` carries whole PDUs: `StreamTransport` (TCP, any byte stream) reads the header and then
  `frag_length` bytes; `PipeTransport` (feature `smb`) writes each PDU to an ironsmb named pipe and splits what
  it reads on `frag_length`.
- `Transport::split` gives a reading and a writing half. `RpcClient<T>` runs the `Binder` on them
  (authenticated steps on `spawn_blocking`), then hands the reading half to a task that feeds every PDU to the
  `Association` and routes each response or fault to the call waiting for its call ID. Calls run
  concurrently: a call protects its request and queues its fragments under one lock, and a writer task writes
  the queue, so that the fragments of two calls never interleave and the NTLM sequence numbers go out in order.
  Calls are cancel-safe: a call whose future is dropped (a timeout) is written whole all the same, and then
  abandoned (`Association::orphan`): its answer is discarded and, when the bind negotiated
  `KEEP_CONNECTION_ON_ORPHAN` ([MS-RPCE] 3.3.1.5.10), an orphaned PDU tells the server. The bind sets
  `PFC_CONC_MPX`, as Windows clients do: without it Windows answers a second outstanding request with
  `nca_s_proto_error`. A response over `MAX_STUB_SIZE` fails its own call only, which is then abandoned the same
  way. When the client is dropped, what is left to write has 10 seconds, for a server that no longer reads.
  When the connection fails, every waiting call gets the error. `epm::map_tcp` resolves a
  dynamic port with an unauthenticated `ept_map`.
  Streaming calls (`start_call`, for pipes) hold a sending lock from their first fragment to their last, which
  other calls take to queue theirs, so that no other request's fragment comes between; the association cuts
  the stub data it gets (`request_part`) into whole fragments with an allocation hint of 0 and keeps the last
  one for `finish_request`, which adds the verification trailer. Their responses are not reassembled:
  `Received::ResponsePart` goes to the call fragment by fragment, through a channel of 8: a response that is
  not read stops the reading task, and with it every call of the connection, until it is read or dropped. A
  streaming call's `send` waits until its previous piece is written, so that a slow connection holds the
  sender. A streaming call dropped before its end finishes its request with what it has (the server fails to
  unmarshal it) and is abandoned. ironmsrpc-async's `start_call` does the same one call at a time: the
  `AsyncStreamingCall` borrows the client, and a dropped call or response is settled before the next call.
- The test server's Tokio driver reads PDUs on a task of its own. Operations a `Service` marks as streaming
  (`streams`) reach it as `Event::StreamStart` and `Event::StreamPart` (sans-I/O `ServerConnection`, through
  `set_streaming`); the driver runs `call_streaming` on a blocking thread, with channels of 8 parts each way,
  and sends the response fragments as the service writes them (`start_response`, `response_part`,
  `finish_response`). PDUs of other calls wait until the streaming call ends. `PipeServer` (sans I/O, its
  `write` cannot wait) runs a streaming call on a thread of its own, fed through an unbounded channel, and
  collects what it writes into a shared outbox that `next_message` and each `write` turn into fragments; the
  write of the last request fragment joins the thread, so that the whole response is queued when a waiting
  pipe READ is retried.
- The re-originating proxy has every request streamed by its `ServerConnection`. A call whose stub the filter
  wants is held until its end and made whole, as before; the others go to the server as they come
  (`RpcClient::start_call` on the outbound association), their response back fragment by fragment
  (`start_response`, `response_part`). A denied streamed call reads the rest of its request and faults; one the
  client orphans is dropped on the outbound side too (finished empty and abandoned).
- The terminating drivers ask `Filter::on_client` once, at the first call, with the identity of the
  `ServerConnection` (`client_name`, `auth_type`, `auth_level`, set only once the security context is complete).
  A refused client gets `ERROR_ACCESS_DENIED` on every call and no outbound association. The lazy outbound
  (`Connecting` for `reoriginate_to`, `Lazy` for `reoriginate_streams`) connects at most once: if that fails,
  every call faults, with `NCA_S_UNK_IF` when the server has none of the interfaces, `ERROR_ACCESS_DENIED` when it
  does not take the credentials and `RPC_S_SERVER_UNAVAILABLE` otherwise. The cause goes to the log only, as it may
  name the account.
- `ConnectionConfig::outbound_timeout` limits that connection, and each later alter_context, not the calls.
  `ConnectionConfig::login_timeout` limits the login of the client, in `Server` and in the terminating drivers. A relay
  sees no end of a login: it takes it for done when the server accepted a bind without authentication, or when the client
  went on after the server's answer, as every package but Netlogon has a last leg from the client.
- `http::HttpTransport` is RPC over HTTP v2: the OUT channel is the reading half, the IN channel the writing
  half. Through a proxy it sends `RPC_OUT_DATA` with CONN/A1 and `RPC_IN_DATA` with CONN/B1, then reads the
  HTTP 200, CONN/A3 and CONN/C2; `direct` plays the proxies' part toward the server's `ncacn_http` endpoint
  (legacy server response, CONN/A2, CONN/B2, CONN/C1). The reader skips RTS PDUs and acknowledges the OUT
  channel's data every half window (FlowControlAckWithDestination through the IN channel to the outbound
  proxy, FlowControlAck on the OUT connection when direct). The writer keeps the IN channel within the
  receiver's window (`flow::SendWindow`: from CONN/C2 through a proxy, CONN/B3 when direct, IN_R1/A4 after a
  recycling): each RPC PDU waits until it fits, or until nothing is unacknowledged for one larger than the
  window, and the acknowledgments open it again (on the OUT channel through a proxy, on the IN connection,
  read by a task of their own, when direct). The server sides do the same in reverse: `HttpServerTransport`
  and the proxy's transport acknowledge the IN channel every half window (`flow::ReceiveWindow`) and keep the
  OUT channel within the client's window. The proxy reads the IN channel on a task of its own, which takes
  the client's acknowledgments of the OUT channel at once and queues the RPC PDUs: a server waiting to send
  would otherwise never read the acknowledgment it waits for. The RTS PDUs are in `ironmsrpc-pdu` (`rts`).
  `http::connect_v1` is RPC over HTTP v1 to the endpoint: plain RPC after the legacy server response.
- `http::ProxyAuth` authenticates each connection to an RPC proxy before its channel request: NTLM and Negotiate
  authenticate the connection, not the request, so the token exchange runs on echo requests (`RPC_IN_DATA` or
  `RPC_OUT_DATA` with the 4-byte body of Windows clients; IIS answers an empty one with 500), each answered by
  `401` and the proxy's next token until the echo response, which may carry the last SPNEGO token. The
  contexts are `SspiProvider::for_http`: without the DCE style of binds, which HTTP servers reject. On a TLS
  connection (a `ProxyConnection` with the proxy's certificate) the contexts of `ProxyAuth::with_credentials`
  and `ProxyAuth::bound` get its `SEC_CHANNEL_BINDINGS` (`tls_server_end_point`: the certificate hashed with
  its signature's hash, SHA-256 for MD5, SHA-1 or an unknown one, RFC 5929 4.1), as a `ChannelBindings`
  buffer on every step: NTLM puts its MD5 in `MsvAvChannelBindings`, Kerberos in the authenticator checksum's
  `Bnd`.
- `http::RpcProxyChannels` is the proxy's side: it reads each connection's requests, authenticates it with an
  `HttpAuthenticator` (`ironmsrpc-server`'s `SspiAuthenticator` offers `Negotiate` and `NTLM`), answers echo
  requests, and pairs CONN/A1 and CONN/B1 by connection cookie, answering CONN/A3 and CONN/C2 on the OUT
  channel. The pair is a `ProxiedConnection`: an `HttpServerTransport` over the client's channels, the server
  and port of the URL, and the user, which both channels must share. With `with_channel_binding(policy,
  certificate)` each context gets the endpoint's `SEC_CHANNEL_BINDINGS` (`HttpAcceptor::bind_channel`), and
  sspi-rs fails a client bound to another channel. `Required` also refuses a context that cannot check
  bindings, and a completed one whose client sent none (`HttpAuthStep::channel_bound`: the server reads
  `MsvAvChannelBindings` in the NTLM AUTHENTICATE message, raw or in SPNEGO; it is unknown for Kerberos). A refused connection is answered, then
  read for a moment before it is closed, so that the unread request body does not reset the response away.
  The test server serves these connections itself (`Server::spawn_local_rpc_proxy`); a real proxy relays them
  (`ironmsrpc-proxy`) to the server's `ncacn_http` endpoint, after checking the server the client asked for.
- Channel recycling ([MS-RPCH] 3.2.2.5.5 to 3.2.2.5.12), through a proxy reached with `connect_proxy`, whose
  `ProxyConnector` opens the successor connections (authenticated as the first ones). The IN channel and its
  remaining content length sit behind one lock, shared by the writer and the reader's acknowledgments; the
  writer recycles it when a PDU would leave less than 4 KiB: IN_R1/A1 on a new `RPC_IN_DATA` request, then it
  waits for IN_R1/A4 or IN_R2/A4, which the reader receives on the OUT channel and passes on, sends IN_R1/A5
  as the predecessor's last PDU and swaps the successor in. The reader recycles the OUT channel when the proxy
  sends OUT_R1/A2: OUT_R1/A3 on a new `RPC_OUT_DATA` request (content length 120: A3, then A11 or C1), then
  OUT_R1/A6 (A7 through the IN channel), A10 (A11 on the successor) and the switch, or OUT_R2/A6 (A7, C1) and
  B3. On the switch it reads the successor's HTTP response and restarts its flow control count under the new
  cookie. `RpcProxyChannels` takes successor channels by connection cookie (of the same user) and hands them
  to the live virtual connection; with `with_out_channel_lifetime` it recycles OUT channels itself, in either
  form (`ChannelRecycling`), which is how OUT recycling is tested.
- A channel whose other half does not come within 30 s is dropped, on the proxy and on the `ncacn_http` endpoint.
  The proxy queues at most 1 MiB of a client that sends beyond the IN channel's receive window.
- The IN channel recycles when a request would not fit, and also when the acknowledgments of a long response use it
  up: the reader starts that on a task, and keeps its latest acknowledgment for the successor.
- The Tokio server runs services on blocking threads, one call at a time per connection: a service may block without
  holding up other connections. Named pipes (`PipeServer`) call them on the thread that writes to the pipe.
- What waits for the end of a streaming call is bounded (64 MiB), as are the requests a filtering relay holds for
  inspection on one connection.
- Every wait on the other side of a virtual connection through a proxy is bounded, so that a channel lost on the
  way (a connection dropped, never answered, or answered by nothing) fails the virtual connection instead of
  leaving its calls waiting: the client's opening (`ProxyOptions::timeout`), each recycling step on both IN and
  OUT channels (`ProxyOptions::recycle_timeout`), and the proxy's recycling steps
  (`RpcProxyChannels::with_recycle_timeout`); 30 s each by default. A proxy whose OUT channel recycling fails
  shuts the OUT channel down, since the reader half of the virtual connection would keep it open.
  `rpc_over_http_recycling_with_a_failed_connection` fails each connection of a recycling virtual connection
  in turn (an error, a late error, a closed connection, one the proxy gets but the client abandons, one that
  stalls).
- `dcom::DcomClient` activates on the object resolver (`RemoteCreateInstance`, or `RemoteActivation` with
  `activate_legacy`), connects to the exporter that the activation names and
  binds `IRemUnknown2` with the object's interface (NDR20). `ComObject` makes ORPC calls on its IPID,
  `query_interface` adds an interface (with an alter_context when it needs a context), `unmarshal` turns an
  OBJREF that a call returned into a `ComObject` (on the same connection for the same OXID, through
  `ResolveOxid2` and a new connection otherwise) and `release` calls `RemRelease`. The ping set counts the
  `ComObject`s of each OID, so that dropping one handle does not stop pinging an object others still use. A `Pinger` task per client, started with the first object, owns a connection to the object
  resolver: on each period it sends a `ComplexPing` when OIDs were added or removed since the last one (which
  also creates the set), a `SimplePing` otherwise; after a failure it reconnects and builds a new set.

## Gateway and browser

The repository's `docs/gateway-and-wasm.md` describes the routes of Devolutions Gateway. For MS-RPC:

- Authentication steps can be asynchronous: `AsyncNetworkClient` sends sspi-rs's network requests (Kerberos to
  a KDC proxy) without blocking, and `SspiProvider` drives sspi's generator, awaiting each request.
  `Binder::start_async` / `step_async` use it; the blocking `start` / `step` run the same code with a client
  whose futures are always ready, polled once.
- `ironmsrpc-async::AsyncRpcClient` binds and calls over any `futures` `AsyncRead + AsyncWrite`: a gateway
  WebSocket (`/jet/fwd/tcp`, one TCP connection per token), a JMUX channel, or a Tokio socket through an
  adapter. ironmsrpc-tokio's `KdcNetworkClient` is the native asynchronous network client.
- `jmux` is the client side of JMUX: `connect` returns a handle and the driving future (the caller spawns it);
  each `JmuxChannel` has a window the client widens as the application reads, and sends no more than the
  gateway's window and packet size. Over one `/jet/jmux` WebSocket the client reaches the endpoint mapper and
  then the port it returns.
- `ironmsrpc-web` binds `AsyncRpcClient` to `gloo-net`'s WebSocket and to `fetch` for KDC proxies
  (`tcp://` / `udp://` KDCs refused), and enables getrandom's WebAssembly backends. It builds for
  `wasm32-unknown-unknown` without ring, aws-lc-rs or Tokio.
- The proxy's `relay_streams` takes the two byte streams a gateway holds (the client's WebSocket, the server
  connection).
- `http::HttpStream` is RPC over HTTP v2 on any two streams (two JMUX channels in a browser), direct or through
  an RPC proxy (`through_proxy`: NTLM or Negotiate echo requests with a `SecurityProvider` per connection, its
  Kerberos steps through an `AsyncNetworkClient`, then CONN/A1, B1, A3, C2): one byte stream for the client,
  the RTS PDUs and flow control handled inside. Through a proxy, the OUT channel's acknowledgments go on the IN
  channel, so writes are tracked PDU by PDU (a header written in pieces is held back until its `frag_length`
  is known) and an acknowledgment waits for the end of the PDU being written; the IN channel's
  acknowledgments come on the OUT channel, which a write waiting for room reads, since the client reads only
  after writing its request. Neither form recycles channels.
- Named pipes over SMB (`ironmsrpc-async::np`, `ironmsrpc-web`'s `SmbConnection`) run on ironsmb-async, over a
  gateway WebSocket to port 445.
- A gateway that injects the account wants an authenticated client on every connection, the endpoint mapper's too: bind it
  with the account of that connection and use `epm::map_tcp_with`, not `epm::map_tcp`, which does not authenticate. The
  gateway authenticates the SMB session of a named pipe, and RPC inside the pipe.
- The gateway's KDC proxy compares the realm of a request with that of its token: give accounts as `user@REALM`, since the
  first request for a `DOMAIN\user` names the short domain.

[IronRDP]: https://github.com/Devolutions/IronRDP
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/

## Interface crates

The interface crates (`ironmsrpc-scmr`, `-samr`, `-lsa`, `-srvs`, `-wkst`, `-rrp`, `-nrpc`, `-even`, `-even6`, `-tsch`,
`-drsr`, `-dssp`, `-tsts`, `-rprn`, `-rsp`, `-dnsp`, `-dhcpm`, `-dfsnm`, `-fasp`, and `-gkdi` without a client) follow one
pattern. A `stubs` module holds the interface's `SyntaxId`, pipe name, opnums and constants, the
`ndr_struct!`/`ndr_union!` types of the IDL, and for each method a request function `fn(NdrSyntax, ...) ->
EncodeResult<Vec<u8>>` that writes each `[in]` parameter with `NdrEncoder::write_value`, and a response function that
reads each `[out]` parameter and the return value with `NdrDecoder::read_value`. Top-level `[ref]` pointers are written
as their referent, `[unique]` ones as `Option`. A client type behind the `tokio` feature wraps an `RpcClient`, picks the
syntax of the bound context, turns non-zero statuses into `Error::Status` and follows enumeration contexts. Types shared
by interfaces, such as `ContextHandle` and `RpcSid`, live in `ironmsrpc-ndr`.

`ironmsrpc-dnsp` has a type for each request and response instead, as `ironmsrpc-tsts` does, and a second format under
NDR: `R_DnssrvEnumRecords2` answers with a byte buffer of packed nodes and records (`records`). A record whose data does
not have the layout of its type is kept as bytes, because deleting it takes the bytes that were read.

`ironmsrpc-dhcpm` has such types too, for two interfaces on one association: `dhcpsrv`, and `dhcpsrv2` for all that came
later (IPv6, policies, filters, failover). The enumerations go on from a resume handle, and end with an error when a server
answers with the handle that it was given, or with an empty page and more to come. The shared secret of a failover
relationship is dropped as soon as the answer is read.

`ironmsrpc-fasp` has a structure for a rule that grew with nine versions of Windows, and an opnum for each one. One table
of fields, each with the version that it came with, writes and reads them all; writing a rule in a structure that has no
room for one of its conditions is an error. Rules come as a linked list whose `pNext` is the first pointer, so NDR puts
the fields of all rules first and what they point to after them, from the last rule to the first: a loop reads it,
without the recursion and the depth limit of `NdrDecoder::read_value`.

Windows quirks the interface crates handle: `winreg` takes `RRP_UNICODE_STRING`s whose length counts the
terminator, and its pipe is unavailable until RemoteRegistry starts on demand; `eventlog` refuses calls on an
unauthenticated binding (fault 5), even over an authenticated pipe, and answers `STATUS_INVALID_PARAMETER` to a
log name without room for a terminator (`MaximumLength` must exceed `Length`); `IEventService` answers
`ERROR_INVALID_PARAMETER` to a message request about an event unless its message number is 0xFFFFFFFF, and to any
from a publisher opened with the language 0; `ITaskSchedulerService` is also
served on the `atsvc` pipe, and wants an authenticated binding there too, as do the LSM interfaces of
`ironmsrpc-tsts`. A pipe whose instances are all busy (two clients opening `svcctl` or `samr` at once) or whose
service is starting answers `STATUS_PIPE_NOT_AVAILABLE`: `PipeTransport::open` retries for up to ten seconds, as
`WaitNamedPipe` would. `winspool` wants packet privacy and is reached over TCP: Windows opens `\PIPE\spoolss` to
remote clients only under the "Allow Print Spooler to accept client connections" policy
(`STATUS_OBJECT_NAME_NOT_FOUND` otherwise). Its `DOC_INFO_CONTAINER` is a structure holding a non-encapsulated
union: NDR64 aligns the union and its pointer arm to 8, and a hand-rolled discriminant field gets
`nca_s_fault_invalid_tag`.
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
