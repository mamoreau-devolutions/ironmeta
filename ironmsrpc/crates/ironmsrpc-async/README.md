# ironmsrpc-async

A runtime-agnostic MS-RPC client over the `futures` I/O traits (`AsyncRead + AsyncWrite`), on top of
`ironmsrpc-connector`: the same client runs over a Tokio socket (through a compatibility layer), any other
executor's streams, or a browser WebSocket to [Devolutions Gateway] (see `ironmsrpc-web`).

- `AsyncRpcClient`: bind (NTLM, Kerberos, SPNEGO; Kerberos sends its requests through an
  `AsyncNetworkClient`, a KDC proxy reached with `fetch` in a browser), alter_context, calls, `call_ndr`;
- `epm::map_tcp`: the TCP port of an interface, from the endpoint mapper.
- `http::HttpStream`: RPC over HTTP v2 on two streams, the OUT and IN connections, which may be two JMUX
  channels of one WebSocket: straight to the server's `ncacn_http` endpoint (593), or through an RPC proxy
  (`through_proxy`, with `ProxyOptions` and NTLM or Negotiate `ProxyAuth`, or Basic). RTS PDUs and flow
  control (both ways) are handled inside, so the client sees a plain byte stream. Channels are not recycled:
  a virtual connection through a proxy sends at most its IN channel's content length (1 GiB by default).
- `dcom::DcomClient`: DCOM activation (`RemoteCreateInstance`, `RemoteActivation`), ORPC calls,
  `QueryInterface`, unmarshaling (on the exporter connection, or through `ResolveOxid2`) and release, over
  connections a `Connect` opens: `JmuxConnect` makes each port a JMUX channel, so the object resolver and the
  exporters share one gateway WebSocket. The client keeps one object resolver connection (activations,
  `ResolveOxid2`, pings) and one per exporter OXID while one of its objects lives: with Kerberos, each is one logon
  through the KDC proxy, so a session with many objects costs two. There is no background task: the caller calls `ping()` at least every
  6 minutes to keep its objects alive.
- `np` (feature `smb`): named pipes (`ncacn_np`) over ironsmb-async, whose SMB connection runs over any stream:
  `connect_ipc` authenticates an SMB session and connects `IPC$`, `bind_pipe` opens a pipe and binds an
  association over it (with or without RPC security on top of the session's). The live test reaches a domain
  controller and a member server through a `/jet/fwd/tcp` stand-in to port 445, with NTLM and with Kerberos
  through the KDC proxy; `tests/np.rs` runs against ironsmb-server with ironmsrpc-server behind the pipe.
- `jmux`: a JMUX client (Devolutions Gateway's `/jet/jmux`): many TCP channels over one connection, each an
  `AsyncRead + AsyncWrite` the client binds over, so the endpoint mapper and the port it names share one
  WebSocket. `jmux::connect` returns the handle and the future driving the connection, which the caller runs
  (`spawn_local` in a browser). `tests/jmux.rs` runs it through the WebSocket stand-in to a JMUX stand-in with
  small windows.

Nothing is spawned and no timer is used: calls are made one at a time (`&mut self`), and timeouts are the
caller's. For concurrent calls on one association and DCOM pinging, use `ironmsrpc-tokio`.

Calls with pipes stream with `start_call`: `AsyncStreamingCall::send` writes the request piece by piece (cut
with `NdrEncoder::take_written`), `finish` sends the rest, and `AsyncStreamingResponse::next` returns the
response fragment by fragment (decode with `ironmsrpc_ndr::StreamDecoder`). A call or response dropped early is
settled before the next call.

Tests: `tests/client.rs` runs the client against ironmsrpc-server over TCP and through an in-process stand-in for
the gateway's `/jet/fwd/tcp` (a WebSocket, messages cut at random places, pings, Close as end of stream).
`tests/live.rs` takes the browser's path to a Windows server through that stand-in: NTLM, then Kerberos and
SPNEGO with the KDC reached only through a KDC proxy (`IRONMSRPC_TEST_KDC_PROXY`, `IRONMSRPC_TEST_KDC_PROXY_CA`),
with ironmsrpc-tokio's `KdcNetworkClient` as the asynchronous network client.

The interface crates' stubs (`ironmsrpc-srvs`, `ironmsrpc-samr`, ...) are plain functions that marshal a request
and decode a response, so they work with this client through `AsyncRpcClient::call`.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway

`examples/gateway_standin.rs` runs the test server behind the same stand-ins for clients in other processes,
such as ironmsrpc-web's tests in Node.js, and prints where they listen.
