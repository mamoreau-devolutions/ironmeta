# ironmsrpc-async

A runtime-agnostic MS-RPC client over the `futures` I/O traits (`AsyncRead + AsyncWrite`), on top of
`ironmsrpc-connector`: the same client runs over a Tokio socket (through a compatibility layer), any other
executor's streams, or a browser WebSocket to [Devolutions Gateway] (see `ironmsrpc-web`).

- `AsyncRpcClient`: bind (NTLM, Kerberos, SPNEGO; Kerberos sends its requests through an
  `AsyncNetworkClient`, a KDC proxy reached with `fetch` in a browser), alter_context, calls, `call_ndr`;
- `epm::map_tcp`: the TCP port of an interface, from the endpoint mapper.

Nothing is spawned and no timer is used: calls are made one at a time (`&mut self`), and timeouts are the
caller's. For concurrent calls on one association and DCOM pinging, use `ironmsrpc-tokio`.

The interface crates' stubs (`ironmsrpc-srvs`, `ironmsrpc-samr`, ...) are plain functions that marshal a request
and decode a response, so they work with this client through `AsyncRpcClient::call`.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway
