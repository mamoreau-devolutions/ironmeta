# ironmsrpc-proxy

Building blocks of an MS-RPC proxy (connection-oriented RPC, [C706] and [MS-RPCE]) that accepts a connection,
opens one of the same kind to the server, and forwards the PDUs while a gateway inspects and filters the calls.

## The relay

`Relay` is sans I/O: it takes whole PDUs from either side (`PduFramer` cuts them out of a byte stream) and says
what to send to each side. It forwards every PDU byte for byte and follows the association from what passes:
the contexts offered in binds and alter_contexts, the transfer syntaxes the server accepts, the security package
and level, the fragment sizes. A `Filter` decides:

- `on_bind`: allow a bind or alter_context, or deny it (bind_nak, or a fault for an alter_context);
- `on_request`: allow a call, deny it (the client gets a fault, the server sees nothing), or rewrite its stub;
- `wants_stub`: hold a request's fragments until the last one, to decide on the whole stub;
- `on_response`: the end of each forwarded call, with its response stub when the relay reassembles them
  (`Relay::with_response_stubs`).

`relay` (feature `tokio`, on by default) drives it between two ironmsrpc-tokio transports. From the client: a TCP
connection or any byte stream (`StreamTransport`), or RPC over HTTP (`http::HttpChannels` pairs the two
connections of a virtual connection into an `HttpServerTransport`). Towards the server: TCP, an SMB named pipe
(`PipeTransport`) or RPC over HTTP (`HttpTransport`). Accepting named pipes takes an SMB server that hands the
pipe's byte stream to the proxy; ironsmb's test server serves only `srvsvc` itself so far.

`relay_streams` takes two byte streams (Tokio `AsyncRead + AsyncWrite`) instead: what Devolutions Gateway has
once it accepted a client's WebSocket and opened the connection to the server. The relay itself is sans I/O, so
another runtime drives it the same way.

## What a relay sees

The PDU headers are never encrypted: the interface of each presentation context (in the bind or
alter_context), and in each request its context, `opnum`, call ID and object UUID. So interface and operation
filtering works at every level. The stub data depends on the authentication level of the association
(`StubVisibility`):

| Level | Stub | Rewrite |
| --- | --- | --- |
| `NONE`, `CONNECT` | in the clear | yes |
| `PKT_INTEGRITY` | in the clear, signed | no: the signature covers it (and the header, with header signing) |
| `PKT_PRIVACY` | encrypted | no |

A rewrite the level does not allow denies the call instead. The faults the relay answers with are not protected;
clients accept unauthenticated faults.

Denying a call on an association that signs or seals its packets ends the connection: NTLM and Kerberos number
every protected PDU, so once the relay holds back a request the server rejects the client's next one. The relay
answers the denied call with a fault, waits for its last fragment, then asks to close both connections
(`Output::close`). Binds and alter_contexts are not numbered, so denying them keeps the association.

## Terminate and re-originate

When the stubs are sealed, or the proxy should authenticate to the server itself (credential injection),
`reoriginate` terminates the client's association on the proxy with ironmsrpc-server (authenticating the
client with an `Authenticator`, or not at all) and makes each allowed call again on an association the proxy
opened with its own credentials. The filter sees every stub in the clear and may rewrite any of them. The stubs
are forwarded as they are, so both associations use the same transfer syntax (NDR20 by default); context handles
stay valid because each client connection gets its own outbound association. The outbound side takes any sspi network
client, so a gateway can reach the KDC through a KDC proxy: the live test has the client authenticate to the
proxy with NTLM as one of the proxy's own users while the proxy authenticates to Windows with Kerberos through
`IRONMSRPC_TEST_KDC_PROXY`. With a `KerberosService` in the inbound authenticator, clients can bind to the proxy with
Kerberos too (`live_kerberos_into_and_out_of_the_proxy`).

[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
