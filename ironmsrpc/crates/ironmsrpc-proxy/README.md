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
connections of a virtual connection into an `HttpServerTransport`; `http::RpcProxyChannels` does it for clients
that come as to an RPC proxy, `/rpc/rpcproxy.dll`, authenticating them over HTTP and telling which server they
ask for, so that the relay makes an RPC over HTTP proxy). Towards the server: TCP, an SMB named pipe
(`PipeTransport`) or RPC over HTTP (`HttpTransport`). Accepting named pipes takes an SMB server that hands the
pipe's byte stream to the proxy; ironsmb's test server serves only `srvsvc` itself so far.

`relay_streams` takes two byte streams (Tokio `AsyncRead + AsyncWrite`) instead: what Devolutions Gateway has
once it accepted a client's WebSocket and opened the connection to the server. The relay itself is sans I/O, so
another runtime drives it the same way.

## Policies

`Policy` is a `Filter` from rules, as a gateway configures one, and denies what they do not allow:

- the interfaces (UUID and version) a client may bind, and the operations of each it may call. The interface
  crates list their read-only operations for this: `ironmsrpc_samr::READ_ONLY_OPNUMS` (enumerations, lookups,
  queries; no writes, password changes or `SamrValidatePassword`) and `ironmsrpc_drsr::READ_ONLY_OPNUMS` (name
  cracking, DC information, memberships, replication state; no `IDL_DRSGetNCChanges`, which would hand out the
  domain's secrets, and nothing that starts or changes replication), as in
  `Policy::new().allow_operations(SAMR, READ_ONLY_OPNUMS.iter().copied())`. The opnums are in the clear at every
  level, so this holds on sealed associations too; there a denied call ends the connection (see below), so a
  read-only client that strays loses its connection, not just the call;
- the lowest authentication level of an association (`require_auth_level`); an alter_context without a verifier
  keeps the level of its association's bind, so give each connection its own clone;
- the DCOM classes a client may activate (`allow_activation`): the relay holds `RemoteCreateInstance`,
  `RemoteGetClassObject` and `RemoteActivation` requests and reads the CLSID from their stub. That works in the
  clear, signed, and on a re-originated association; a sealed activation cannot be read and is denied.
  `allow_dcom_runtime` allows the rest of what DCOM needs (pings, `ResolveOxid2`, `IRemUnknown`).

A gateway runs one relay per connection, so DCOM through JMUX is one relay for the object resolver (port 135) and
one per object exporter. ironmsrpc-async's `live_dcom_through_a_policy` does that against Windows: activation of
an allowed class at packet integrity goes through, another class is denied before the server sees it, and so are
a sealed activation and a bind below packet integrity.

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
opened with its own credentials. The filter gets in the clear every stub it asks for (`wants_stub`) and may
rewrite it; the other calls stream through, each fragment of the request forwarded as it comes (through the
outbound association's `start_call`) and each fragment of the response returned as it comes, so a call with
pipes goes through without being held whole (their `on_request` and `on_response` get no stub). The stubs
are forwarded as they are, so both associations use the same transfer syntax (NDR20 by default); context handles
stay valid because each client connection gets its own outbound association. The outbound side takes any sspi network
client, so a gateway can reach the KDC through a KDC proxy: the live test has the client authenticate to the
proxy with NTLM as one of the proxy's own users while the proxy authenticates to Windows with Kerberos through
`IRONMSRPC_TEST_KDC_PROXY`. With a `KerberosService` in the inbound authenticator, clients can bind to the proxy with
Kerberos too (`live_kerberos_into_and_out_of_the_proxy`).

### Time limits

A client has 45 seconds to bind and authenticate (`ConnectionConfig::with_login_timeout`, and `Relay::with_login_timeout`
for the relay, where the time of the server's answers counts too). A server has 30 seconds to be connected and bound, and
again for each interface bound later (`ConnectionConfig::with_outbound_timeout`): then the calls that need it fault with
`RPC_S_SERVER_UNAVAILABLE`. `None` is no limit. A client that has logged in may stay idle, and a call may take as long as
the server needs.

### Credential injection, as a gateway does it

`reoriginate_to(client, connect, inbound, filter)` is the building block for credential injection in the RDP
style: the client authenticates to the proxy with a proxy credential, the proxy verifies it, then binds to the
server with the target credential.

- `client` is any ironmsrpc-tokio `Transport`: TCP or any byte stream (`StreamTransport`: a WebSocket, the
  byte stream of a named pipe), or RPC over HTTP (`HttpChannels` / `RpcProxyChannels`).
- `inbound` authenticates the client with an `SspiAuthenticator`: NTLM for its users, and Kerberos and SPNEGO
  too with a `KerberosService` (a service key). Clients may bind at the connect, integrity or privacy level, no
  lower than `with_min_auth_level`.
- At the client's first call, `Filter::on_client` gets the verified `ClientIdentity` (name, `auth_type`,
  `auth_level`); `false` denies every call.
- Then `connect(identity, interfaces)` returns the outbound `RpcClient`, bound with the interfaces the client
  has bound, over TCP, a stream, an SMB named pipe or RPC over HTTP.

Each side keeps its own security context, so every PDU is checked and unsealed on one side and signed or
sealed again on the other. `reoriginate_streams` (a byte stream to the server, a binder for its interfaces)
is a special case of it. `tests/injection.rs` runs NTLM and SPNEGO at each level over TCP, RPC over HTTP and
named pipes on both sides, and live to Windows over TCP, the `epmapper` pipe and an RPC proxy.

[C706]: https://pubs.opengroup.org/onlinepubs/9629399/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
