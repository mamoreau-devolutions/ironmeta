# Architecture

ironldap follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. `ironldap-core`, `ironldap-pdu`, `ironldap-connector` and
`ironldap-tokio` are implemented, with the `ironldap` meta crate that re-exports them, and `ironldap-server`, a
test server that depends on `ironldap-pdu`, sspi-rs (NTLM), rustls and Tokio.

```text
ironldap (meta) ──► ironldap-tokio ──► ironldap-connector ──► ironldap-pdu ──► ironldap-core
                                              │
                                              └──► sspi-rs
```

- `ironldap-core`: `ReadCursor` / `WriteBuf`, BER tag, length and value primitives, `frame_len`, the
  `Encode` / `Decode` traits, decode and encode errors.
- `ironldap-pdu`: `LdapMessage` and its protocol operations, search filters, controls (standard and Active
  Directory), extended operations.
- `ironldap-connector`: the bind state machine (anonymous, simple, SASL `GSS-SPNEGO` through sspi-rs), the
  SASL security layer once bound, StartTLS, and the rootDSE.
- `ironldap-tokio`: transports (TCP, TLS, StartTLS upgrade), message ID multiplexing, search result
  streaming and paged searches.
- `ironldap-adws`: Active Directory Web Services, which speak SOAP on port 9389: \[MC-NMF\] records, \[MS-NNS\] frames,
  binary XML with the string tables of a session, the opening of a session on both sides, and the operations that read.
  No I/O. Below, [how a session goes](#active-directory-web-services).
- `ironldap-server`: an in-memory server to test clients end to end.

## BER in `ironldap-core`

LDAP is encoded with BER, restricted by [RFC 4511] section 5.1: definite lengths only, primitive
`OCTET STRING`s, `0xFF` for a true `BOOLEAN`, and absent `DEFAULT` values. The repository's rule is that ASN.1
comes from picky, but `picky-asn1-der` decodes DER, and LDAP peers send BER that is not DER: Active Directory
writes every length on four bytes (`84 00 00 00 nn`), and BER allows non-minimal integers. LDAP also needs to
tell a truncated message (wait for more bytes) from a malformed one, which a serde-based DER decoder does not
report. `ironldap-core` therefore has a small hand-written BER layer: a reader and writer for identifiers,
lengths, and the five universal types LDAP uses, as methods of `ReadCursor` and `WriteBuf` in the `ber`
module. Everything else (`Tag::application`, `Tag::context`, implicit tagging) is expressed with them.

- Decoding is lenient where BER allows it (long-form lengths, redundant integer octets, any non-zero boolean)
  and strict where RFC 4511 is (indefinite lengths, constructed strings, primitive/constructed mismatches).
- Encoding is minimal: short-form lengths below 128, minimal integers. `WriteBuf::write_constructed` writes a
  one-byte length placeholder and patches it after the contents, shifting them only for contents of 128 bytes
  or more.
- `DecodeError::is_incomplete` is true only when the input ended early. `LdapMessage::decode` reads the outer
  `SEQUENCE` first; once it is complete, an inner element overrunning it is turned into an invalid-length
  error (`DecodeError::into_truncated`), so a stream reader never waits for bytes that will not come.
  `message_len` / `ber::frame_len` read a header alone, so the reader can enforce a size limit before
  buffering.

## Messages in `ironldap-pdu`

- `LdapMessage { message_id, protocol_op, controls }` implements `Encode` and `Decode`; `ProtocolOp` is the
  `protocolOp` CHOICE, one variant per operation. The six responses that are a bare `LDAPResult` carry
  `LdapResult` directly.
- Types are owned (`String` for `LDAPString` and DNs, `Vec<u8>` for values), which keeps the API simple and
  lets messages outlive the receive buffer. Attribute values stay bytes: many Active Directory attributes are
  binary (`objectSid`, `objectGUID`, `nTSecurityDescriptor`).
- `ResultCode` is a newtype with constants rather than an enum, so codes from extensions round-trip.
- Unknown trailing components of a `SEQUENCE` are ignored, as RFC 4511 section 4 asks for extensibility.
- `Authentication::Simple` hides the password from `Debug`.
- `Filter` decoding, encoding and string parsing stop at `MAX_FILTER_DEPTH` nested filters, bounding recursion
  on hostile input. The string form follows [RFC 4515]; `Display` writes it back, escaping the special
  characters and any byte that is not printable UTF-8.

### Controls

`Control` is the raw control (OID, criticality, value bytes). Each known control is a type implementing
`ControlValue` (its OID, `encode_value`, `decode_value`); `Control::from_value`, `Control::value_as` and
`find_control` convert between the two. Unknown controls stay raw. Controls sent without a value are declared
with the `marker_control!` macro.

The standard controls are in `controls`, the [MS-ADTS] 3.1.1.3.4.1 controls in `ad`, with the constant names
of the specification. Some Active Directory values are not BER: `LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID` (raw
UTF-8), `LDAP_SERVER_SET_CORRELATION_ID_OID` (16 raw bytes), `LDAP_SERVER_GET_STATS_OID` (a raw 32-bit
integer, written little-endian as Windows lays it out), and `LDAP_SERVER_VERIFY_NAME_OID`'s server name is
UTF-16LE inside BER. 32-bit flag fields (`LDAP_DIRSYNC_INCREMENTAL_VALUES` is `0x80000000`) are encoded as the
signed 32-bit `INTEGER` Windows sends, and either form is accepted.

### Extended operations

`ExtendedRequest`, `ExtendedResponse` and `IntermediateResponse` are raw (name, value). The `extended` module
holds the OIDs of the well-known operations, constructors for their requests (`start_tls`, `who_am_i`,
`fast_bind`, `cancel`, `ttl_refresh`, `password_modify`, `batch`) and decoders for their response values.

## The connection sequence in `ironldap-connector`

The connector never touches the network and does not assign message ids: the driver wraps each request it
hands out in an `LdapMessage` with the next id, writes it, and passes the matching response back. A typical
sequence is: read the rootDSE anonymously (`RootDse::request`, `RootDse::from_entry`) to learn the SASL
mechanisms, the DNS host name and the Kerberos realm; optionally run StartTLS (`start_tls_request`, then
`check_start_tls_response` and the TLS handshake); then bind.

### Binds

`Bind` is one state machine for the three methods: `start` returns the first `BindRequest`, `handle_response`
returns either the next request (`BindStep::Send`) or the end (`BindStep::Done(Bound)`); a non-success result
becomes `ConnectorError::Refused` with the server's `LdapResult`. A simple bind with an empty password is refused
locally: servers treat it as an unauthenticated bind (RFC 4513 5.1.2), which would hide a missing password.

SASL binds use `GSS-SPNEGO` by default, the mechanism Windows clients use with Active Directory: the SPNEGO tokens
of the sspi-rs `Negotiate` provider, restricted to NTLM, Kerberos or both, travel in `SaslCredentials` until the
server answers `success` instead of `saslBindInProgress`. The final token of that answer completes the context. The
sspi-rs code is a copy of that of `ironsmb-connector`, as is
`KdcClient`, the blocking KDC transport; `Bind::may_block` tells the driver a step can talk to the KDC, or goes through the
system library, where the logins of an account wait for one another, also with NTLM.

The context requirements follow the security layer, because Active Directory expects a layer whenever the context
has integrity: with `SecurityLayer::Seal` the client asks for integrity and confidentiality; with
`SecurityLayer::None`, for TLS connections, it asks for neither (AD refuses a layer on TLS, [MS-ADTS]
5.1.1.1.2). Without integrity, Windows ends SPNEGO with accept-completed and no `mechListMIC`, which is
optional when the client's preferred mechanism was chosen; sspi (the workspace's patched sspi-rs) completes the
context then, and fails with `DowngradeDetected` when another mechanism was chosen. A successful bind with an
incomplete context is an error.

Channel bindings (`SaslOptions::channel_bindings`, `tls_server_end_point`) go to sspi-rs as a
`SEC_CHANNEL_BINDINGS` structure carrying only application data; the driver hashes the server certificate
(RFC 5929). A domain controller that enforces channel binding refuses a wrong one with `invalidCredentials`.

### System SSPI library

`Credentials::backend` picks the library that runs the security context: sspi-rs (portable, needs a user name and
password) or, on Windows, `secur32.dll` (`SspiBackend::System`), which can log in as the current user
(`Credentials::current_user`) and uses the system's ticket cache and KDC discovery, so a `kdc_url` is an error. `Auto`, the
default, takes the system library when no user name is given. The calls are in the shared crate `common/system-sspi`. The system context uses the `Negotiate` package for
`GSS-SPNEGO`, `Kerberos` for `GSSAPI` and `NTLM` for Sicily, passes the channel binding as a
`SECBUFFER_CHANNEL_BINDINGS` input on every round, and seals with `EncryptMessage` (trailer, data and padding
buffers) and `DecryptMessage` (a stream buffer). Without a security layer it asks for `ISC_REQ_NO_INTEGRITY`:
NTLM signs by default, and Active Directory refuses a context with integrity on a TLS connection. From a machine outside the domain, Kerberos needs `user@REALM`
so that Windows finds the KDC through the realm's DNS name.

### GSSAPI

`SaslMechanism::Gssapi` binds with the sspi-rs `Kerberos` provider directly: its tokens are the GSS-API
framed AP-REQ and AP-REP, without SPNEGO. Once the context is established the client sends an empty response,
the server answers with a wrapped four-byte offer (the layers it supports and its largest buffer), and the
client answers with a wrapped choice: confidentiality for `SecurityLayer::Seal`, none otherwise (RFC 4752
3.3). The context always asks for integrity and confidentiality, whatever the layer: sspi-rs's Kerberos wrap
always encrypts, and Active Directory refuses an encrypted wrap from a context that did not negotiate
confidentiality (`SEC_E_INVALID_TOKEN`), which matters on TLS connections, where the layer is none.

### Sicily

`Bind::sicily` is Active Directory's legacy NTLM bind ([MS-ADTS] 5.1.1.1.3), with the sspi-rs `Ntlm` provider
directly (no SPNEGO). The first request carries the NTLM NEGOTIATE message as `sicilyNegotiate`, with the name
`NTLM`; the DC answers with success and the CHALLENGE in the `matchedDN` position of the response, binary, which
`BindResponse` decodes into `server_sasl_creds` when it is not UTF-8 (`BindResponse::sicily_server_creds`). The
second request carries the AUTHENTICATE message as `sicilyResponse`, with an empty name. The security layer is
the same as for SASL: Active Directory accepts a sealed Sicily bind on a connection that requires signing, and
the channel binding on LDAPS.

### EXTERNAL

`Auth::External` sends a SASL `EXTERNAL` bind on a TLS connection whose handshake presented
`TlsOptions::client_certificate`. With Active Directory ([MS-ADTS] 5.1.1.1.3) that is the StartTLS path: the
bind maps the certificate to its account. On LDAPS the DC binds the connection during the handshake and refuses
the `EXTERNAL` bind with `authMethodNotSupported`; the client accepts that refusal only when "Who am I?" then
shows an identity. The lab DC left LDAPS connections anonymous even with a certificate it maps on StartTLS, so the
bind fails there rather than going on anonymously.

### SASL security layer

`Bound::security_layer` is a `SaslLayer` when the bind negotiated one. From then on every message, in both
directions, is a SASL buffer: a four-byte big-endian length and the output of SSPI `EncryptMessage` (the
security trailer, then the encrypted data: the NTLM signature or the Kerberos wrap token header first, as
Windows sends them). `wrap` builds a buffer, `buffer_len` frames incoming bytes (rejecting buffers over 10 MB,
AD's default `MaxReceiveBuffer`), `unwrap` verifies and decrypts one. Only sealing is offered: sspi-rs's
Kerberos `EncryptMessage` always encrypts, and sealing satisfies the policy that requires LDAP signing.

## The Tokio client in `ironldap-tokio`

`Client::connect` runs the setup one request at a time: TCP, then the LDAPS handshake or StartTLS and the
handshake, then the bind. A SASL bind without an explicit SPN first reads the rootDSE for `dnsHostName`
(Kerberos needs the DNS name, not the address the client connected to). On TLS connections the bind carries the
`tls-server-end-point` channel binding: the certificate is hashed with the hash of its signature algorithm
(picky parses it), SHA-256 for MD5 and SHA-1. Bind steps that may block run on the blocking pool, and with the
system library the creation of the bind too.
sspi-rs calls its network client synchronously from that step: the client's network client sends `tcp://` and
`udp://` requests with the connector's blocking `KdcClient`, and posts KDC proxy requests (`http://`,
`https://`, MS-KKDCP) as a task on the runtime, which the blocking thread waits for, so the proxy's TLS uses the
client's rustls settings (`ClientConfig::kdc_proxy`), not the connector's `kdc-proxy` feature.

TLS key exchange is post-quantum by default: rustls with aws-lc-rs offers `X25519MLKEM768` first (clients, test
server, both sides of the proxy). `rustls-rustcrypto`, the browser's provider, does not have it, so `ironldap-web`
adds it (`key_exchange.rs`, on the `ml-kem` crate) in `tls_provider`. All of them also send the X25519 share alone, so a
classical server needs no second round trip. `ironldap-server/tests/key_exchange.rs` reads the group from the
ServerHello on the wire.

Once bound, one task owns the transport and the SASL layer, which signs and encrypts in both directions with
one SSPI context, so it cannot be split between a reader and a writer. The task waits on the command channel
and on the socket: a command (send, abandon, unbind) is encoded, wrapped and written; bytes read are unwrapped
and decoded, and each message goes to the channel registered for its message id, which is dropped with the
final message (anything but an entry, a reference or an intermediate response). Message ids come from an
atomic counter in the handle; the command channel keeps them in order. An unsolicited notification, a decode
error or the end of the stream closes the connection and fails every request in progress. After a failed write
the task sends nothing more, and reads for up to a second what the server sent before it closed the connection:
answers, or a notice that says why. A dropped `Search` sends an abandon request, and the task forgets its channel.

### Rebind

`Client::rebind` binds again on the open connection, one rebind at a time. The other requests sent meanwhile wait
in the I/O task until the bind is over (RFC 4511 4.2.1), then go through the security layer it ended with: the
server expects everything after a bind with a layer to use it. `ironldap-async` does the same. The rebind's own
requests go through the I/O task like any other, marked as bind requests. When a response to one arrives, the task
routes it and stops reading: if it ends the bind, the bytes after it may already use the new security layer, and
only the client's bind state machine knows that (a Sicily negotiation is answered with success and goes on). The
client handles the response and sends `ContinueBind` after an intermediate step, or `EndBind` with the new layer at
the end; the task moves the bytes it has not unwrapped or decoded to the new layer's buffer and reads again. A drop
guard sends `EndBind` too when the rebind fails or its future is dropped. When the server refused the bind the
layer is removed, as Active Directory does (the next message is in clear and anonymous); when the client gave up
before the server's final response, the layer stays.

### Referrals

The client reports referrals and never follows them itself: chasing one means opening a connection to another
server and authenticating there, which the application has to allow. `ReferralFollower` does it on request,
for searches. It runs the search, then works through a queue of references (each a list of alternative URLs,
tried in order until one works) and referrals, up to a hop limit, skipping URLs already visited. Each URL
becomes the search to send there (`LdapUrl::continue_search`: the URL's DN, scope and filter, else the
original's) and a connection opened from the template configuration, cached by address and TLS mode. A URL
with a critical extension is refused, as RFC 4516 requires. Failures of the first search other than a referral
are errors; failures of followed URLs are collected with the entries.

### Proxy

The proxy is split like the client: `ironldap-connector`'s `Relay` decides, `ironldap-tokio`'s `proxy` moves
bytes. The relay frames the messages of each direction (with `message_len`, as the client does) and calls the
filter on each; a forwarded message goes out as the bytes that came in, so a message the relay cannot re-encode
identically (a Sicily response, an unknown control) still passes unchanged. A denied request is answered with
the response of its type (`response_to`), so the client sees an ordinary error. The relay remembers the
requests in flight by message id: the kind of each bind, and StartTLS.

What the filter can see is a matter of keys. TLS ends at the proxy: the driver accepts the client's TLS with
the proxy's certificate and opens its own to the server. When the client sends StartTLS, the relay either
forwards it (plain upstream: after the server's success, the driver runs the handshake with the server, then
with the client) or answers it itself (TLS upstream: the client side only); in between, the client may send
nothing, as RFC 4511 says. A SASL security layer is different: its keys come out of the bind between the
client and the server, which the proxy relays without being a party to it. After a SASL bind other than
`EXTERNAL`, or the last Sicily step, succeeds, the relay looks at the first byte that follows: `0x30` starts
an `LDAPMessage` (no layer: the bind ran on TLS, or negotiated none), anything else is the length of a SASL
buffer, and from then on the relay passes bytes through, or fails when the options forbid it. Seeing that
traffic takes terminating the bind at the proxy, which authenticates the client itself and binds to the server
with credentials of its own (credential injection).

Channel binding has the same root. A client that binds on TLS ties its authentication to the certificate it
sees, and with TLS ending at the proxy that is the proxy's certificate: a domain controller that checks
bindings answers `invalidCredentials` with `SEC_E_BAD_BINDINGS` (0x80090346), as the lab's does for NTLM and
Sicily. The proxy cannot fix the binding, which the client's authentication message protects; clients leave
it out (`ClientConfig::channel_binding`), which a domain controller accepts unless it requires bindings, or go
through credential injection.

`proxy::terminate` does that. The upstream side is an ordinary `Client`, bound with `upstream.auth` (NTLM or
Kerberos with sealing, a certificate, a KDC proxy: anything the client supports). The client side is a
message loop: binds are answered by the proxy (simple binds checked by the `Authenticator`; with
`client_sasl`, `GSS-SPNEGO`, `GSSAPI` and Sicily binds run the connector's `Acceptor`, as in the test server,
and the layer they set up protects the client's connection only), StartTLS is answered by the proxy, and until
the client binds only the rootDSE is readable. Once a client is authenticated, `Authenticator::upstream_auth`
gets its `ClientIdentity` (method, name, NTLM domain or Kerberos realm) and may pick the upstream credentials
for it; when they change, the upstream connection binds again before its next request. On a client connection
with TLS, the acceptor checks the client's channel binding against the proxy's own certificate
(`client_channel_binding`, as `LdapEnforceChannelBinding`): the binding is in the NTLM AUTHENTICATE message's
AV pairs, which sspi-rs then authenticates, and in the Kerberos authenticator's checksum, which the acceptor
decrypts itself with the service key because sspi-rs's Kerberos acceptor ignores it. The two connections'
bindings are independent: the upstream `Client` binds to the server's certificate. A SASL `EXTERNAL` bind
uses the certificate the client presented in the TLS handshake (LDAPS or StartTLS; the proxy's rustls config
from `server_tls_config_with_client_ca` asks for one, verifies it against that CA and still serves clients
without one): `Authenticator::authenticate_certificate` gets it with the requested authorization identity and
returns the client's name (refusing by default), and the identity's method is `Certificate`. Every other request goes out with `Client::send` under the upstream
connection's next message id; a task per request feeds its responses back to the loop, which runs the filter
(it has one owner, the loop) and writes them under the client's id. An abandon is translated to the upstream
id.

The upstream connection is opened on first need, so that a client that never binds never makes the proxy
authenticate to the server: a rootDSE read before the bind opens it without a bind, and the client's successful
bind binds it (`Client::rebind`) or opens it bound; when that fails, the client's bind is answered
`unavailable`. `ProxyConfig::init_recv_timeout` and `max_idle_time` close silent and idle clients, as Active
Directory's `InitRecvTimeout` and `MaxConnIdleTime` do.
A client that takes nothing of its responses for `max_idle_time` is closed too. A relay stops reading a client that
does not read the refusals the proxy sends it, and ends when one side closes and the other takes nothing for 5 s.

## Active Directory Web Services

`ironldap-adws` has the protocol, and `ironldap_tokio::adws` the client. A session goes through these steps:

1. The client sends the preamble: the address of a service (the *via*), the binary encoding with a string table, and the
   request to protect the stream. The server accepts, still in clear.
2. The two sides exchange SPNEGO tokens in handshake frames. `Negotiation` of `ironldap-connector` makes those of the client,
   and `Acceptor` those of a server. A server that refuses says so with a handshake error, whose HRESULT is big-endian.
3. From then on every record is in data frames: a four-byte little-endian length and what `EncryptMessage` gives, the token
   then the data, as in a SASL buffer. The client ends the preamble, and the server acknowledges it.
4. Each message is a record with a SOAP envelope. Its new strings come before it, and later messages refer to them, so the
   messages of a session must be made and read in order (`Channel`).

A session is with one service: Get, Put and Delete go to `Resource`, Create to `ResourceFactory`, Enumerate and Pull to
`Enumeration`. The context of a search belongs to
its session. The client keeps one session of each, and drops one whose request was given up, so that a late answer does not
go to the next request.

An object is given as a `SearchResultEntry`, with the values that LDAP has: a domain controller gives times and numbers as
the text of LDAP, and SIDs, GUIDs and security descriptors as bytes. Unlike LDAP, an attribute name that the schema
does not have is an error, and a search has a fault for each LDAP error (`Fault::directory_error`). The DN is an attribute of
its own there, which each request asks for.

A change names each value as text or as bytes, which LDAP does not: the client sends bytes when a value cannot be text, and
when the attribute is written with the option `;binary`. A Put that replaces the relative DN, with the parent or without it, is a
Modify DN. The client never sends a request again by itself: after a lost answer it cannot know whether the change was made.

The custom actions (`ironldap_adws::actions`) go to `AccountManagement` and `TopologyManagement`. Each is a type that is an
`Action`, with the type of its answer; one table of fields makes both its reader and its writer, in the order of the
protocol. They name the directory of the server in a header of their own, and their faults have another form
(`Fault::action_error`). Optional features are not among them: they are entries of the configuration, which a search reads.

### Its proxy

`ironldap_adws::proxy::Rules` decides on each request, `ironldap_tokio::adws_proxy` moves the bytes. There is one session to
the server for each session of a client, to the same service, opened once the client is known and before it is let in: a server
that does not accept the proxy's credentials is a refused logon.

An action that the proxy does not know is refused, whatever the policy. With a policy, a request is read and checked as the
LDAP requests that do the same (a custom action that changes something is a modify), and one that cannot be read is refused.
What goes on is the client's envelope with another `To`, not one written again: declarations and headers stay. It must have one
header, body, action and address, so that the server cannot read another request in it than the proxy did.

With rules on names, attributes or controls, a request must also have a known shape (`shape.rs`): no element that the proxy
does not know there, none twice, one meaning for each prefix. Its filter goes on as the proxy has read it. Objects are named by
their DN then: a GUID could be anywhere, and so could what an attribute scoped query gives. A denied control is always refused,
critical or not. The domain, the forest, domain controllers and translated names are refused, as they can say anything of any
part. Answers lose the objects, attributes, values, members and groups that the client may not see, and errors lose their texts,
which can name other objects.

## The test server in `ironldap-server`

The directory is a `BTreeMap` from normalized DN (RDNs lower-cased, spaces dropped) to the entry, shared by
the connections behind a lock that no task holds across an `await`. Each connection answers its requests in
order, so Abandon has nothing to cancel. A search computes its whole result set, then sends it, cut by the size
limit or by a page: the paged results cookie is the offset of the next page, and each page computes the set
again (enough for a test server, not for changing data). Values are cut to ranges after the selection, so a
plain request for a large attribute comes back as its first range, as from Active Directory. Modify applies
its changes to a copy of the entry and stores it only when every change succeeded. Modify DN rewrites the DNs
of the whole subtree.

The directory counts changes in update sequence numbers: each write records, per entry, the USN at which
each attribute last changed, and the values added to and removed from `member`. A delete leaves a tombstone
with two views: what DirSync reports (the object classes and `isDeleted`), and the deleted object that
`LDAP_SERVER_SHOW_DELETED` shows and a restore brings back (the attributes, under
`CN=<name>\0ADEL:<guid>,CN=Deleted Objects,<naming context>`). DirSync works from these records rather than
from snapshots, so its cookie is just the USN. A change notification search registers on its connection;
every successful write signals a broadcast channel, and a connection with registrations wakes on it next to
reading its socket, then sends the entries of each registration's scope changed since its last USN, and the
deleted objects of entries deleted from it.

Some state is kept beside the entries rather than in them: the previous passwords of each entry, for the
password history; and, for a dynamic object, its expiry in a hidden `msDS-Entry-Time-To-Die`, from which
searches construct `entryTTL`. Expired dynamic objects are deleted before the next operation. A connection
in fast bind mode checks simple binds against the entries and never takes the bound identity.

Before an operation runs, its target DN is checked against referral objects (RFC 3296): one at or above it
answers `referral`, unless ManageDsaIT is there. A search then selects its entries (the subtree, or the
values of an attribute for an attribute scoped query, plus deleted objects when asked), sorts them, cuts the
virtual list view or the page, projects the attributes, and finally rewrites DNs for the extended DN control
and cuts security descriptors to the parts the SD flags name.
Where Active Directory's behaviour is not obvious from [MS-ADTS] (which entries DirSync returns, how ASQ
refuses, the VLV offset of 0), a live test against a domain controller pins it down and the server follows it.

A `GSS-SPNEGO` bind runs an sspi-rs SPNEGO acceptor: NTLM built from the entries with an account name and a
password, and Kerberos when the configuration gives a service principal and its key (the acceptor decrypts the
ticket with that key and needs no KDC of its own, so the tests take tickets from a real domain controller); the
bind maps the authenticated account back to its entry. A Kerberos client must be of the service's own realm: the KDC
also gives tickets to the users of the realms it trusts, where someone else may have the name of an entry. Its name and
realm are those of the ticket (`client_principal`), not the context's names, which take the realm of an enterprise name
from the name itself. The proxy does the same with `ClientSasl::kerberos_users`. `GSS-SPNEGO` does not negotiate the security layer:
the client seals or not. The server finds out from the client's first bytes after the bind (a SASL buffer
starts with its 4-byte length, an LDAP message with `0x30`) and answers the same way. The layer in effect
stays for the steps of a bind and is replaced after its last response: by the context of a successful
`GSS-SPNEGO`, `GSSAPI` or Sicily bind, else by none. A `GSSAPI` bind (RFC 4752) runs a raw Kerberos acceptor;
after the context, the acceptor sends the wrapped layer offer (none or confidentiality) and the client's wrapped
choice ends the bind with an empty token. Sicily uses sspi-rs's raw NTLM acceptor, which checks a single
identity: the server reads the user name from the AUTHENTICATE message and gives the acceptor that user's
credentials before the last step. Its challenge goes out in the matchedDN, encoded by
`encode_sicily_response`.

A connection is a boxed byte stream, so that StartTLS can replace the TCP stream with a TLS stream over it once
its response is sent. StartTLS is refused when TLS or a SASL layer is already in effect.

[IronRDP]: https://github.com/Devolutions/IronRDP
[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-5.1
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
