# ironsmb-proxy

Building blocks of an SMB2/SMB3 proxy ([MS-SMB2]) that accepts a client's connection, opens one to the server,
and forwards the messages while a gateway inspects and filters the requests.

## The relay

`Relay` is sans I/O: it takes whole frames from either side (`FrameReader` cuts them out of a byte stream) and
says what to send to each side (`Output`). It forwards every frame byte for byte and follows the connection from
what passes: the share of each tree (from TREE_CONNECT), the path of each open (from CREATE), the sessions the
server asked to encrypt. A `Filter` decides for each request it can read (`RequestInfo`: command, session, tree,
share, path, handle, the decoded body, so create options, desired access, disposition, FSCTL/IOCTL code...):

- `Verdict::Allow`: forwarded unchanged;
- `Verdict::Deny(status)`: the client gets an error response with that status. The server gets an ECHO with the
  same message ID and credit charge instead, so the message sequence and the credits stay in step on both sides
  (the error response carries the credits the server granted for the ECHO);
- `Verdict::Rewrite(body)`: forwarded with that body (same header);
- `on_opaque`: an encrypted frame, or a compressed one with an algorithm the relay does not know, which cannot be
  read: forwarded, or the connection ends. Other compressed frames are decompressed, filtered like plain ones
  and forwarded as they came unless the filter changes them;
- `on_response`: the final status of each forwarded request.

In a compound, a related request after a denied one is denied with it.

`relay_streams` (feature `tokio`, on by default) drives a relay between two Tokio byte streams that the caller
opened: what Devolutions Gateway has once it accepted a client (TCP, or its WebSocket as a stream) and connected
to the server on port 445. The relay is sans I/O, so another runtime drives it the same way.

## Policies

`Policy` is a `Filter` from rules, as a gateway configures one, and denies what they do not allow: shares by name
(or any), named pipes on `IPC$`, path prefixes, read-only access (no opening for write or delete, no creating or
overwriting, no WRITE, SET_INFO or copy made by the server outside pipes), commands, FSCTLs (`allow_fsctl`, on top of `BASELINE_FSCTLS`),
and opaque frames (refused unless `allow_opaque`).

## What a relay sees

SMB2 headers are in the clear unless the message is encrypted; signing protects messages without hiding them.

| Session | Visible | Deny | Rewrite |
| --- | --- | --- | --- |
| Not signed (guest, or neither side requires signing and the client does not sign, like Windows clients towards a server that does not require it) | every request | yes: error response, ECHO to the server | yes |
| Signed (`SMB2_FLAGS_SIGNED`; always for SMB 3.1.1 servers that require signing, and the default of ironsmb's client) | every request, its share and path | ends the connection: the client expects a signed answer the relay cannot make | ends the connection |
| Encrypted session (`SMB2_SESSION_FLAG_ENCRYPT_DATA`) | NEGOTIATE and SESSION_SETUP only | no: frames are opaque, forward or close | no |
| Encrypted share (`SMB2_SHAREFLAG_ENCRYPT_DATA`) | the TREE_CONNECT (signed), then nothing on that tree | the tree connect, by ending the connection | no |

The NEGOTIATE and the SESSION_SETUP exchange always pass untouched: SMB 3.1.1 hashes them into the keys
(preauthentication integrity) and 3.0.x clients validate the negotiation (FSCTL_VALIDATE_NEGOTIATE_INFO), so a
relay that changed them would break the session. A relay sees who authenticates (the NTLM or Kerberos tokens) but
cannot derive the keys.

## Terminate and re-originate

When requests are signed or encrypted, or when the proxy should authenticate to the server itself (credential
injection), `reoriginate` terminates the client's connection on the proxy and makes each request again on a
session the proxy set up with its own credentials (an ironsmb-tokio `Session`, `Session::request_raw`):

- `Terminator` (sans I/O) negotiates with the client (`InboundConfig`: dialects 2.0.2 to 3.1.1, ciphers, signing
  algorithms, signing required, session encryption), authenticates it (an `Authenticator`; `ntlm_users` accepts
  NTLM for the proxy's own accounts, `kerberos_users` Kerberos too, for those of the same realm), verifies and decrypts its requests and signs or encrypts the answers. It
  answers NEGOTIATE, SESSION_SETUP, LOGOFF, ECHO and FSCTL_VALIDATE_NEGOTIATE_INFO itself, and hands every other
  request over as a `Call`.
- The filter sees every call in the clear (`Visibility::Terminated`) and may deny or rewrite any of them; a denial
  is an ordinary error response and the connection goes on.
- Calls run concurrently; one that takes longer than half a second gets an interim response (`STATUS_PENDING`)
  so the client does not time out (CHANGE_NOTIFY, blocking locks). A CANCEL from the client cancels the outbound
  request.
- Trees and handles are the server's: tree and file IDs pass through unchanged, so related compounds work.
- Opens are made without oplocks, leases or durable handles, which belong to the proxy's connection and could
  not be broken or reconnected through it. Multichannel, session binding and reauthentication are not offered.

- `reoriginate_with_pipes` takes a `PipeInterceptor`, asked at the client's first write on each named pipe: it
  declines, and the pipe is relayed, or returns a service that gets both ends, the client's as messages with
  backpressure (`ClientPipe`) and the server's pipe that the client's CREATE opened, as an ironsmb-tokio `File`. That
  is how a proxy ends an RPC association whose own authentication the server would refuse. The filter still sees
  every request, and a service ends with its client.

The outbound session may use any credentials and any sspi network client, Kerberos through a KDC proxy included
(`ironsmb_tokio::KdcNetworkClient`).

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
