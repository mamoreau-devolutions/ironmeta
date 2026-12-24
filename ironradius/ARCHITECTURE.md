# Architecture

| Crate | Role |
| --- | --- |
| `ironradius-core` | Packets, authenticators, password methods, and the checks of both ends, without I/O |
| `ironradius-tokio` | `Client`, `Listener` and `Proxy` over UDP, TCP and TLS |
| `ironradius-server` | A test server in memory |
| `ironradius` | The crates above, in one |
| `ironradius-cli` | The command-line tool |

RADIUS is small enough for one core crate, where the other projects have three.

## Readable and sealed

`Request` and `Response` are what is meant; `Sealed` and `Received` are packets with a secret and an authenticator. Everything
that belongs to one packet is made when it is sealed and gone when it is opened: `Message-Authenticator`, the hidden
`User-Password`, `Proxy-State`, and the salted keys. So a proxy is no special case: it opens with one secret and seals with
another, and cannot forget to hide something again. `Received::open` adds the `CHAP-Challenge` that a client may leave out when
its authenticator is the challenge, since that authenticator ends there.

## Whom to believe

- An answer counts when it comes from the server's address to the port of this request, and its identifier, its authenticator
  and its `Message-Authenticator` are right. A wrong one ends nothing: over UDP anybody can send it, so the client drops it,
  goes on waiting, and names it as the reason when nothing better comes. The same holds for "port unreachable".
- Over TCP and TLS a wrong packet ends the connection, by RFC 6613.
- Accounting packets have no `Message-Authenticator` (RFC 2869 section 5.19): their authenticator depends on the secret. One
  that is there anyway is checked, with either of the two authenticators that servers take for it.
- The checksums are compared in constant time.
- A listener knows clients by their address, and over TLS also by a certificate when it has an issuer for them.

## Sending again

The same bytes go out again, so that the server knows the packet: it answers repeated packets from memory (`Listener` for 30
seconds), and does not start a login on a phone twice. The next server gets a new packet, since its secret is another. A login
that is waiting for the user's answer stays with its server, the only one that knows its `State`; the proxy remembers it for
its clients.

The client's timeout is for each server. For servers that wait until the user confirms on a phone, raise
`RetryPolicy::max_duration`: the next server would start a second confirmation.
