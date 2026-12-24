# ironradius

A Rust implementation of RADIUS, the protocol that network devices and applications use to have a server check their logins,
often one that asks for a second factor. The protocol is sans-I/O, and the Tokio driver is a thin layer on top. Its C# peer is
in [`dotnet/ironradius`](../dotnet/ironradius).

## Implemented

- Logins and accounting ([RFC 2865], [RFC 2866], [RFC 2869]) with PAP, CHAP and MS-CHAPv2 ([RFC 2759], [RFC 2548]), whose
  answer proves that the server knows the password too
- `Access-Challenge` with `State`, over any number of rounds, as MFA servers ask for codes
- `Message-Authenticator` first in every `Access-Request` and `Status-Server` and in their answers, and required in both
  directions (CVE-2024-3596, "Blast-RADIUS")
- UDP with retransmission as [RFC 5080] says, TCP ([RFC 6613]) and TLS with client certificates (RadSec, [RFC 6614])
- Several servers: the next one takes over, and one that does not answer comes last for a while
- `Status-Server` ([RFC 5997]), from the client and at the listener
- MPPE keys and tunnel passwords in answers
- EAP messages, passed through: none of the methods of EAP is implemented
- A listener for known clients that answers repeated packets once, a test server, and a proxy
- A command-line tool: `cargo run -p ironradius-cli -- --help`

## Old peers without Message-Authenticator

Set `MessageAuthenticator::Optional` for that one server or client (`--old-server` on the command line). It gives up the
protection against CVE-2024-3596: without TLS, who can change the traffic on the way can turn a refused login into an accepted
one without knowing the secret. Answers with a `Proxy-State`, requests with a `Proxy-State` or an EAP message, and
`Status-Server` still need it. TLS is the better way out where the server has it.

RADIUS over UDP and TCP hides only passwords and keys, with MD5: names and everything else are readable, and a weak secret can
be found from one packet. Use long random secrets, and TLS where possible.

## The proxy

It ends the protection of its clients and makes a new one to the server, so that neither side learns the other's secret. A
filter sees each request, with its password readable, and may change, refuse or drop it, and changes the answers. `Policy` is a
filter with rules for users and methods.

- The user name and the password count in the hashes of CHAP and MS-CHAPv2: a filter cannot replace them there.
- `Proxy-State` goes back to the client and not on to the server.
- `Status-Server` is answered by the proxy itself: it says nothing about the server behind it.

## Not implemented

- Changes of a session that the server starts ([RFC 5176]), packets over 4096 bytes ([RFC 7930]), and DTLS ([RFC 7360])
- New passwords for expired ones in MS-CHAPv2 (`Response::mschap_error` says that one has expired, with `E=648`)
- MS-CHAP version 1, except through the proxy
- Finding servers through DNS

## Testing

```sh
cargo test -p ironradius-core -p ironradius-tokio -p ironradius-server -p ironradius-cli
```

The packets are checked with the examples of the RFCs, and the client, the listener and the proxy against each other and
against servers that forge their answers. The C# port runs against them too. They
were not tried with an implementation of others yet.

[RFC 2548]: https://www.rfc-editor.org/rfc/rfc2548
[RFC 2759]: https://www.rfc-editor.org/rfc/rfc2759
[RFC 2865]: https://www.rfc-editor.org/rfc/rfc2865
[RFC 2866]: https://www.rfc-editor.org/rfc/rfc2866
[RFC 2869]: https://www.rfc-editor.org/rfc/rfc2869
[RFC 5080]: https://www.rfc-editor.org/rfc/rfc5080
[RFC 5176]: https://www.rfc-editor.org/rfc/rfc5176
[RFC 5997]: https://www.rfc-editor.org/rfc/rfc5997
[RFC 6613]: https://www.rfc-editor.org/rfc/rfc6613
[RFC 6614]: https://www.rfc-editor.org/rfc/rfc6614
[RFC 7360]: https://www.rfc-editor.org/rfc/rfc7360
[RFC 7930]: https://www.rfc-editor.org/rfc/rfc7930
