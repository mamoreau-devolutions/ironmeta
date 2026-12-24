# ironradius-core

What RADIUS is made of, without I/O: packets and attributes, the authenticators, hidden passwords and keys, PAP, CHAP and
MS-CHAPv2, and the checks of both ends.

- A client makes a `Request`, `Request::seal`s it for a server, and `Sealed::open`s the answer.
- A server `Received::open`s the packet, reads its `Request`, and `Received::seal`s a `Response`.
- `Request` and `Response` are readable: what the shared secret hides is in `Request::password` and `Response::protected`, and
  what belongs to one packet (`Message-Authenticator`, `Proxy-State`) is not there. A proxy opens with one secret and seals
  with another.
- `Retransmitter` says when to send again.
