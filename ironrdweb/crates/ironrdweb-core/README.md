# ironrdweb-core

RemoteApp and desktop feeds ([MS-TSWP]) without I/O.

- `Feed`: what a server publishes, read from the XML of schema 1.1, 2.0 and 2.1, and written again.
- `RdpFile`: a `.rdp` file, line by line, with `RdpSettings` for what is known of it.
- `Session` and `Exchange`: the requests, the redirects, the cookies, and which host may see the credentials.
- `Client`: the same over any HTTP client, given as an implementation of `Http`.
- `FeedRewriter` and `GatewayRewrite`: for a proxy, a feed whose links lead to it, and `.rdp` files that go through a gateway.

[MS-TSWP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tswp/
