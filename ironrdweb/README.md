# ironrdweb

A Rust implementation of RemoteApp and desktop feeds ([MS-TSWP]): what RD Web Access and its successors publish for a user, as
a list of applications and desktops with their icons and `.rdp` files. The protocol is sans-I/O, any HTTP client can carry it,
and there is one on Tokio. Its C# peer is in [`dotnet/ironrdweb`](../dotnet/ironrdweb).

## Implemented

- Feeds in schema 1.0, 1.1, 2.0 and 2.1: publishers, folders, applications and desktops, file types, icons in their sizes,
  terminal servers, and the `.rdp` file on each. They are read and written
- The login: the redirect to a page with Windows authentication, and the cookie that it gives. NTLM, Kerberos (also through a
  KDC proxy) and Negotiate, bound to the TLS connection, with sspi-rs or the SSPI of Windows
- Finding a feed: the usual address on a server, and the `_msradc` TXT record of an e-mail address (the caller asks DNS)
- `.rdp` files: typed settings for what is known, every other line kept as it is, UTF-8 and UTF-16, and whether the file says
  that it is signed
- For a proxy: a feed whose links lead to the proxy, with the resources that a filter lets through, and `.rdp` files that go
  through an RD gateway
- A test server, and a command-line tool: `cargo run -p ironrdweb-cli -- --help`

## What a server can do to a client

The feed is input like any other, and a server that was broken into, or another host that it names, gets no further than this:

- XML with a DTD, or with entities other than the five of XML, is refused, and so is what is too deep, too long or too large.
- Links and redirects lead only to the host of the feed: same scheme, name and port. `OtherHosts::WithoutCredentials` lets icons
  and `.rdp` files come from elsewhere, without credentials, cookies or logins.
- `http://` is refused, unless `Options::allow_http` is set.
- Only `.rdp` files are downloaded, never programs or scripts, which the specification allows a server to name.
- A `.rdp` file says where a client connects and what it shares there. This library reports a signature and **does not check
  it**: show the user the name of the server, as Remote Desktop Connection does.
- Names, titles and folders are text of the server: whoever shows them, or makes files of them, has to treat them so.

## The proxy

`FeedRewriter` gives the client a feed with the proxy's addresses, and the proxy a table of what these stand for. The proxy
asks the server only for what is in that table, because its own account may see more than the client. Rewrite the feed again for
each user, and keep the tables apart. `GatewayRewrite` sets the gateway in a `.rdp` file and takes out the signature, which
no longer fits: clients then warn about an unknown publisher unless the proxy signs the file itself.

## Not implemented

- Checking and making signatures of `.rdp` files
- The login page of the web site, which is a form for people: when a feed leads to one, the error says so. A cookie from there
  can be given to `Session::set_cookie`
- Basic, client certificates and HTTP proxies in the Tokio driver. `Http` has room for a client that can do them
- Workspaces of Azure Virtual Desktop, whose login is OAuth
- Reconnecting to running sessions, which has a protocol of its own ([MS-RDWR])

## Testing

```sh
cargo test -p ironrdweb-core -p ironrdweb-tokio -p ironrdweb-server -p ironrdweb-cli
```

The parser was checked with the example feeds of the specification, and the client runs against the test server. It was not
tried with RD Web Access yet.

[MS-RDWR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdwr/
[MS-TSWP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tswp/
