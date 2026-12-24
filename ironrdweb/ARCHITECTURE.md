# Architecture

| Crate | Role |
| --- | --- |
| `ironrdweb-core` | Feeds, `.rdp` files, the session with its login, and the rewriting for a proxy, without I/O |
| `ironrdweb-tokio` | `TokioHttp`: HTTP/1.1 with TLS and Windows authentication |
| `ironrdweb-server` | A test server in memory |
| `ironrdweb` | The crates above, in one |
| `ironrdweb-cli` | The command-line tool |

## Who decides what

`Exchange` makes a `Request` and takes the `Response`, until the file is there. It follows the redirects and keeps the cookies,
and it is the only place that knows whether a host may have them. An `Http` client sends one request: it checks the certificate,
answers a 401 when `Request::allow_credentials` allows it, and stops at `Request::max_len`. So an HTTP client that a caller
brings cannot send the user's password to another host by following a redirect, as long as it does not follow any.

The login is a detour ([MS-TSWP] section 3.1.5): the feed redirects to a page, the page wants Windows authentication and answers
with `application/x-msts-webfeed-login`, and the whole body of that is the cookie `.ASPXAUTH`. The feed is then asked for again.
Later requests take the cookie along. When it is too old, the server redirects again, and the same steps get a new one. One
login for each exchange: a server that forgets the cookie at once would otherwise never end.

`document`, the address that a feed came from, belongs to every relative link in it. `Workspace` keeps the two together.

## Feeds

The XML becomes a small tree first, with the limits (size, depth, elements, attributes), and `Feed` reads from the tree. Elements
of another namespace are skipped, unknown ones too, and a value that cannot be read is as if it were not there, except for the ID
of a resource. A feed from a server with a small mistake is worth more than an error. What `Feed` does not know is not written
again either: for a proxy that is right, since it could be a link that nobody checked.

## `.rdp` files

The file stays a list of lines, so that what this library does not know survives. `RdpSettings` is a view of them, taken when it
is asked for. Of several lines with one name the last one counts, and `set` leaves only one. Values with line breaks are refused:
one could bring a second setting.

## The driver

`TokioHttp` keeps one connection to the feed's host for the next request, since NTLM logs in a connection. A server may have
closed it: when nothing of the answer came, the request goes out again on a new one, which is safe for a `GET`. Connections to
other hosts are not kept. The HTTP parser and the security context are those of `ironwmi-winrm`. The server has to prove
who it is with its last token, where the package has one.

[MS-TSWP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tswp/
