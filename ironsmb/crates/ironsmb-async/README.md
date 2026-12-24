# ironsmb-async

A runtime-agnostic [MS-SMB2] client over `futures` I/O: the same client runs on Tokio, async-std or smol, and in a
browser over a WebSocket (see `ironsmb-web`).

- **No runtime inside**: no `spawn`, no timers, no blocking threads. A connection is a [`Connection`] handle and a
  [`Driver`] future that moves the bytes: the caller runs it (`tokio::spawn`, `wasm_bindgen_futures::spawn_local`,
  or joined with the work). Requests from any number of tasks share the connection; responses are matched by
  message id, credits are tracked and multi-credit requests are used when the server allows them.
- **Same protocol code as `ironsmb-tokio`**: negotiation, session setup and message protection (signing,
  encryption, preauthentication integrity, VALIDATE_NEGOTIATE_INFO) come from `ironsmb-connector`.
- **Authentication without blocking**: Kerberos sends its KDC requests through an [`AsyncNetworkClient`] (a KDC
  proxy reached with `fetch` in a browser); NTLM needs none ([`NoNetwork`]).
- **Files**: open, read and write (pipelined), list, stat, rename, delete, truncate, flush, locks, query and set
  information, FSCTLs, change notifications, copies made by the server (`Tree::copy_file`). A dropped [`File`] is closed without waiting; a dropped request is
  cancelled with SMB2 CANCEL.
- **Named pipes** ([`Pipe`]): `transact` (`FSCTL_PIPE_TRANSCEIVE`), `read`, `read_message`, `write`, and the pipe
  as a `futures` `AsyncRead + AsyncWrite` stream, which is what DCE/RPC over `ncacn_np` needs.

```rust,no_run
use ironsmb_async::{Client, ClientConfig, Credentials, NoNetwork};

# async fn example<S>(stream: S) -> ironsmb_async::Result<()>
# where S: futures_util::io::AsyncRead + futures_util::io::AsyncWrite + Send + 'static {
let (client, driver) = Client::connect(stream, "fs.example.com", ClientConfig::default()).await?;
tokio::spawn(driver);
let session = client.authenticate(&Credentials::new("EXAMPLE\\alice", "..."), &NoNetwork).await?;
let share = session.tree_connect("data").await?;
let bytes = share.read_file("reports\\q3.csv").await?;

let ipc = session.tree_connect("IPC$").await?;
let pipe = ipc.open_pipe("srvsvc").await?;
let reply = pipe.transact(&[/* a DCE/RPC PDU */]).await?;
# Ok(())
# }
```

Not in this client (see `ironsmb-tokio` for them): oplocks and leases, durable handles, multichannel, DFS
resolution, automatic reauthentication (call `Session::reauthenticate`), request timeouts (wrap the futures with
the runtime's timer).

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
