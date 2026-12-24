# ironwmi-winrm

A WinRM (WS-Management) client for WMI over any `futures` byte stream: a TCP socket, a TLS stream, or a
WebSocket to Devolutions Gateway's `/jet/fwd/tcp` (port 5985) or `/jet/fwd/tls` (port 5986, the gateway doing
TLS; `Target::end_point_hash` then binds the authentication with a known `tls-server-end-point` hash, such as
the certificate thumbprint the gateway token pins). It spawns no task and uses no timer, and with sspi-rs it blocks only if the [`KdcSender`] does, so it
runs on any executor and in a browser (`wasm32-unknown-unknown`, see `ironwmi-web`).

- Authentication: NTLM, Kerberos or Negotiate through sspi-rs or, by choice, the SSPI of Windows, with WinRM
  message encryption over HTTP. The latter finds the KDC itself, or asks a KDC proxy (an `https://` URL, whose certificate the machine trusts), and blocks the thread meanwhile. sspi-rs's KDC
  requests go through a [`KdcSender`]: a KDC proxy (MS-KKDCP) POSTed with `fetch` in a browser, or a blocking
  sspi-rs network client natively ([`Blocking`]).
- Operations: WQL queries, associators and references, get, invoke (typed with class definitions), create,
  put, delete, event subscriptions, and `forward` for relays.
- Timeouts and reconnection are the caller's: a client whose connection failed reports it with
  [`WinRmClient::is_usable`], and a new stream makes a new client.

`ironwmi-tokio`'s `WinRmClient` adds connecting, TLS, CredSSP, timeouts and reconnection on Tokio.
