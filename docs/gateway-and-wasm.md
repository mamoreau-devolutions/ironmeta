# Devolutions Gateway and WebAssembly

How each ironmeta protocol reaches a target through [Devolutions Gateway], from a native client or from a
browser running the client compiled to WebAssembly, and what every project provides for it. References are
to the `devolutions-gateway` submodule (`devolutions-gateway/src/`) and to `ironrdp/crates/ironrdp-web`,
the model for a browser client.

## What the gateway offers

| Route | Transport | Authorization | What the gateway does |
| --- | --- | --- | --- |
| `GET /jet/fwd/tcp/{id}` | WebSocket | association token (`jet_cm=fwd`, `jet_aid={id}`), `?token=` | opens TCP to `dst_hst` (then `dst_alt`), copies bytes both ways |
| `GET /jet/fwd/tls/{id}` | WebSocket | same | opens TCP and TLS to the target itself (system roots, optional `cert_thumb256` pin); the client sees plaintext |
| `GET /jet/rdp` | WebSocket | token inside the RDCleanPath PDU | RDP only: X.224 and TLS done by the gateway, server certificate chain returned to the client |
| `GET /jet/jmux` | WebSocket | JMUX token, `dst_hst`/`dst_addl` filters (`host:0` = any port) | multiplexes many TCP channels over one WebSocket (`docs/JMUX-spec.md`) |
| raw TCP listener | TCP | preconnection blob v2 carrying the association token | byte forwarding (RDP credential injection when provisioned) |
| `POST /jet/KdcProxy/{token}` | HTTP | KDC token in the path (`krb_realm`, `krb_kdc`) | MS-KKDCP: forwards `KDC-PROXY-MESSAGE`s to the realm's KDC |

- WebSocket framing (`ws.rs`, `crates/transport/src/ws.rs`): binary messages carry the raw byte stream, with no
  length prefix and no meaning in message boundaries. Pings come from the gateway every 45 s; a Close reads as
  EOF; close codes 1000, 1011, 1014 (upstream connect failure) and 4000-4999 (application errors).
- `jet_ap` (application protocol) only picks the default port and RDP's special handling. Known values include
  `ldap` (389), `ldaps` (636), `ssh` / `sftp` / `scp` (22), `winrm-http-pwsh` (5985), `winrm-https-pwsh` (5986),
  `http`, `https`; any other string is accepted, so `smb`, `tds` and `msrpc` work with an explicit port.
- Credential injection and protocol interception exist only for RDP today (`credential_injection.rs`,
  `rdp_proxy/`): CredSSP is terminated on both sides, Kerberos towards the client is served by a synthetic
  in-process KDC (`cred.invalid`), and the gateway patches the MCS connect PDU. Every other protocol is a byte pipe.
- LDAP from the browser already works this way: the gateway's web UI uses a WebAssembly LDAP client
  (`@devolutions/ldap-wasm-js`) over `/jet/fwd/tcp/{id}` (LDAP) or `/jet/fwd/tls/{id}` (LDAPS), with a SASL
  Negotiate bind and a `kdc_proxy_url`. ironldap's browser path replaces that client.

## What every project provides

1. **A runtime-agnostic client.** The connection logic stays sans-I/O (`<project>-connector`). Next to
   `<project>-tokio`, an async driver over `futures` I/O traits (like `ironrdp-async` / `ironrdp-futures`), or a
   driver generic over the stream, so that one client runs over Tokio sockets and over a browser WebSocket.
   No `tokio::spawn`, timers or blocking threads in that path: timers and spawning are passed in or left to the
   caller.
2. **`wasm32-unknown-unknown` builds.** `core`, `pdu`, `connector` and the async driver compile for wasm32. CI-style
   check: `cargo check -p <crate> --target wasm32-unknown-unknown`. The connectors fail today only on `getrandom`
   (via sspi/picky): enable its WebAssembly backend in the browser crate the way `ironrdp-web/Cargo.toml` does,
   not in the libraries. No `ring`, and no `aws-lc-rs` in the wasm path (it does not build for wasm32): TLS in the
   browser, where needed, uses rustls with a pure-Rust provider, or is left to the gateway (`/jet/fwd/tls`).
3. **A browser crate, `<project>-web`** (wasm-bindgen), like `ironrdp-web`:
   - transport: `gloo-net`'s WebSocket as `AsyncRead`/`AsyncWrite`, opened on a gateway URL
     (`wss://gateway/jet/fwd/{tcp|tls}/{id}?token=...`) that the caller supplies;
   - Kerberos: only through a KDC proxy, `https://gateway/jet/KdcProxy/{token}`, with sspi's network requests
     sent by `fetch` (see `ironrdp-web/src/network_client.rs`); `tcp://`/`udp://` KDC URLs are refused in the
     browser;
   - a small JavaScript-facing API (connect, authenticate, the protocol's main operations, close), with
     `wasm-bindgen-test` tests where they can run headless.
4. **Gateway-ready relays.** The proxy building blocks (relay, filter, credential injection) take any
   `AsyncRead + AsyncWrite` on both sides, so the gateway can feed them a WebSocket stream on the client side.
   Terminate-and-reoriginate relays accept the client's credentials the way the gateway does for RDP (NTLM, and
   Kerberos with a service key, which is what the synthetic KDC needs), and authenticate upstream with injected
   credentials.
5. **Tests against the gateway path.** An in-process stand-in for `/jet/fwd/tcp` (a WebSocket server that dials the
   test server and copies bytes, following the framing rules above) so the WebSocket transport is tested natively:
   client → WebSocket → test server.

## Per protocol

| Project | Gateway route | Notes |
| --- | --- | --- |
| ironldap | `fwd/tcp` (LDAP, 3268), `fwd/tls` (LDAPS, 3269) | the reference: it replaces `ldap-wasm-js`. Over `fwd/tls` the client never sees the server certificate, so no tls-server-end-point channel binding: rely on SASL signing and sealing. StartTLS through `fwd/tcp` needs TLS in the browser. |
| ironsmb | `fwd/tcp` (445) | SMB2/3 signing and encryption are in-protocol, so the byte pipe is enough. Named pipes over SMB also give ironmsrpc a single-connection path. |
| ironsql | `fwd/tls` for TDS 8.0 strict encryption (TLS first); `fwd/tcp` for TDS 7.x | TDS 7.x wraps TLS inside PRELOGIN packets: the browser client must carry TLS itself (pure-Rust provider), or use strict mode. |
| ironssh | `fwd/tcp` (22) | SSH carries its own crypto: the byte pipe is enough. `ironssh-crypto` must stay buildable for wasm32. |
| ironmsrpc | `fwd/tcp` to 135 then the dynamic port (one association token each), ncacn_np over SMB (445, one connection), ncacn_http over `fwd/tls` (443/593), or a JMUX client | Dynamic endpoints need several connections: prefer named pipes over SMB or RPC over HTTP from the browser; a JMUX client (one WebSocket, many channels, `host:0` filter) covers ncacn_ip_tcp. |
| ironwmi | WinRM: `fwd/tcp` (5985) or `fwd/tls` (5986); DCOM: as ironmsrpc | WinRM is the browser path; `ironwmi-tokio`'s `aws-lc-rs` use must stay out of the wasm build. |

## Gateway-side follow-ups (not in this repository's projects)

Changes in the `devolutions-gateway` submodule, to be done by a session working there:

- protocol-aware routes for credential injection beyond RDP, using the ironmeta relays;
- a generic clean-path handshake (like RDCleanPath) that returns the target's certificate chain, for channel
  binding and for TLS-inside-the-protocol cases (TDS 7.x, LDAP StartTLS);
- `jet_ap` values for `smb`, `tds` and `msrpc` with default ports, and traffic audit and filtering hooks.

[Devolutions Gateway]: https://github.com/Devolutions/devolutions-gateway
