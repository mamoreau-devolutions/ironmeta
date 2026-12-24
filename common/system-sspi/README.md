# system-sspi

Client security contexts of Windows' own SSPI (`secur32.dll`): NTLM, Kerberos and Negotiate. It is what the protocols of this
repository use when their caller chooses the system's security library instead of [sspi-rs](https://github.com/Devolutions/sspi-rs).
Only this library can log in as the current user, without a password. It uses the Kerberos tickets, the KDC discovery and the
policies of the machine, so it takes no KDC address, but it can be told to go through a KDC proxy (MS-KKDCP).

The crate is empty on other systems. All of its `unsafe` code is calls to Windows.

- `Context`: one login. `step` until it is complete, then `sign`, `verify`, `encrypt`, `decrypt` on separate buffers, or `wrap`
  and `unwrap` on one, and `session_key`. Where encryption was asked for, a message that is only signed is refused;
  `unwrap_signed` takes the ones that a protocol does not encrypt.
- `Identity`: the user of the calling thread, a user captured earlier, or an account with its password.
- `CurrentUser`: the user of the thread that made it, for a connection that opens later on another thread.
- `Options`: what the protocol asks for: signing, sealing, DCE style, delegation, channel bindings, a KDC proxy.
- `KdcProxy`: from its `https://` URL, for an account or the current user. The machine must trust its certificate. Windows
  remembers for a while, and for the whole machine, which proxy it reached a realm through, and asks that one instead of
  another given meanwhile. It does not use a proxy for a user of a logon that only counts on the network (`runas /netonly`).

Credentials handles are shared by all the contexts of one identity in the process. Windows makes a login fail when credentials
of the same account are acquired during its first step, even with another password or package: the crate keeps the two apart,
one account at a time. For the current user, an identity is the logon session of the
thread, as an application may impersonate one user after another.

Others in the process that acquire credentials of an account, without this crate, can break a handle for as long as it is open.
A context whose step fails therefore ends the sharing of its handle: the next one acquires another.

An account logs in as the process does, whomever the thread impersonates. A thread that may only identify the user it
impersonates cannot log in as that user: `Error::IdentificationOnly`.

Negotiate chooses between Kerberos and NTLM, and nothing else.

A login that ends without the signing, encryption, replay detection or message order that was asked for fails with
`Error::NotGranted`, before its last token goes to the server. The same goes for the server's proof of its identity, which is
always asked for, except with NTLM, which has none, though Windows reports one. Delegation is the domain's to give:
`Context::attributes` tells.

Every `Context::step` may block, with NTLM too, and so may `Context::new`: Windows may ask a domain controller, and the logins of
one account wait for one another. Call them from a thread that may wait.

The server side is not here: nothing needs it.
