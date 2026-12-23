# system-sspi

Client security contexts of Windows' own SSPI (`secur32.dll`): NTLM, Kerberos and Negotiate. It is what the protocols of this
repository use when their caller chooses the system's security library instead of [sspi-rs](https://github.com/Devolutions/sspi-rs).
Only this library can log in as the current user, without a password. It uses the Kerberos tickets, the KDC discovery and the
policies of the machine, so it takes no KDC address.

The crate is empty on other systems. All of its `unsafe` code is calls to Windows.

- `Context`: one login. `step` until it is complete, then `sign`, `verify`, `encrypt`, `decrypt` on separate buffers, or `wrap`
  and `unwrap` on one, and `session_key`.
- `Identity`: the user of the calling thread, a user captured earlier, or an account with its password.
- `CurrentUser`: the user of the thread that made it, for a connection that opens later on another thread.
- `Options`: what the protocol asks for: signing, sealing, DCE style, delegation, channel bindings.

Credentials handles are shared by all the contexts of one identity in the process. Windows makes a login fail when credentials
of the same account are acquired during its first step, even with another password or package: the crate keeps the two apart,
one account at a time. For the current user, an identity is the logon session of the
thread, as an application may impersonate one user after another.

A login that ends without the signing, encryption, replay detection or message order that was asked for fails with
`Error::NotGranted`, before its last token goes to the server. The same goes for the server's proof of its identity, which is
always asked for, except with NTLM, which has none. Delegation is the domain's to give: `Context::attributes` tells.

`Context::step` blocks: Windows may ask a domain controller. Call it from a thread that may wait.

The server side is not here: nothing needs it.
