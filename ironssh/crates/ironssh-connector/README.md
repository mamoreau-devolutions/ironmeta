# ironssh-connector

The sans-I/O client sequence: version exchange, key exchange and rekeying, host key verification, user
authentication (password, public key, keyboard-interactive, Kerberos through `gssapi-with-mic` and
[sspi-rs]) and channel multiplexing with flow control.

This crate performs no I/O.

[sspi-rs]: https://github.com/Devolutions/sspi-rs

Not implemented yet.
