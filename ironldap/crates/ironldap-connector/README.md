# ironldap-connector

The sans-I/O LDAP connection sequence:

- `Bind`: anonymous, simple and SASL `GSS-SPNEGO` binds ([RFC 4513]), with NTLM, Kerberos or Negotiate through
  [sspi-rs], and TLS channel binding (`tls-server-end-point`)
- `SaslLayer`: the SASL security layer (signing and sealing of every message) negotiated by a bind
- `start_tls_request` / `check_start_tls_response`: the StartTLS extended operation
- `RootDse`: the rootDSE search and the attributes a client needs before it binds

The driver (such as `ironldap-tokio`) assigns message ids, writes and reads the messages, and runs the TLS
handshake. This crate performs no I/O, except `KdcClient`, the blocking KDC transport handed to sspi-rs.

[RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513
[sspi-rs]: https://github.com/Devolutions/sspi-rs
