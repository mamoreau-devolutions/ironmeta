# ironldap-connector

The sans-I/O LDAP connection sequence:

- `Bind`: anonymous, simple and SASL binds ([RFC 4513]) through [sspi-rs]: `GSS-SPNEGO` with NTLM, Kerberos
  or Negotiate, and `GSSAPI` (Kerberos, [RFC 4752]); Sicily NTLM ([MS-ADTS] 5.1.1.1.3); TLS channel binding
  (`tls-server-end-point`); on Windows, the system SSPI library instead of sspi-rs, to log in as
  the current user (`Credentials::current_user`, `SspiBackend`)
- `SaslLayer`: the SASL security layer (signing and sealing of every message) negotiated by a bind
- `start_tls_request` / `check_start_tls_response`: the StartTLS extended operation
- `RootDse`: the rootDSE search and the attributes a client needs before it binds

The driver (such as `ironldap-tokio`) assigns message ids, writes and reads the messages, and runs the TLS
handshake. This crate performs no I/O, except `KdcClient`, the blocking KDC transport handed to sspi-rs.

[RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513
[RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
