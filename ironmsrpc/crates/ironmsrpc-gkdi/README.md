# ironmsrpc-gkdi

The messages of the Group Key Distribution Protocol ([MS-GKDI], interface `ISDKey` v1.0), which domain controllers
serve over TCP. From its only method, `GetKey`, come the keys of DPAPI for groups (DPAPI-NG), such as those of the
passwords that LAPS encrypts.

`GetKeyRequest` and `GetKeyResponse` are encoded and decoded in either transfer syntax (NDR20 or NDR64). They are for
a server and for a proxy: the client, which also derives keys and decrypts, is in [sspi-rs]. The Group Key Envelope of
the response stays bytes.

A server must refuse less than packet privacy, as `ironmsrpc-server` does with `with_min_auth_level`: the answers have
secret keys. For the policy of a proxy, `ISDKEY_READS` is empty and `ISDKEY_ACTIONS` has `GetKey`.

```rust,ignore
let request = GetKeyRequest::decode(call.syntax, stub)?;
let response = match group_key(&request) {
    Ok(envelope) => GetKeyResponse { envelope: Some(envelope), status: 0 },
    Err(status) => GetKeyResponse { envelope: None, status },
};
response.encode(call.syntax)?
```

[MS-GKDI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gkdi/
[sspi-rs]: https://github.com/Devolutions/sspi-rs
