# ironmsrpc-connector

The sans-I/O association state machine of MS-RPC: bind and alter context with presentation contexts (NDR64
preferred, bind time feature negotiation), authentication through [sspi-rs] (NTLM, Kerberos, Negotiate), packet
integrity and privacy with header signing, fragmentation and reassembly, call IDs. It also holds the endpoint
mapper client (`epm`).

On Windows, `Credentials::with_backend(SspiBackend::System)` logs in with Windows' own SSPI instead, and
`Credentials::current_user()` as the current user, without a password. That library finds the KDC itself, or asks a
KDC proxy whose certificate the machine trusts (`kdc_url` with `https://`): with the URL of a KDC, or on another system, the
choice is an error.

This crate performs no I/O, except that Windows' SSPI may ask a domain controller during a step: `Binder` and `Association` take the PDUs received and return the PDUs to send.

The bind negotiates the first interface; the others are added with one alter_context each, because Windows
accepts at most one of the presentation contexts offered together.

```ignore
let mut binder = Binder::new(BindConfig::new(vec![epm::EPM]))?;
transport.send(&binder.start()?)?;
let mut association = loop {
    match binder.step(&transport.receive()?)? {
        BindStep::Send(pdus) => pdus.iter().try_for_each(|pdu| transport.send(pdu))?,
        BindStep::Done { auth3, association } => {
            if let Some(auth3) = auth3 {
                transport.send(&auth3)?;
            }
            break association;
        }
    }
};
let context = *association.context(&epm::EPM).unwrap();
let call = association.request(context.context_id, epm::OPNUM_EPT_MAP, None, &stub)?;
```

[sspi-rs]: https://github.com/Devolutions/sspi-rs
