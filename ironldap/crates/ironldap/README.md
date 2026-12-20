# ironldap

Meta crate of [IronLDAP](https://github.com/mamoreau-devolutions/ironmeta/tree/master/ironldap): re-exports the
IronLDAP crates.

- `core`: byte cursors and BER primitives (`ironldap-core`)
- `pdu`: LDAPv3 messages, filters, controls and extended operations, with the Active Directory ones
  (`ironldap-pdu`)
- `connector`: the sans-I/O bind (simple, SASL `GSS-SPNEGO` and `GSSAPI`), the SASL security layer,
  StartTLS and the rootDSE (`ironldap-connector`)
- `tokio`: the Tokio client (`ironldap-tokio`, feature `tokio`, on by default); its main types are also
  re-exported at the root

Features: `tokio` (default), `kdc-proxy` (default): Kerberos through a KDC proxy (`https://` KDC URLs).

```rust,ignore
use ironldap::{Auth, Client, ClientConfig, connector::Credentials};

let config = ClientConfig::new("dc.example.com")
    .with_auth(Auth::Sasl(Credentials::new("EXAMPLE\\alice", "password")));
let client = Client::connect(&config).await?;
let root = client.root_dse().await?;
```
