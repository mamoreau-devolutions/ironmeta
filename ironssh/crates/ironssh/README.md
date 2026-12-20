# ironssh

Meta crate of [IronSSH](https://github.com/mamoreau-devolutions/ironmeta/tree/master/ironssh): re-exports the
IronSSH crates as `core`, `pdu`, `crypto`, `connector` and, with the default `tokio` feature, `tokio`.

```rust,ignore
use ironssh::tokio::{Client, Config, Credentials, HostKeyPolicy};

let config = Config::new(
    Credentials { username: "user".into(), password: Some(password) },
    HostKeyPolicy::Sha256Fingerprints(vec![known_fingerprint]),
);
let client = Client::connect("ssh.example.test:22", config).await?;
let output = client.exec("whoami").await?;
```
