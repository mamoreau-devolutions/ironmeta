# ironradius-tokio

The Tokio driver of [ironradius](../../README.md): `Client`, `Listener` and `Proxy`, over UDP, TCP and TLS (RadSec).

```rust,ignore
let client = Client::new(ClientConfig::new(vec![Server::udp("radius.example.com", secret)]))?;
let mut outcome = client.authenticate("alice", &Credential::Password(password), &[]).await?;
while let Outcome::Challenged(challenge) = outcome {
    let code = ask(challenge.response().reply_message());
    outcome = client.answer(&challenge, &Credential::Password(code)).await?;
}
```

- Each UDP request has a socket of its own, so its port cannot be guessed, and any number run at the same time. Over TCP and
  TLS, a connection carries one request at a time and is kept for the next.
- `Listener` serves the requests of known addresses to a `Handler`; `Proxy` is such a handler.
- TLS is rustls with aws-lc-rs.
