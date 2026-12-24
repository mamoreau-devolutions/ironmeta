# ironrdweb-tokio

The HTTP client of [ironrdweb](../../README.md) on Tokio: HTTP/1.1 over TLS, with NTLM, Kerberos and Negotiate.

```rust,ignore
let http = TokioHttp::new(HttpConfig::new(Credentials::new(r"EXAMPLE\alice", password)))?;
let client = Client::new(http, feed_url("rds.example.com")?, Options::default())?;
let workspace = client.feed().await?;
for resource in workspace.feed.resources() {
    println!("{}", resource.name());
}
```
