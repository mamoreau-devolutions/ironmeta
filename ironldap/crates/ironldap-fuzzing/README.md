# ironldap-fuzzing

Fuzzing oracles for ironldap: each takes arbitrary bytes and drives a decoder, a parser or the test server,
asserting that nothing panics, hangs or breaks an invariant.

The oracles are used by:

- the [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets in [`fuzz/`](../../fuzz) (nightly toolchain):

  ```sh
  cd ironldap/fuzz
  cargo +nightly fuzz run message
  ```

- the `smoke` test of this crate, which runs on the stable toolchain with every `cargo test`: it mutates
  generated messages, control values, filters and URLs for a few thousand iterations per oracle.

| Oracle | Input |
|---|---|
| `message` | An LDAP message: decoding it, then a round trip through the encoder, must give it back |
| `controls` | A control value (the first byte picks one of 30 controls): same round trip |
| `text` | A filter (printed and parsed back, and through BER), an LDAP URL, a ranged attribute description |
| `policy` | A message (the first byte picks the direction) through a proxy `Policy` with every kind of rule: a rewrite keeps the message ID, encodes, and passes the policy when checked again |
| `server` | A client's bytes to the in-memory test server, which must answer or close without hanging |
| `client` | A server's bytes to the async client while four handles on its connection run requests at once (one read late, past a small unread limit): every request must end, without panic or hang |
| `adws` | What Active Directory Web Services send: frames, then two messages of one session, whose documents must survive a round trip |
| `adws_proxy` | A message of the web services (the first byte picks the service) through the rules of the proxy, as a request and as an answer: what goes on must pass again, unchanged, once written and read |
