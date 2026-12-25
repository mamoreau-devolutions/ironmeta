# ironmsrpc fuzzing

cargo-fuzz targets (nightly toolchain, Linux), outside the workspace:

| Target | What it checks |
| --- | --- |
| `pdu` | a PDU that decodes encodes again, to the same bytes |
| `dcom` | object references, activation, OXID resolver and `IRemUnknown` messages; the first byte picks the decoder |
| `stubs` | the response decoders of the interface crates, in NDR20 and NDR64; the first byte picks the decoder |
| `server` | a hostile client of `ServerConnection` |
| `netlogon` | the secure channel of Netlogon against someone without the secret: calls, first tokens, forged messages and answers |
| `bypass` | the relay of `ironmsrpc-proxy` in front of the server: a call the server takes is one the filter was shown (interface, operation, object, stub, protection) and allowed |

```sh
cd ironmsrpc/fuzz
cargo +nightly fuzz run --fuzz-dir . bypass -- -max_total_time=300 -malloc_limit_mb=64
```

`-malloc_limit_mb` makes a small message that asks for a large allocation a finding. After changing the relay, check
that `bypass` still finds something when a check of `Relay` is taken out: a target that finds nothing may be blind.
