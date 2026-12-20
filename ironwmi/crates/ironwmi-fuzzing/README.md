# ironwmi-fuzzing

Fuzzing oracles for ironwmi, for what a hostile peer controls:

- `encoding_unit`: an MS-WMIO object (class or instance), which must encode and decode again to the same bytes.
- `object_array`: a smart enumerator ObjectArray.
- `dcom_response`: the stub of a DCOM response, given to every IWbemServices / IEnumWbemClassObject /
  IWbemCallResult decoder (the first byte picks one).
- `context`: an `IWbemContext` buffer.
- `wsman_response`: a WS-Management response envelope, given to every response decoder, with typing.
- `encrypted`: a WinRM encrypted multipart body.
- `server_request`: a request envelope to `ironwmi-server`'s responder (what clients control).

`tests/smoke.rs` runs them on the stable toolchain over seeds (specification vectors, generated envelopes and
messages) and mutations of them; set `IRONWMI_FUZZ_ITERATIONS` to run longer and `IRONWMI_FUZZ_SEED` to explore
other mutations. `../../fuzz` holds the cargo-fuzz targets (nightly).
