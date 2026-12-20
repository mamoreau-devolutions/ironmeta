# ironssh-fuzzing

Fuzzing oracles for ironssh, run by the cargo-fuzz targets of [`ironssh/fuzz`](../../fuzz) and, on the
stable toolchain, by `tests/smoke.rs` (fixed seeds and pseudo-random inputs), so CI exercises them too.

Each oracle takes arbitrary bytes and must neither panic nor loop; where a value decodes, its encoding must
decode to the same value:

- `message`: SSH messages (`Message`), with the round trip.
- `packet`: binary packet framing under each framing the client uses.
- `host_key`: host key and certificate blobs (CA signatures included), and signature checks with them.
- `user_key`: OpenSSH private key files and certificate lines.
- `known_hosts` and `ssh_config`: the text formats, looked up for a few hosts.
- `sftp`: SFTP requests and responses (round trip), extension replies, and the packet reader fed in pieces.
- `client`: a `ClientConnector` fed server bytes in pieces (identification line first), as a hostile server
  would send them before and during the key exchange.
- `server`: the in-process test server (`ServerConnector`, with a throwaway host key generated for the
  oracle) fed client bytes the same way.
