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
- `sftp_server`: `SftpServer` over `MemoryFs` on hostile requests (every reply must decode), and extended
  requests decoded and encoded back.
- `client`: a `ClientConnector` fed server bytes in pieces (identification line first), as a hostile server
  would send them before and during the key exchange.
- `server`: the in-process test server (`ServerConnector`, with a throwaway host key generated for the
  oracle) fed client bytes the same way.
- `client_session`: a client logged in to the test server, with a session channel open, fed message
  payloads the server sends as is (`ServerConnector::send_payload`): channel, global request and rekey
  handling after authentication, which the byte-level `client` oracle cannot reach through encryption.
- `key_exchange`: one key exchange per method (the post-quantum hybrids included) with a hostile peer: the
  server fed the client's ECDH init public value, or the client fed the server's reply (public value and
  signature), after a real `KEXINIT` exchange.
- `compression`: the zlib streams of `zlib@openssh.com`, a decompressor fed hostile payloads (which must stay
  within the packet limit) and a compression round trip.
