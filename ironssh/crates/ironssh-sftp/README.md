# ironssh-sftp

The SSH File Transfer Protocol, version 3 ([draft-ietf-secsh-filexfer-02]), the version OpenSSH (Windows
included) speaks, without I/O:

- `Init` / `Version` with extensions, `Request` (open, read, write, stat, directories, rename, links, ...)
  and `Response` (status, handle, data, name, attributes), each framed with its length and request id.
- `FileAttributes` with the optional fields of version 3, `OpenFlags`, `StatusCode`.
- `PacketReader` cuts a byte stream into packets, with a size limit.
- `extensions`: OpenSSH's extended requests as typed fields (`ExtendedRequest`: `posix-rename`, `statvfs`,
  `fstatvfs`, `hardlink`, `fsync`, `lsetstat`, `limits`, `expand-path`, `copy-data`, `home-directory`) and
  the `StatVfs` and `Limits` replies.

- `server`: `SftpServer`, the server side without I/O: it answers `SSH_FXP_INIT`, decodes requests, keeps
  the open handles, encodes the replies, and leaves the work to a `FileSystem` (open, read, write,
  directories, attributes, rename, links). It serves the extensions `posix-rename`, `hardlink`, `fsync`,
  `limits`, `lsetstat`, `expand-path` and `copy-data` (done on the server with the file system's reads and
  writes), plus `statvfs`, `fstatvfs` and `home-directory` when the file system implements them
  (`FileSystem::serves`); all are announced unless `with_extensions` keeps fewer. At most 512 handles are
  open at once (`with_max_handles`); `OPEN` and `OPENDIR` past that fail.
- `memory`: `MemoryFs`, an in-memory `FileSystem` for tests, with optional short reads and small directory
  batches to exercise clients; it serves every extension (made-up `statvfs` figures, `/home/<user>`). Its
  files hold at most 256 MiB together (`set_capacity`), so a write at a large offset fails instead of
  allocating.
- `local`: `LocalFs`, a local directory served as `/` with blocking `std::fs` calls: `..` stops at the root,
  paths whose existing part leads out of it through a symbolic link are refused (and, on Windows, drive
  letters and backslashes), links are followed but not created. The checks can race a process changing
  the directory meanwhile: serve a directory only the server writes to, or confine the server's user.

The I/O lives in `ironssh-tokio` (`SftpClient`), which runs it over the `sftp` subsystem of a session
channel; the tests there run `SftpServer` over `MemoryFs` behind the test SSH server and the proxy.

OpenSSH sends the two paths of `SSH_FXP_SYMLINK` in the reverse of the draft's order (target first);
`Request::Symlink` follows OpenSSH, which is what servers expect in practice.

[draft-ietf-secsh-filexfer-02]: https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02
