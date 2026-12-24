# CLAUDE.md

Rust implementations of Microsoft protocols in one Cargo workspace. Read the root `README.md` for the
layout, conventions (layering, no `ring`, picky for ASN.1/X.509/crypto, sspi-rs for authentication,
workspace lints) and commands. Each project has its own `README.md` and `ARCHITECTURE.md`: read the one of
the project you work on before changing it.

## Working model: many sessions, one checkout, master only

This repository is worked on **directly on `master`, in a single checkout, by several Claude sessions at the
same time**, usually one per project. There are no branches and no worktrees, on purpose. Anything you run
can affect another session's uncommitted work, so these rules are mandatory.

### Stay in your project

- Edit only files under the project you were given: `<project>/`, and `dotnet/<project>/` for its C# port. If the task needs a change elsewhere
  (another project, a submodule, CI, the root README), stop and say so in your report instead of making it.
- Root `Cargo.toml`: touch only your project's `# == <project> == #` section of `[workspace.dependencies]`
  (and its `members` / `exclude` entries when adding a project). Leave the lints, profiles and other
  sections alone.
- `README.md`, `.github/`, `.gitmodules`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml` and the
  submodules are shared: change them only when the task explicitly asks for it.

### Scope every cargo command

- Always use `-p <crate>` (one or several). Never `--workspace`: another session's work in progress may not
  compile, and its warnings would fail your clippy run.
- Format with `cargo fmt -p <crate>`, never `cargo fmt --all`, which rewrites other sessions' files.
- Never run `cargo update` (whole lockfile) or `cargo clippy --fix` / `cargo fix` beyond your crates.
- `Blocking waiting for file lock on build directory` means another session is building in the shared
  `target/`. Wait; do not set a different `CARGO_TARGET_DIR` unless asked.

```sh
cargo fmt -p ironldap-core -p ironldap-pdu
cargo clippy -p ironldap-core -p ironldap-pdu --all-targets -- -D warnings
cargo test -p ironldap-core -p ironldap-pdu
```

### C# (`dotnet/`)

Every project is implemented twice, in Rust and in C# under `dotnet/<project>/`. Read `dotnet/README.md` and
`dotnet/PORTING.md` before working on the C# side.

- Run `dotnet` from `dotnet/` (its `global.json` pins the SDK), on your own solution, with your own output directory:
  `dotnet test ironldap/Devolutions.IronLdap.slnx --artifacts-path ../target/dotnet/ironldap`. Sessions that share one
  would overwrite each other's files. Format with `dotnet format <your solution>`.
- `dotnet/common/`, `dotnet/*.props`, `dotnet/*.targets`, `dotnet/global.json` and `PORTING.md` are shared: change them
  only when the task asks for it. Commit your solution file together with the projects it lists.
- No new package without the user's approval.

### Commit only your own paths

- Stage and commit by pathspec, so changes other sessions have staged stay out of your commit:

  ```sh
  git add ironldap/
  git commit -m "..." -- ironldap/
  ```

  Add `Cargo.toml` and `Cargo.lock` to both commands only when you changed them.
- Before committing `Cargo.lock`, run `git diff Cargo.lock`: it must contain only packages your change
  added. If it also holds other sessions' entries, commit only your hunks: save them as a patch, stage it with
  `git apply --cached`, and run `git commit` without a pathspec (a pathspec commit takes the whole working-tree
  file). Never commit a manifest change without its lock entries: CI builds with `--locked`.
- Never `git add -A`, `git add .`, `git commit -a`, `git stash`, `git reset`, `git checkout -- .`,
  `git restore .`, `git clean`, `git rebase`, `git commit --amend` of a commit you did not just make, or
  create branches.
- Never `git push`. The coordinating session checks master against CI (fmt, clippy, tests, no-ring, on a
  clean export) and pushes it as work lands, so commit each working milestone and it will go out.
- If git reports that `.git/index.lock` exists, another git command is running: wait a few seconds and
  retry. Never delete the lock file.

## Projects and dependencies

| Project | State | Depends on |
| --- | --- | --- |
| `ironsql` | implemented (client, pooling, test server, proxy, web client, fuzzing) | sspi, picky |
| `ironsmb` | implemented (client, signing/encryption, DFS, test server, proxy, web client) | sspi, picky |
| `ironldap` | implemented (client, test server, proxy, web client, fuzzing) | sspi, picky |
| `ironmsrpc` | implemented (client, DCOM, interface crates, test server, proxy, web client) | sspi; `ironmsrpc-tokio` → ironsmb (named pipes) |
| `ironssh` | implemented (client, SFTP, test server, proxy, web client, fuzzing) | sspi, picky |
| `ironradius` | implemented (client, accounting, RadSec, test server, proxy) | — |
| `ironrdweb` | implemented (RemoteApp and desktop feeds: client, test server, proxy) | ironwmi-winrm (HTTP and Negotiate); tests: ironmsrpc-server |
| `irongpo` | core implemented (formats and order of group policies, no I/O); reading and writing over LDAP and SMB is planned | — (planned: ironldap, ironsmb) |
| `ironwmi` | implemented (DCOM and WinRM clients, test server, proxy, web client, fuzzing) | ironmsrpc (NDR, DCOM, Tokio, proxy, server); WinRM is its own `ironwmi-wsman`, not ironposh |

- In-tree crates use **picky from crates.io**, and **sspi from the `sspi-rs/` submodule's `ironmeta` branch**
  through `[patch.crates-io]` in the root `Cargo.toml`: a git source pinned to a rev, not a path, because CI
  does not check out submodules. Keep that rev equal to the `sspi-rs` submodule pointer; a change in sspi-rs
  reaches the workspace only once it is pushed and the rev is moved. C# uses the same commit, as a `Devolutions.Sspi`
  package in a local feed (`dotnet/build-sspi.ps1`): move its version too. A change in `picky-rs/` does not reach the
  workspace until it is released or patched the same way.
- Every project's proxy terminates the client's authentication and re-authenticates to the target, for
  Devolutions Gateway's RDP-style credential injection; the gateway side lives in the `devolutions-gateway`
  submodule.
- A crate that depends on another project's crate needs that crate listed in `[workspace.dependencies]` in
  the other project's section: ask, or do it only if the task says so.

## Submodules

`ironposh`, `sspi-rs`, `ironrdp`, `picky-rs` and `devolutions-gateway` are separate repositories on their `ironmeta` branch, with
their own workspace, lockfile, lints and toolchain. Work in one only when the task names it, one session per
submodule: commit inside the submodule on its `ironmeta` branch. Bumping the submodule pointer in ironmeta is
a shared-file change (see above).

## Protocol references

The `windows-protocols` skill looks up the Microsoft Open Specifications (MS-RPCE, MS-DCOM, MS-ADTS, MS-WMI,
MS-WMIO, MS-SMB2, MS-TDS, ...). Prefer it over memory for message layouts and field definitions.
