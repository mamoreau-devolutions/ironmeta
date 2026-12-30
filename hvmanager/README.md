# hvmanager

A clean-room, cross-platform Rust port of Hyper-V Manager built with:

- **[Rustolonia](https://github.com/Devolutions/rustolonia)** for the native desktop UI (Windows, macOS, and Linux) with **no MMC dependency**
- **[ironwmi](../ironwmi)** for Hyper-V WMI v2 management (`root\virtualization\v2`) over WinRM (HTTP, HTTPS, CredSSP) and DCOM
- **[IronRDP](../ironrdp)** (`ironrdp-vmconnect`) for the embedded VMConnect console (TCP port 2179, PCB V2 Enhanced & Basic session modes)

All Rust source code, UI layouts, and geometric vector icons are written from scratch without reusing any copyrighted code or image assets.

## Crates

| Crate | Purpose |
| --- | --- |
| `hvmanager-core` | Cross-platform Hyper-V WMI client (`HyperVClient`), domain model, formatting, and JSON preferences persistence |
| `hvmanager-rdp` | Embedded VMConnect RDP session engine built on `ironrdp-vmconnect`, `ironrdp-session`, and `ironrdp-tokio` |
| `hvmanager-ui` | Rustolonia cross-platform desktop UI (`hvmanager` binary) with 3-pane layout, dialogs, wizards, and VM console window |

## Building & Running

```sh
cd hvmanager
cargo test --workspace
cargo run -p hvmanager-ui
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT).
