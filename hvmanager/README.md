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

## Console of one virtual machine

`hvmanager connect <server> <virtual machine>` opens only the console, and `hvmanager connect` asks for both.
`hvmanager /?` lists the options.

## Live tests

They are skipped unless their variable is set, and need a local Hyper-V host:

- `HVMANAGER_LIVE_LOCAL=1`: only reads.
- `HVMANAGER_LIVE_CRUD=1`: also makes, changes and deletes virtual machines and disks named `hvmanager-*`.

## Status

Not checked against a real host: replication and live migration between two hosts, Fibre Channel, physical DVD
drives, full-screen sessions on several monitors, and the resizing of an enhanced session after its logon.
On a node of a failover cluster, the Hyper-V Replica Broker is found and the replication settings, which it gives to
every node, can be changed there; this was never checked on a real cluster. Plug and Play devices (MTP and PTP: media players, phones, cameras) are
redirected on Windows, but were not checked with a real device. The event list reads the channels of
Hyper-V with the event log service ([MS-EVEN6]), and only the System log over WMI when the firewall of the host blocks
that service. The gallery of Quick Create is only for the local computer.

[MS-EVEN6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT).
