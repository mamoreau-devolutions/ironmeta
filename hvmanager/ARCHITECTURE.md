# hvmanager Architecture

`hvmanager` separates protocol/domain logic, RDP console transport, and desktop UI into three focused crates:

```text
hvmanager-ui (Rustolonia desktop app, no MMC)
  ├──► hvmanager-core (Hyper-V WMI v2 domain & async client) ──► ironwmi (WinRM / DCOM)
  └──► hvmanager-rdp  (VMConnect console session engine)     ──► ironrdp-vmconnect + ironrdp-session
```

## Clean-Room Design

- **No MMC dependency**: The left server tree, center VM table + checkpoints tree + bottom details tabs, and right context-sensitive Actions pane are implemented directly in Rustolonia (`DockPanel`, `Grid`, `GridSplitter`, `TabControl`, `ScrollViewer`, `PixelSurface`, `MenuBar`).
- **Cross-platform WMI**: All host, VM, checkpoint, switch, SAN, VHD, export, and import operations go through `ironwmi::WmiQueryClient`, supporting WinRM (HTTP 5985 with SPNEGO/NTLM/Kerberos message encryption, HTTPS 5986, CredSSP) and DCOM (RPC 135) from Windows, macOS, and Linux.
- **Embedded IronRDP VMConnect**: Connecting to a VM console opens a Rustolonia `Window` hosting a `PixelSurface` driven by `hvmanager-rdp`, speaking Hyper-V's **PCB V2 → TLS → CredSSP → X.224** front-end on port 2179 via `ironrdp-vmconnect` in both Enhanced Session Mode and Basic Session Mode.
- **Original vector icons**: Every toolbar, tree, and action icon is authored as original geometric SVG path data (`PathIcon`) in `hvmanager-ui/src/icons.rs`.
