# Devolutions.HvManager

Cross-platform, clean-room C# / .NET 10 / Avalonia UI port of Hyper-V Manager (`hvmanager`), with zero MMC dependency and NativeAOT/trimming analyzer safety.

## Architecture

- **`Devolutions.HvManager.Core`**: Domain models, Hyper-V WMI v2 client over `Devolutions.IronWmi` (WinRM + DCOM fallback), formatting helpers, and source-generated JSON persistence.
- **`Devolutions.HvManager.Rdp`**: Embedded Hyper-V VMConnect RDP console engine powered by the `Devolutions.IronRdp` C# FFI NuGet package (PCB V2 -> TLS -> CredSSP -> X.224 HYBRID, EGFX, K64 compression, MS-RDPEDISP dynamic display resizing, Enhanced -> Basic fallback).
- **`Devolutions.HvManager.Desktop`**: NativeAOT-safe Avalonia UI (`net10.0`, WinExe on Windows) 3-pane Hyper-V Manager window, VMConnect console window, and all management dialogs & wizards.
- **`Devolutions.HvManager.Tests`**: the ported Rust unit tests, one `<Module>Tests.cs` file per Rust module.

## Building & Testing

Run from `dotnet/`:

```powershell
dotnet build hvmanager/Devolutions.HvManager.slnx --artifacts-path ../target/dotnet/hvmanager
dotnet test hvmanager/Devolutions.HvManager.slnx --artifacts-path ../target/dotnet/hvmanager
```

## Status

The C# port follows the rewritten Rust code: every module of `hvmanager-core`, `hvmanager-rdp` and `hvmanager-ui` is
ported, with the Rust unit tests and the opt-in live tests (`HVMANAGER_LIVE_LOCAL=1`, `HVMANAGER_LIVE_CRUD=1`; run
the classes that change virtual machines one at a time).

The desktop app ports `hvmanager-ui` one module per file: the main window, menus, VM list, checkpoint tree and
details pane; the dialog toolkit (`Dialogs/Form.cs`, `Dialogs/Sections.cs`); every dialog and wizard; and the console
window (`VmConsole/`). `Ui/Reactive.cs` stands in for the signals, effects and memos of Rustolonia. Dialogs are opened
through the partial methods of `DialogLauncher` (`Dialogs/DialogLauncher.cs`).

Checked live: the main window, the console window against a running virtual machine (frames, menus, closing), and
the core live tests. Not checked on screen yet: most dialogs and wizards, console input, full screen on several
monitors, and everything the Rust README lists as unchecked (replication and migration between two hosts, clusters,
real Plug and Play devices). The DCOM transport was not tested, because the local host refuses DCOM.

The core follows the Rust module layout: `client/<m>.rs` becomes `Client/<M>.cs`, a part of
`public sealed partial class HyperVClient`, and `model/<m>.rs` becomes `Model/<M>.cs`. Everything is in the namespace
`Devolutions.HvManager.Core`. The conventions are written at the top of `Client/HyperVClient.cs`.

The port differs from the Rust code in these ways:

- Preferences are saved under `hvmanager-dotnet` so that the two versions do not share one file. The JSON is
  source-generated and keeps the serde names. A file of the first C# version (camelCase names) is renamed
  `config.json.old` and the defaults are used.
- The menu of the console window is drawn in the window, not a native menu. Outside Windows, a copied picture is
  pasted into the guest as the path of a PNG file.
- The Rust `console` module is `ConsoleDefaults`, so that it does not hide `System.Console`. The replication
  constants are in `ReplicationConstants`, and `authorization_changes` is `AuthorizationChangesOf`.
- `RowExtensions.Text` renders dates and intervals in DMTF form, as WMI sends them over DCOM, whatever the transport.
  `Number<T>` accepts negative values when `T` is signed.
- ironwmi and I/O exceptions pass through as they are; `HvException` carries the errors of hvmanager itself.
- Association queries use the ironwmi `AssociatorsAsync` and `ReferencesAsync` methods, not WQL strings.
- Job messages are read from CIM-XML strings and from embedded objects, because WinRM can return either.
- `ShareVmAsync` is an extension method in `Share`.
- There is no option for a custom TLS root CA.
