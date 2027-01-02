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

The port of the rewritten Rust `hvmanager-core` is under way. Its foundation is ported: errors, follower, formatting,
connection, persistence, console options, VM sharing, the model base, the clock, jobs, and the client base with all its
helpers. The remaining client and model modules come next, in files marked `TODO(wave2)`.

The desktop app ports the Rust `hvmanager-ui` one module per file. The foundation is in place:
- The main window, the menus, the VM list, the checkpoint tree and the details pane.
- The state, the backend and the commands.
- The dialog toolkit (`Dialogs/Form.cs`, `Dialogs/Sections.cs`).
- The small dialogs (about, questions, columns, connect to server, browse, jobs and events).

`Ui/Reactive.cs` stands in for the signals, effects and memos of Rustolonia. The other dialogs and the console are
opened through the partial methods of `DialogLauncher` (`Dialogs/DialogLauncher.cs`). Until a dialog is ported, its
body in `Dialogs/NotPorted/` says it is not available. To port one, delete its `NotPorted` file and implement the same
partial methods in the new dialog file.

The core follows the Rust module layout: `client/<m>.rs` becomes `Client/<M>.cs`, a part of
`public sealed partial class HyperVClient`, and `model/<m>.rs` becomes `Model/<M>.cs`. Everything is in the namespace
`Devolutions.HvManager.Core`. The conventions are written at the top of `Client/HyperVClient.cs`.

The port differs from the Rust code in these ways:

- Preferences are saved under `hvmanager-dotnet` so that the two versions do not share one file. The JSON is
  source-generated and keeps the serde names.
- The Rust `console` module is `ConsoleDefaults`, so that it does not hide `System.Console`. The replication
  constants are in `ReplicationConstants`, and `authorization_changes` is `AuthorizationChangesOf`.
- `RowExtensions.Text` renders dates and intervals in DMTF form, as WMI sends them over DCOM, whatever the transport.
  `Number<T>` accepts negative values when `T` is signed.
- ironwmi and I/O exceptions pass through as they are; `HvException` carries the errors of hvmanager itself.
- Association queries use the ironwmi `AssociatorsAsync` and `ReferencesAsync` methods, not WQL strings.
- Job messages are read from CIM-XML strings and from embedded objects, because WinRM can return either.
- `ShareVmAsync` is an extension method in `Share`.
- There is no option for a custom TLS root CA.
