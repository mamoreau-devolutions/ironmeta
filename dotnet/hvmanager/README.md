# Devolutions.HvManager

Cross-platform, clean-room C# / .NET 10 / Avalonia UI port of Hyper-V Manager (`hvmanager`), with zero MMC dependency and NativeAOT/trimming analyzer safety.

## Architecture

- **`Devolutions.HvManager.Core`**: Domain models, Hyper-V WMI v2 client over `Devolutions.IronWmi` (WinRM + DCOM fallback), formatting helpers, and source-generated JSON persistence.
- **`Devolutions.HvManager.Rdp`**: Embedded Hyper-V VMConnect RDP console engine powered by the `Devolutions.IronRdp` C# FFI NuGet package (PCB V2 -> TLS -> CredSSP -> X.224 HYBRID, EGFX, K64 compression, MS-RDPEDISP dynamic display resizing, Enhanced -> Basic fallback).
- **`Devolutions.HvManager.Desktop`**: NativeAOT-safe Avalonia UI (`net10.0`, WinExe on Windows) 3-pane Hyper-V Manager window, VMConnect console window, and all management dialogs & wizards.
- **`Devolutions.HvManager.Tests`**: xUnit test suite covering models, formatting, persistence, keymap scancodes, and WMI helpers.

## Building & Testing

Run from `dotnet/`:

```powershell
dotnet build hvmanager/Devolutions.HvManager.slnx --artifacts-path ../target/dotnet/hvmanager
dotnet test hvmanager/Devolutions.HvManager.slnx --artifacts-path ../target/dotnet/hvmanager
```

## Status

This port follows the first version of the Rust `hvmanager`. The Rust client, dialogs and console were rewritten since,
with many corrections and the features of Hyper-V Manager that were missing: none of that is ported yet.
