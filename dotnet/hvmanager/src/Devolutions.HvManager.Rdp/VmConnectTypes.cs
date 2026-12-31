using Devolutions.HvManager.Core;
using Devolutions.IronRdp;

namespace Devolutions.HvManager.Rdp;

/// <summary>Hyper-V VMConnect session mode.</summary>
public enum SessionMode
{
    Enhanced,
    Basic,
}

/// <summary>Parameters for opening an IronRDP VMConnect console session to a Hyper-V virtual machine.</summary>
public sealed record VmConnectRequest
{
    public required ServerConnectionConfig Server { get; init; }
    public int Port { get; init; } = VmConnectConnection.DefaultPort;
    public required string VmId { get; init; }
    public required string VmName { get; init; }
    public SessionMode Mode { get; init; } = SessionMode.Enhanced;
    public ushort Width { get; init; } = 1280;
    public ushort Height { get; init; } = 800;
    public uint ScaleFactor { get; init; } = 100;
}

/// <summary>Input commands sent from the UI console surface to the active VMConnect session.</summary>
public abstract record ConsoleInput
{
    public sealed record MouseMove(ushort X, ushort Y) : ConsoleInput;
    public sealed record MouseButtonInput(MouseButtonType Button, bool Pressed) : ConsoleInput;
    public sealed record MouseWheel(bool Vertical, short Delta) : ConsoleInput;
    public sealed record Key(bool Extended, byte Code, bool Pressed) : ConsoleInput;
    public sealed record UnicodeChar(char Ch, bool Pressed) : ConsoleInput;
    public sealed record Resize(uint Width, uint Height, uint? ScaleFactor) : ConsoleInput;
    public sealed record SendCtrlAltDel : ConsoleInput;
    public sealed record TypeText(string Text) : ConsoleInput;
    public sealed record Disconnect : ConsoleInput;
}

/// <summary>Events emitted by the VMConnect session engine back to the UI.</summary>
public abstract record ConsoleEvent
{
    public sealed record Connecting(string Message) : ConsoleEvent;
    public sealed record Connected(ushort Width, ushort Height, SessionMode Mode) : ConsoleEvent;
    public sealed record DesktopResized(ushort Width, ushort Height) : ConsoleEvent;
    public sealed record DisplayControlReady(bool Ready) : ConsoleEvent;
    public sealed record FrameRegion(
        ushort DesktopWidth,
        ushort DesktopHeight,
        ushort X,
        ushort Y,
        ushort Width,
        ushort Height,
        byte[] Bgra) : ConsoleEvent;
    public sealed record Disconnected(string Reason) : ConsoleEvent;
    public sealed record Error(string Message) : ConsoleEvent;
}
