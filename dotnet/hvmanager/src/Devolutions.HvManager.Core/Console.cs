using System.Text.Json.Serialization;

namespace Devolutions.HvManager.Core;

/// <summary>Whether the guest of a virtual machine takes an enhanced session.</summary>
public enum EnhancedSession
{
    /// <summary>The host is too old to tell.</summary>
    Unknown,
    Ready,

    /// <summary>The host or the virtual machine does not allow it. Also the state of a virtual machine that is off.</summary>
    Disabled,

    /// <summary>It is allowed, but the guest is not ready, or does not have the services.</summary>
    NotReady,
}

/// <summary>The pulse of a console: see the client's <c>ConsolePulseAsync</c>.</summary>
/// <param name="State"><c>EnabledState</c>; null when the virtual machine is not there.</param>
public readonly record struct ConsolePulse(ushort? State, EnhancedSession EnhancedSession);

/// <summary>What a session with the console of a virtual machine has to know.</summary>
/// <param name="Port">The port of the console service.</param>
/// <param name="UsesHyperVSocket">An enhanced session goes through a Hyper-V socket, as for a Linux guest. It cannot use printers.</param>
/// <param name="IsClustered">A failover cluster manages the virtual machine.</param>
public readonly record struct ConsoleFacts(ushort Port, bool UsesHyperVSocket, bool IsClustered);

/// <summary>The drives of a virtual machine for discs and floppy disks.</summary>
public sealed record ConsoleMedia
{
    public IReadOnlyList<VmDriveAttachment> DvdDrives { get; init; } = [];

    /// <summary>What is in the floppy drive, if there is one. Empty when nothing is.</summary>
    public string? Floppy { get; init; }

    /// <summary>The DVD drives of the host, which a virtual machine of the first generation can use.</summary>
    public IReadOnlyList<HostDevice> HostDvdDrives { get; init; } = [];

    /// <summary>The drive of the host that a drive of the virtual machine uses.</summary>
    public HostDevice? Captured(VmDriveAttachment drive)
    {
        ArgumentNullException.ThrowIfNull(drive);
        return HostDvdDrives.FirstOrDefault(device => device.Id.Equals(drive.HostResourcePath, StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>Where the sound of the guest plays in an enhanced session.</summary>
[JsonConverter(typeof(SnakeCaseEnumConverter<SoundPlace>))]
public enum SoundPlace
{
    ThisComputer,
    Nowhere,
    Guest,
}

/// <summary>What the console of a virtual machine remembers, and its constants.</summary>
public static class ConsoleDefaults
{
    /// <summary>The port of the console service of a host that does not tell another one.</summary>
    public const ushort DefaultConsolePort = 2179;

    public const uint MinZoom = 10;
    public const uint MaxZoom = 500;

    /// <summary>The desktop sizes that the guest is usually asked for, from the smallest one.</summary>
    public static IReadOnlyList<(ushort Width, ushort Height)> DesktopSizes { get; } =
    [
        (640, 480),
        (800, 600),
        (1024, 768),
        (1152, 864),
        (1280, 720),
        (1280, 768),
        (1280, 800),
        (1280, 1024),
        (1366, 768),
        (1440, 900),
        (1400, 1050),
        (1600, 900),
        (1680, 1050),
        (1600, 1200),
        (1920, 1080),
        (1920, 1200),
        (2560, 1600),
    ];

    /// <summary>The zoom levels of the menu of the console, in percent.</summary>
    public static IReadOnlyList<uint> ZoomLevels { get; } = [25, 50, 75, 100, 125, 150, 200];
}

public static class SoundPlaces
{
    public static IReadOnlyList<SoundPlace> All { get; } = [SoundPlace.ThisComputer, SoundPlace.Nowhere, SoundPlace.Guest];

    public static string Label(this SoundPlace place) => place switch
    {
        SoundPlace.ThisComputer => "On this computer",
        SoundPlace.Nowhere => "Nowhere",
        SoundPlace.Guest => "On the virtual machine",
        _ => place.ToString(),
    };
}

/// <summary>
/// How an enhanced session with a virtual machine looks, and what of this computer it can use. Missing JSON fields keep these
/// defaults.
/// </summary>
public sealed class SessionOptions
{
    /// <summary>Of the desktop in a window.</summary>
    public ushort Width { get; set; } = 1366;

    public ushort Height { get; set; } = 768;

    public bool FullScreen { get; set; }

    /// <summary>Full screen covers all monitors.</summary>
    public bool AllMonitors { get; set; }

    public bool Clipboard { get; set; } = true;

    public bool Printers { get; set; }

    public bool SmartCards { get; set; }

    /// <summary>Passkeys and security keys.</summary>
    public bool WebAuthn { get; set; }

    /// <summary>The letters of drives on Windows; a folder on other systems.</summary>
    public List<string> Drives { get; set; } = [];

    /// <summary>Also the drives that are plugged in during the session.</summary>
    public bool LaterDrives { get; set; }

    /// <summary>The instance IDs of USB devices.</summary>
    public List<string> UsbDevices { get; set; } = [];

    /// <summary>Also the USB devices that are plugged in during the session.</summary>
    public bool LaterUsbDevices { get; set; }

    /// <summary>The instance IDs of Plug and Play devices: media players, phones and cameras.</summary>
    public List<string> PnpDevices { get; set; } = [];

    public SoundPlace Sound { get; set; }

    public bool Microphone { get; set; }

    /// <summary>The sizes to offer for a screen, from the smallest one, with that of the screen itself last.</summary>
    public static IReadOnlyList<(ushort Width, ushort Height)> SizesFor((ushort Width, ushort Height) screen)
    {
        List<(ushort Width, ushort Height)> sizes =
        [
            .. ConsoleDefaults.DesktopSizes.Where(size => size.Width <= screen.Width && size.Height <= screen.Height && size != screen),
        ];
        sizes.Add(screen);
        return sizes;
    }
}

/// <summary>The window of the console. Missing JSON fields keep these defaults.</summary>
public sealed class ConsolePreferences
{
    public bool ShowsToolbar { get; set; } = true;

    /// <summary>In percent of the pixels of the screen; null follows the scale of the screen.</summary>
    public uint? Zoom { get; set; }

    /// <summary>Of the top left corner, in pixels of the screen: <c>[x, y]</c> in JSON, as Rust writes a tuple.</summary>
    [JsonConverter(typeof(PointConverter))]
    public (int X, int Y)? Position { get; set; }
}
