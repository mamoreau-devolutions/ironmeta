namespace Devolutions.IronMsrpc.Interfaces.RemoteShutdown;

/// <summary>How to shut down a computer.</summary>
public sealed record ShutdownOptions
{
    /// <summary>What to tell the users until then; null to show no message.</summary>
    public string? Message { get; init; }

    /// <summary>
    /// How long to wait first, rounded up to a second. The shutdown can be aborted until then: with zero, the default,
    /// it starts at once.
    /// </summary>
    public TimeSpan Delay { get; init; }

    /// <summary>
    /// Whether to close the applications without asking, which loses the changes that are not saved. Without it, a
    /// computer may refuse to shut down while users are logged on (<see cref="ShutdownStatus.UsersLoggedOn"/>).
    /// </summary>
    public bool ForceApplicationsClosed { get; init; }

    /// <summary>Whether to start the computer again, rather than turn it off.</summary>
    public bool Restart { get; init; }

    /// <summary>What the event log of the computer says about it.</summary>
    public ShutdownReason Reason { get; init; }

    internal uint DelaySeconds
    {
        get
        {
            var seconds = Math.Ceiling(Delay.TotalSeconds);
            return seconds is >= 0 and <= uint.MaxValue
                ? (uint)seconds
                : throw new ArgumentException($"a shutdown cannot wait for {Delay}");
        }
    }
}

/// <summary>
/// Why a computer is shut down (MS-RSP 2.3): one major reason, or none for another issue, with one minor reason and the
/// flags.
/// </summary>
[Flags]
public enum ShutdownReason : uint
{
    /// <summary>Another issue, not planned.</summary>
    Other = 0,

    MajorHardware = 0x0001_0000,
    MajorOperatingSystem = 0x0002_0000,
    MajorSoftware = 0x0003_0000,
    MajorApplication = 0x0004_0000,
    MajorSystem = 0x0005_0000,
    MajorPower = 0x0006_0000,

    /// <summary>The caller gave no reason.</summary>
    MajorLegacyApi = 0x0007_0000,

    MinorMaintenance = 0x0001,
    MinorInstallation = 0x0002,
    MinorUpgrade = 0x0003,
    MinorReconfiguration = 0x0004,
    MinorHung = 0x0005,
    MinorUnstable = 0x0006,
    MinorDisk = 0x0007,
    MinorProcessor = 0x0008,
    MinorNetworkCard = 0x0009,
    MinorPowerSupply = 0x000A,
    MinorCordUnplugged = 0x000B,
    MinorEnvironment = 0x000C,
    MinorHardwareDriver = 0x000D,
    MinorOtherDriver = 0x000E,
    MinorBlueScreen = 0x000F,
    MinorServicePack = 0x0010,
    MinorHotfix = 0x0011,
    MinorSecurityFix = 0x0012,
    MinorSecurity = 0x0013,
    MinorNetworkConnectivity = 0x0014,
    MinorWmi = 0x0015,
    MinorServicePackUninstall = 0x0016,
    MinorHotfixUninstall = 0x0017,
    MinorSecurityFixUninstall = 0x0018,
    MinorManagementConsole = 0x0019,
    MinorTerminalServices = 0x0020,

    /// <summary>The user of the computer defined the reason, not the system.</summary>
    UserDefined = 0x4000_0000,

    /// <summary>The shutdown was planned.</summary>
    Planned = 0x8000_0000,
}

/// <summary>The Win32 errors that the operations commonly return.</summary>
public static class ShutdownStatus
{
    /// <summary>The caller may not shut down the computer (InitShutdown and WinReg).</summary>
    public const uint AccessDenied = 5;

    /// <summary>The device is not ready: no user is logged on (some versions of Windows).</summary>
    public const uint NotReady = 21;

    /// <summary>ERROR_BAD_NETPATH: the caller may not shut down the computer (WindowsShutdown).</summary>
    public const uint BadNetworkPath = 53;

    /// <summary>A shutdown is already in progress.</summary>
    public const uint ShutdownInProgress = 1115;

    /// <summary>There is no shutdown to abort.</summary>
    public const uint NoShutdownInProgress = 1116;

    /// <summary>
    /// Other users are logged on, and <see cref="ShutdownOptions.ForceApplicationsClosed"/> is not set.
    /// </summary>
    public const uint UsersLoggedOn = 1191;
}
