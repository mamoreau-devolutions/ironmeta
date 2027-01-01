using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace Devolutions.HvManager.Core;

/// <summary>Most devices of each kind that a virtual machine can have, and the other limits of its settings.</summary>
public static class VmSettingsLimits
{
    public const int MaxScsiControllers = 4;
    public const int MaxNetworkAdapters = 8;
    public const int MaxLegacyNetworkAdapters = 4;
    public const int MaxFibreChannelAdapters = 4;

    /// <summary>Memory sizes are multiples of this, in MB.</summary>
    internal const ulong MemoryStepMb = 2;
    internal const uint DefaultIpsecAssociations = 512;
    internal const uint MaxIpsecAssociations = 4096;
    internal const ushort MaxVlanId = 4094;
    internal const int MacDigits = 12;
    internal const int WorldWideNameDigits = 16;
}

/// <summary>The kinds of <see cref="SettingsPage"/>.</summary>
public enum SettingsPageKind
{
    AddHardware,
    Bios,
    Firmware,
    Security,
    Memory,
    Processor,
    ProcessorCompatibility,
    Numa,
    Controller,
    Drive,
    DriveQuality,
    Network,
    NetworkAcceleration,
    NetworkAdvanced,
    NetworkFailover,
    NetworkTestFailover,
    FibreChannel,
    ComPort,
    Floppy,
    Name,
    IntegrationServices,
    Checkpoints,
    SmartPaging,
    StartAction,
    StopAction,
    Replication,
    ReplicatedDisks,
    RecoveryPoints,
    Resynchronization,
}

/// <summary>
/// A page of the settings of a virtual machine. Those of a device hold its <see cref="Drive.Id"/> or that of the other kinds
/// in <see cref="Id"/>, that of a COM port its index in <see cref="Index"/>, those of replication their <see cref="Link"/>.
/// </summary>
public sealed record SettingsPage(SettingsPageKind Kind, string Id = "", int Index = 0, ReplicationLink Link = ReplicationLink.Primary)
{
    public static SettingsPage AddHardware { get; } = new(SettingsPageKind.AddHardware);

    public static SettingsPage Bios { get; } = new(SettingsPageKind.Bios);

    public static SettingsPage Firmware { get; } = new(SettingsPageKind.Firmware);

    public static SettingsPage Security { get; } = new(SettingsPageKind.Security);

    public static SettingsPage Memory { get; } = new(SettingsPageKind.Memory);

    public static SettingsPage Processor { get; } = new(SettingsPageKind.Processor);

    public static SettingsPage ProcessorCompatibility { get; } = new(SettingsPageKind.ProcessorCompatibility);

    public static SettingsPage Numa { get; } = new(SettingsPageKind.Numa);

    public static SettingsPage Floppy { get; } = new(SettingsPageKind.Floppy);

    public static SettingsPage Name { get; } = new(SettingsPageKind.Name);

    public static SettingsPage IntegrationServices { get; } = new(SettingsPageKind.IntegrationServices);

    public static SettingsPage Checkpoints { get; } = new(SettingsPageKind.Checkpoints);

    public static SettingsPage SmartPaging { get; } = new(SettingsPageKind.SmartPaging);

    public static SettingsPage StartAction { get; } = new(SettingsPageKind.StartAction);

    public static SettingsPage StopAction { get; } = new(SettingsPageKind.StopAction);

    public static SettingsPage ReplicatedDisks { get; } = new(SettingsPageKind.ReplicatedDisks);

    public static SettingsPage Controller(string id) => new(SettingsPageKind.Controller, id);

    public static SettingsPage Drive(string id) => new(SettingsPageKind.Drive, id);

    public static SettingsPage DriveQuality(string id) => new(SettingsPageKind.DriveQuality, id);

    public static SettingsPage Network(string id) => new(SettingsPageKind.Network, id);

    public static SettingsPage NetworkAcceleration(string id) => new(SettingsPageKind.NetworkAcceleration, id);

    public static SettingsPage NetworkAdvanced(string id) => new(SettingsPageKind.NetworkAdvanced, id);

    public static SettingsPage NetworkFailover(string id) => new(SettingsPageKind.NetworkFailover, id);

    public static SettingsPage NetworkTestFailover(string id) => new(SettingsPageKind.NetworkTestFailover, id);

    public static SettingsPage FibreChannel(string id) => new(SettingsPageKind.FibreChannel, id);

    public static SettingsPage ComPort(int index) => new(SettingsPageKind.ComPort, Index: index);

    public static SettingsPage Replication(ReplicationLink link) => new(SettingsPageKind.Replication, Link: link);

    public static SettingsPage RecoveryPoints(ReplicationLink link) => new(SettingsPageKind.RecoveryPoints, Link: link);

    public static SettingsPage Resynchronization(ReplicationLink link) => new(SettingsPageKind.Resynchronization, Link: link);
}

/// <summary>What an edit changes. The state of the virtual machine decides which are possible: see <see cref="VmSettings.Allows"/>.</summary>
public enum Edit
{
    /// <summary>Name and notes.</summary>
    Name,

    /// <summary>Dynamic memory on or off, and the startup memory with it.</summary>
    MemoryMode,

    /// <summary>Memory of a virtual machine without dynamic memory.</summary>
    StaticMemory,

    /// <summary>Bounds, buffer and weight.</summary>
    MemoryTuning,

    /// <summary>Number of processors, compatibility, NUMA.</summary>
    Processor,

    /// <summary>Reserve, limit and weight.</summary>
    ProcessorShare,
    Bios,
    BootOrder,
    Security,

    /// <summary>SCSI controllers, FC adapters, and network adapters of the first generation.</summary>
    Hardware,

    /// <summary>Drives of a SCSI controller.</summary>
    ScsiDrive,
    IdeDrive,
    DvdMedia,
    DriveQuality,
    FloppyMedia,

    /// <summary>Synthetic network adapters, added or removed.</summary>
    NetworkAdapter,
    NetworkConnection,
    NetworkFeatures,
    MacAddress,
    FibreChannel,
    ComPort,
    IntegrationServices,
    CheckpointPolicy,
    CheckpointFolder,
    SmartPaging,
    StartAction,
    StopAction,
    Replication,
}

/// <summary>A device that Hyper-V can start a virtual machine of the first generation from (<c>BootOrder</c>).</summary>
public readonly record struct BiosBootDevice(ushort Code)
{
    public static BiosBootDevice Floppy { get; } = new(0);

    public static BiosBootDevice Cd { get; } = new(1);

    public static BiosBootDevice HardDrive { get; } = new(2);

    public static BiosBootDevice Network { get; } = new(3);

    public string Label => Code switch
    {
        0 => "Floppy",
        1 => "CD",
        2 => "IDE hard drive",
        3 => "Legacy network adapter",
        _ => "Other device",
    };
}

public enum BootEntryKind
{
    Unknown,
    Drive,
    Network,
    File,
}

public static class BootEntryKinds
{
    public static BootEntryKind FromCode(uint code) => code switch
    {
        1 => BootEntryKind.Drive,
        2 => BootEntryKind.Network,
        3 => BootEntryKind.File,
        _ => BootEntryKind.Unknown,
    };

    public static string Label(this BootEntryKind kind) => kind switch
    {
        BootEntryKind.Drive => "Drive",
        BootEntryKind.Network => "Network adapter",
        BootEntryKind.File => "File",
        _ => "Unknown",
    };
}

/// <summary>An entry of the boot order of the second generation (<c>Msvm_BootSourceSettingData</c>).</summary>
public sealed record BootEntry
{
    /// <summary>WMI path with its server, as <c>BootSourceOrder</c> holds it.</summary>
    public string Path { get; set; } = "";

    public string InstanceId { get; set; } = "";

    public BootEntryKind Kind { get; set; }

    public string Description { get; set; } = "";

    public string FirmwarePath { get; set; } = "";

    /// <summary>Identifier of the drive or network adapter that the entry starts from.</summary>
    public string DeviceId => InstanceId.EndsWith(@"\B", StringComparison.Ordinal) ? InstanceId[..^2] : InstanceId;

    /// <summary>The file that a <see cref="BootEntryKind.File"/> entry starts, from its UEFI device path.</summary>
    public string? File()
    {
        if (Kind != BootEntryKind.File)
        {
            return null;
        }

        // The path in the file system follows that of the partition.
        var start = FirmwarePath.LastIndexOf(@"/\", StringComparison.Ordinal);
        return start < 0 ? null : FirmwarePath[(start + 1)..];
    }
}

public sealed record MemorySettings
{
    public string Path { get; set; } = "";

    public bool IsDynamic { get; set; }

    public ulong StartupMb { get; set; }

    public ulong MinimumMb { get; set; }

    public ulong MaximumMb { get; set; }

    public uint BufferPercent { get; set; }

    /// <summary><c>0</c> to <c>10000</c>.</summary>
    public uint Weight { get; set; }
}

public sealed record ProcessorSettings
{
    public string Path { get; set; } = "";

    public uint Count { get; set; }

    public uint ReservePercent { get; set; }

    public uint LimitPercent { get; set; }

    public uint Weight { get; set; }

    /// <summary>Hide the features that other processors of the same vendor do not have.</summary>
    public bool IsCompatible { get; set; }

    /// <summary>Limit what old operating systems see of the processor.</summary>
    public bool LimitsCpuid { get; set; }

    public bool ExposesVirtualization { get; set; }
}

/// <summary>Virtual NUMA topology.</summary>
public record struct NumaSettings
{
    public uint MaxProcessorsPerNode { get; set; }

    public ulong MaxMemoryMbPerNode { get; set; }

    public uint MaxNodesPerSocket { get; set; }

    /// <summary><c>0</c> for those of the host.</summary>
    public uint ThreadsPerCore { get; set; }
}

public sealed record SecuritySettings
{
    /// <summary>Empty when Hyper-V has no such settings for the virtual machine.</summary>
    public string Path { get; set; } = "";

    public bool HasSecureBoot { get; set; }

    public string SecureBootTemplate { get; set; } = "";

    public bool HasTpm { get; set; }

    public bool EncryptsState { get; set; }

    public bool IsShielded { get; set; }
}

public sealed record Controller
{
    /// <summary><c>InstanceID</c>, or a temporary name for one that is not saved yet.</summary>
    public string Id { get; set; } = "";

    /// <summary>WMI path; empty until it is saved.</summary>
    public string Path { get; set; } = "";

    public ControllerKind Kind { get; set; }

    public uint Locations => Kind == ControllerKind.Ide ? 2u : 64u;
}

public enum DiskDriveKind
{
    HardDisk,

    /// <summary>A virtual hard disk that several virtual machines use at once.</summary>
    SharedDisk,
    Dvd,

    /// <summary>Holds the key of a guest that has no TPM.</summary>
    KeyStorage,
}

public static class DiskDriveKinds
{
    public static string Label(this DiskDriveKind kind) => kind switch
    {
        DiskDriveKind.HardDisk => "Hard Drive",
        DiskDriveKind.SharedDisk => "Shared Drive",
        DiskDriveKind.Dvd => "DVD Drive",
        _ => "Key Storage Drive",
    };
}

/// <summary>What is in a drive.</summary>
public abstract record DriveMedia
{
    private DriveMedia()
    {
    }

    public static DriveMedia None { get; } = new NoMedia();

    /// <summary>A virtual hard disk or an image, on the host.</summary>
    public static DriveMedia File(string path) => new FileMedia(path);

    /// <summary><see cref="HostDevice.Id"/> of a disk or DVD drive of the host.</summary>
    public static DriveMedia Physical(string id) => new PhysicalMedia(id);

    public sealed record NoMedia : DriveMedia;

    public sealed record FileMedia(string Path) : DriveMedia;

    public sealed record PhysicalMedia(string Id) : DriveMedia;
}

public sealed record Drive
{
    /// <summary><c>InstanceID</c>, or a temporary name for one that is not saved yet.</summary>
    public string Id { get; set; } = "";

    /// <summary>WMI path; empty until it is saved.</summary>
    public string Path { get; set; } = "";

    /// <summary><see cref="Controller.Id"/>.</summary>
    public string Controller { get; set; } = "";

    public uint Location { get; set; }

    public DiskDriveKind Kind { get; set; }

    /// <summary>WMI path of what is in the drive; empty for nothing and for a physical disk.</summary>
    public string MediaPath { get; set; } = "";

    public DriveMedia Media { get; set; } = DriveMedia.None;

    public string Pool { get; set; } = "";

    public ulong MinIops { get; set; }

    public ulong MaxIops { get; set; }

    /// <summary>Identifier of a storage QoS policy; empty for none.</summary>
    public string QualityPolicy { get; set; } = "";

    public bool IsDvd => Kind == DiskDriveKind.Dvd;

    public string? File() => Media is DriveMedia.FileMedia file ? file.Path.Trim() : null;

    /// <summary>Whether another device is needed, rather than other settings for this one.</summary>
    public bool IsReplacedBy(Drive other)
    {
        ArgumentNullException.ThrowIfNull(other);
        static bool IsPhysicalDisk(Drive drive) => drive.Kind == DiskDriveKind.HardDisk && drive.Media is DriveMedia.PhysicalMedia;
        return Controller != other.Controller || Location != other.Location || IsPhysicalDisk(this) != IsPhysicalDisk(other);
    }
}

/// <summary><c>Msvm_EthernetSwitchPortSecuritySettingData.MonitorMode</c>.</summary>
public enum PortMirroring : byte
{
    None,
    Destination,
    Source,
}

public static class PortMirrorings
{
    public static IReadOnlyList<PortMirroring> All { get; } = [PortMirroring.None, PortMirroring.Destination, PortMirroring.Source];

    public static PortMirroring FromCode(byte code) => code switch
    {
        1 => PortMirroring.Destination,
        2 => PortMirroring.Source,
        _ => PortMirroring.None,
    };

    public static byte Code(this PortMirroring mirroring) => (byte)mirroring;

    public static string Label(this PortMirroring mirroring) => mirroring switch
    {
        PortMirroring.Destination => "Destination",
        PortMirroring.Source => "Source",
        _ => "None",
    };
}

/// <summary>Address that a replica takes at a failover, for one version of IP.</summary>
public sealed record FailoverAddress
{
    public bool IsUsed { get; set; }

    public string Address { get; set; } = "";

    /// <summary>Mask for IPv4, length of the prefix for IPv6.</summary>
    public string Subnet { get; set; } = "";

    public string Gateway { get; set; } = "";

    public string PreferredDns { get; set; } = "";

    public string AlternateDns { get; set; } = "";

    internal string? Problem(AddressFamily family, Func<string, bool> isSubnet)
    {
        if (!IsUsed)
        {
            return null;
        }

        var version = family == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
        bool IsAddress(string text) => IsIpAddress(text.Trim(), family);
        if (!IsAddress(Address))
        {
            return $"Enter an {version} address for the failover.";
        }

        if (!isSubnet(Subnet.Trim()))
        {
            return $"The subnet of the {version} address for the failover is not valid.";
        }

        foreach (var (name, value) in new[]
        {
            ("default gateway", Gateway),
            ("preferred DNS server", PreferredDns),
            ("alternate DNS server", AlternateDns),
        })
        {
            if (!string.IsNullOrWhiteSpace(value) && !IsAddress(value))
            {
                return $"The {name} is not an {version} address.";
            }
        }

        return null;
    }

    /// <summary>Whether <paramref name="text"/> is an address of the family, in the strict form that Rust parses.</summary>
    private static bool IsIpAddress(string text, AddressFamily family)
    {
        if (family == AddressFamily.InterNetwork)
        {
            // IPAddress.TryParse takes "10" or "10.1" as IPv4; Rust wants four decimal parts.
            var parts = text.Split('.');
            return parts.Length == 4 && parts.All(part =>
                part.Length is > 0 and <= 3 && part.All(char.IsAsciiDigit)
                && (part.Length == 1 || part[0] != '0')
                && int.Parse(part, CultureInfo.InvariantCulture) <= 255);
        }

        return !text.Contains('%', StringComparison.Ordinal) && text.Contains(':', StringComparison.Ordinal)
            && IPAddress.TryParse(text, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6;
    }

    internal static bool IsIpv4Mask(string text)
    {
        if (!IsIpAddress(text, AddressFamily.InterNetwork))
        {
            return false;
        }

        var bytes = IPAddress.Parse(text).GetAddressBytes();
        var bits = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        return bits != 0 && BitOperations.LeadingZeroCount(~bits) + BitOperations.TrailingZeroCount(bits) == 32;
    }

    internal static bool IsIpv6Prefix(string text) =>
        byte.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var length) && length <= 128;
}

public sealed record NetworkAdapter
{
    public NetworkAdapter()
    {
    }

    /// <summary>An adapter with what Hyper-V gives to new ones.</summary>
    public NetworkAdapter(string id, bool isLegacy, string @switch)
    {
        Id = id;
        Name = isLegacy ? "Legacy Network Adapter" : "Network Adapter";
        IsLegacy = isLegacy;
        Switch = @switch;
        IsProtected = true;
        HasVmq = !isLegacy;
        IpsecAssociations = isLegacy ? null : VmSettingsLimits.DefaultIpsecAssociations;
    }

    /// <summary><c>InstanceID</c>, or a temporary name for one that is not saved yet.</summary>
    public string Id { get; set; } = "";

    /// <summary>WMI path; empty until it is saved.</summary>
    public string Path { get; set; } = "";

    /// <summary>WMI path of its connection; empty when it never had one.</summary>
    public string ConnectionPath { get; set; } = "";

    public string Name { get; set; } = "";

    public bool IsLegacy { get; set; }

    public string Pool { get; set; } = "";

    /// <summary>Identifier of the virtual switch; empty when the adapter is not connected.</summary>
    public string Switch { get; set; } = "";

    public ushort? VlanId { get; set; }

    public bool HasStaticMac { get; set; }

    public string MacAddress { get; set; } = "";

    public bool AllowsMacSpoofing { get; set; }

    public bool HasDhcpGuard { get; set; }

    public bool HasRouterGuard { get; set; }

    public bool IsProtected { get; set; }

    public PortMirroring Mirroring { get; set; }

    public bool AllowsTeaming { get; set; }

    public bool HasDeviceNaming { get; set; }

    public bool HasVmq { get; set; }

    /// <summary>Most IPsec security associations to offload; null for no offload.</summary>
    public uint? IpsecAssociations { get; set; }

    public bool HasSriov { get; set; }

    public bool LimitsBandwidth { get; set; }

    public ulong MinMbps { get; set; }

    public ulong MaxMbps { get; set; }

    /// <summary>Name of the virtual switch of its test replica; empty for none.</summary>
    public string TestSwitch { get; set; } = "";

    public FailoverAddress FailoverIpv4 { get; set; } = new();

    public FailoverAddress FailoverIpv6 { get; set; } = new();

    public void ToggleIpsec(bool isEnabled) =>
        IpsecAssociations = isEnabled ? VmSettingsLimits.DefaultIpsecAssociations : null;

    /// <summary>A deep copy.</summary>
    public NetworkAdapter Copy() => this with { FailoverIpv4 = FailoverIpv4 with { }, FailoverIpv6 = FailoverIpv6 with { } };

    internal (SettingsPage Page, string Text)? Problem()
    {
        if (VlanId is { } vlan && (vlan == 0 || vlan > VmSettingsLimits.MaxVlanId))
        {
            return (SettingsPage.Network(Id), $"A VLAN identifier is between 1 and {VmSettingsLimits.MaxVlanId}.");
        }

        if (LimitsBandwidth)
        {
            if (MinMbps == 0 && MaxMbps == 0)
            {
                return (SettingsPage.Network(Id), "Enter a minimum or a maximum bandwidth, or do not manage the bandwidth.");
            }

            if (MaxMbps != 0 && MaxMbps < MinMbps)
            {
                return (SettingsPage.Network(Id), "The maximum bandwidth cannot be less than the minimum.");
            }
        }

        if (IpsecAssociations is { } count && (count == 0 || count > VmSettingsLimits.MaxIpsecAssociations))
        {
            return (
                SettingsPage.NetworkAcceleration(Id),
                $"Offload between 1 and {VmSettingsLimits.MaxIpsecAssociations} security associations.");
        }

        var mac = HyperVClient.HexDigits(MacAddress);
        if (HasStaticMac && (mac.Length != VmSettingsLimits.MacDigits || mac.All(digit => digit == '0')))
        {
            return (SettingsPage.NetworkAdvanced(Id), "Enter the 12 hexadecimal digits of the static MAC address.");
        }

        var text = FailoverIpv4.Problem(AddressFamily.InterNetwork, FailoverAddress.IsIpv4Mask)
            ?? FailoverIpv6.Problem(AddressFamily.InterNetworkV6, FailoverAddress.IsIpv6Prefix);
        return text is null ? null : (SettingsPage.NetworkFailover(Id), text);
    }
}

public sealed record FibreChannelAdapter
{
    /// <summary><c>InstanceID</c>, or a temporary name for one that is not saved yet.</summary>
    public string Id { get; set; } = "";

    /// <summary>WMI path; empty until it is saved.</summary>
    public string Path { get; set; } = "";

    public string ConnectionPath { get; set; } = "";

    public string Name { get; set; } = "";

    /// <summary><see cref="VirtualSan.Id"/>; empty when the adapter is not connected.</summary>
    public string San { get; set; } = "";

    /// <summary>World wide node name and port name of the set A.</summary>
    public string[] Primary { get; set; } = ["", ""];

    /// <summary>Those of the set B, which live migrations alternate with.</summary>
    public string[] Secondary { get; set; } = ["", ""];

    /// <summary>A deep copy.</summary>
    public FibreChannelAdapter Copy() => this with { Primary = [.. Primary], Secondary = [.. Secondary] };

    public bool Equals(FibreChannelAdapter? other) =>
        other is not null
        && Id == other.Id
        && Path == other.Path
        && ConnectionPath == other.ConnectionPath
        && Name == other.Name
        && San == other.San
        && Primary.SequenceEqual(other.Primary)
        && Secondary.SequenceEqual(other.Secondary);

    public override int GetHashCode() => HashCode.Combine(Id, Path, Name, San);

    internal string? Problem()
    {
        if (Primary.Concat(Secondary).Any(name => HyperVClient.HexDigits(name).Length != VmSettingsLimits.WorldWideNameDigits))
        {
            return $"A world wide name has {VmSettingsLimits.WorldWideNameDigits} hexadecimal digits.";
        }

        return HyperVClient.HexDigits(Primary[1]) == HyperVClient.HexDigits(Secondary[1])
            ? "The port names of the sets A and B must differ."
            : null;
    }
}

public sealed record ComPort
{
    public string Path { get; set; } = "";

    /// <summary>Named pipe; empty when the port is not connected.</summary>
    public string Pipe { get; set; } = "";
}

/// <summary>A disk or DVD drive of the host that a virtual machine can use.</summary>
public sealed record HostDevice
{
    public string Id { get; init; } = "";

    public string Name { get; init; } = "";
}

/// <summary>A Secure Boot template that the host knows.</summary>
public sealed record SecureBootChoice(string Id, string Name);

/// <summary>A pool of devices that an administrator made (<c>Msvm_ResourcePool</c>).</summary>
/// <param name="Kind"><c>ResourceSubType</c>.</param>
/// <param name="Id">Its <c>PoolID</c>.</param>
public sealed record HostResourcePool(string Kind, string Id);

/// <summary>What the host offers to its virtual machines.</summary>
public sealed record VmSettingsHost
{
    public const string DiskPool = "Microsoft:Hyper-V:Virtual Hard Disk";
    public const string NetworkPool = "Microsoft:Hyper-V:Ethernet Connection";

    public string Name { get; set; } = "";

    public uint LogicalProcessors { get; set; }

    /// <summary>Smallest and largest memory of a virtual machine, in MB.</summary>
    public (ulong, ulong) MemoryRangeMb { get; set; }

    public uint MaxBufferPercent { get; set; }

    /// <summary>Topology of the host.</summary>
    public NumaSettings Numa { get; set; }

    public List<VirtualSwitchInfo> Switches { get; set; } = [];

    public List<VirtualSan> Sans { get; set; } = [];

    public List<HostDevice> Disks { get; set; } = [];

    public List<HostDevice> DvdDrives { get; set; } = [];

    public List<SecureBootChoice> SecureBootTemplates { get; set; } = [];

    public List<HostResourcePool> Pools { get; set; } = [];

    /// <summary>Whether the host makes the keys of encrypted virtual machines itself; null when it does not say.</summary>
    public bool? MakesKeys { get; set; }

    public List<string> PoolsOf(string kind) => [.. Pools.Where(pool => pool.Kind == kind).Select(pool => pool.Id)];

    public bool Equals(VmSettingsHost? other) =>
        other is not null
        && Name == other.Name
        && LogicalProcessors == other.LogicalProcessors
        && MemoryRangeMb == other.MemoryRangeMb
        && MaxBufferPercent == other.MaxBufferPercent
        && Numa == other.Numa
        && Switches.SequenceEqual(other.Switches)
        && Sans.SequenceEqual(other.Sans)
        && Disks.SequenceEqual(other.Disks)
        && DvdDrives.SequenceEqual(other.DvdDrives)
        && SecureBootTemplates.SequenceEqual(other.SecureBootTemplates)
        && Pools.SequenceEqual(other.Pools)
        && MakesKeys == other.MakesKeys;

    public override int GetHashCode() => HashCode.Combine(Name, LogicalProcessors, MemoryRangeMb);
}

/// <summary>The settings of a virtual machine, or of one of its checkpoints.</summary>
public sealed record VmSettings
{
    /// <summary>Identifier of these settings: that of the virtual machine, or of the checkpoint.</summary>
    public string Id { get; set; } = "";

    public string VmId { get; set; } = "";

    public string Path { get; set; } = "";

    public bool IsCheckpoint { get; set; }

    public bool HasCheckpoints { get; set; }

    public VmState State { get; set; }

    public string Name { get; set; } = "";

    public string Notes { get; set; } = "";

    /// <summary>When the checkpoint was taken.</summary>
    public string CreationTime { get; set; } = "";

    public byte Generation { get; set; }

    public string Version { get; set; } = "";

    public bool HasNumLock { get; set; }

    /// <summary>First generation.</summary>
    public List<BiosBootDevice> BiosBootOrder { get; set; } = [];

    /// <summary>Second generation.</summary>
    public List<BootEntry> BootOrder { get; set; } = [];

    public MemorySettings Memory { get; set; } = new();

    public ProcessorSettings Processor { get; set; } = new();

    public NumaSettings Numa { get; set; }

    public SecuritySettings Security { get; set; } = new();

    public List<Controller> Controllers { get; set; } = [];

    public List<Drive> Drives { get; set; } = [];

    /// <summary>WMI path of the floppy drive; empty when there is none.</summary>
    public string FloppyDrivePath { get; set; } = "";

    public string Floppy { get; set; } = "";

    public List<NetworkAdapter> NetworkAdapters { get; set; } = [];

    public List<FibreChannelAdapter> FibreChannelAdapters { get; set; } = [];

    public List<ComPort> ComPorts { get; set; } = [];

    public List<IntegrationServiceSetting> IntegrationServices { get; set; } = [];

    public CheckpointPolicy CheckpointPolicy { get; set; } = CheckpointPolicies.Default;

    public bool HasAutomaticCheckpoints { get; set; }

    public string CheckpointFolder { get; set; } = "";

    public string SmartPagingFolder { get; set; } = "";

    public AutoStartAction StartAction { get; set; } = AutoStartActions.Default;

    public uint StartDelaySecs { get; set; }

    public AutoStopAction StopAction { get; set; } = AutoStopActions.Default;

    public VmReplicationDetails? Replication { get; set; }

    public bool IsActive => State is VmState.Running or VmState.Paused;

    /// <summary>Whether the state can be encrypted: with a TPM, or with a key storage drive on the first generation.</summary>
    public bool SupportsEncryption => Security.Path.Length != 0 && VersionNumber().CompareTo((8u, 0u)) >= 0;

    /// <summary>A deep copy, which the editor changes while this stays as saved.</summary>
    public VmSettings Copy() => this with
    {
        BiosBootOrder = [.. BiosBootOrder],
        BootOrder = [.. BootOrder.Select(entry => entry with { })],
        Memory = Memory with { },
        Processor = Processor with { },
        Security = Security with { },
        Controllers = [.. Controllers.Select(controller => controller with { })],
        Drives = [.. Drives.Select(drive => drive with { })],
        NetworkAdapters = [.. NetworkAdapters.Select(adapter => adapter.Copy())],
        FibreChannelAdapters = [.. FibreChannelAdapters.Select(adapter => adapter.Copy())],
        ComPorts = [.. ComPorts.Select(port => port with { })],
        IntegrationServices = [.. IntegrationServices],
    };

    public bool Equals(VmSettings? other) =>
        other is not null
        && Id == other.Id
        && VmId == other.VmId
        && Path == other.Path
        && IsCheckpoint == other.IsCheckpoint
        && HasCheckpoints == other.HasCheckpoints
        && State == other.State
        && Name == other.Name
        && Notes == other.Notes
        && CreationTime == other.CreationTime
        && Generation == other.Generation
        && Version == other.Version
        && HasNumLock == other.HasNumLock
        && BiosBootOrder.SequenceEqual(other.BiosBootOrder)
        && BootOrder.SequenceEqual(other.BootOrder)
        && Memory == other.Memory
        && Processor == other.Processor
        && Numa == other.Numa
        && Security == other.Security
        && Controllers.SequenceEqual(other.Controllers)
        && Drives.SequenceEqual(other.Drives)
        && FloppyDrivePath == other.FloppyDrivePath
        && Floppy == other.Floppy
        && NetworkAdapters.SequenceEqual(other.NetworkAdapters)
        && FibreChannelAdapters.SequenceEqual(other.FibreChannelAdapters)
        && ComPorts.SequenceEqual(other.ComPorts)
        && IntegrationServices.SequenceEqual(other.IntegrationServices)
        && CheckpointPolicy == other.CheckpointPolicy
        && HasAutomaticCheckpoints == other.HasAutomaticCheckpoints
        && CheckpointFolder == other.CheckpointFolder
        && SmartPagingFolder == other.SmartPagingFolder
        && StartAction == other.StartAction
        && StartDelaySecs == other.StartDelaySecs
        && StopAction == other.StopAction
        && Equals(Replication, other.Replication);

    public override int GetHashCode() => HashCode.Combine(Id, Path, Name, State);

    /// <summary>Whether Hyper-V accepts such an edit in the state of the virtual machine.</summary>
    public bool Allows(Edit edit)
    {
        if (IsCheckpoint)
        {
            return edit == Edit.Name;
        }

        var isOff = State == VmState.Off;
        var isActive = IsActive;
        var isSaved = State is VmState.Saved or VmState.FastSaved;
        return edit switch
        {
            Edit.Name or Edit.StartAction or Edit.CheckpointPolicy or Edit.NetworkFeatures or Edit.Replication => true,
            Edit.MemoryMode or Edit.Processor or Edit.Bios or Edit.Security or Edit.Hardware or Edit.IdeDrive or Edit.MacAddress
                or Edit.FibreChannel => isOff,
            Edit.StaticMemory or Edit.MemoryTuning or Edit.ProcessorShare or Edit.BootOrder or Edit.FloppyMedia or Edit.ScsiDrive
                or Edit.DriveQuality => isOff || isActive,
            Edit.DvdMedia or Edit.NetworkConnection or Edit.ComPort => isOff || isActive || isSaved,
            Edit.NetworkAdapter => isOff || (State == VmState.Running && Generation == 2),
            Edit.IntegrationServices => isOff || State == VmState.Running,
            Edit.StopAction or Edit.SmartPaging => isOff || isSaved,
            Edit.CheckpointFolder => !HasCheckpoints,
            _ => false,
        };
    }

    /// <summary>Major and minor number of the configuration version.</summary>
    private (uint, uint) VersionNumber()
    {
        var dot = Version.IndexOf('.', StringComparison.Ordinal);
        var (major, minor) = dot < 0 ? (Version, "0") : (Version[..dot], Version[(dot + 1)..]);
        return (ParseU32(major), ParseU32(minor));

        static uint ParseU32(string text) =>
            uint.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number) ? number : 0;
    }

    public Controller? Controller(string id) => Controllers.Find(controller => controller.Id == id);

    /// <summary>Name of a controller: its kind, and its number among those of the kind.</summary>
    public string ControllerName(string id)
    {
        if (Controller(id) is not { } controller)
        {
            return "";
        }

        var number = Controllers.Where(other => other.Kind == controller.Kind).TakeWhile(other => other.Id != id).Count();

        // Hyper-V numbers SCSI controllers from 0 too, but one alone has no number.
        return controller.Kind == ControllerKind.Scsi && ControllersOf(ControllerKind.Scsi) == 1
            ? "SCSI Controller"
            : string.Create(CultureInfo.InvariantCulture, $"{controller.Kind.Label()} {number}");
    }

    public int ControllersOf(ControllerKind kind) => Controllers.Count(controller => controller.Kind == kind);

    public Drive? Drive(string id) => Drives.Find(drive => drive.Id == id);

    /// <summary>What a boot entry starts: a disk image, a network adapter or a file.</summary>
    public string BootValue(BootEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var id = entry.DeviceId;
        if (Drive(id) is { } drive)
        {
            return drive.File() is { } file ? $"{drive.Kind.Label()}, {file}" : drive.Kind.Label();
        }

        if (NetworkAdapter(id) is { } adapter)
        {
            return adapter.Name;
        }

        return entry.File() ?? entry.Description;
    }

    public NetworkAdapter? NetworkAdapter(string id) => NetworkAdapters.Find(adapter => adapter.Id == id);

    public FibreChannelAdapter? FibreChannelAdapter(string id) => FibreChannelAdapters.Find(adapter => adapter.Id == id);

    /// <summary>The drives of a controller, by location.</summary>
    public List<Drive> DrivesOf(string controller) =>
        [.. Drives.Where(drive => drive.Controller == controller).OrderBy(drive => drive.Location)];

    /// <summary>Locations of a controller that no drive other than <paramref name="except"/> uses.</summary>
    public List<uint> FreeLocations(Controller controller, string except)
    {
        ArgumentNullException.ThrowIfNull(controller);
        var free = new List<uint>();
        for (var location = 0u; location < controller.Locations; location++)
        {
            var at = location;
            if (!Drives.Any(drive => drive.Controller == controller.Id && drive.Location == at && drive.Id != except))
            {
                free.Add(location);
            }
        }

        return free;
    }

    /// <summary>Whether a controller takes a kind of drive.</summary>
    public bool Accepts(Controller controller, DiskDriveKind kind)
    {
        ArgumentNullException.ThrowIfNull(controller);
        return (kind, controller.Kind) switch
        {
            (DiskDriveKind.HardDisk, _) => true,
            (DiskDriveKind.SharedDisk, var controllerKind) => controllerKind == ControllerKind.Scsi,
            (DiskDriveKind.Dvd, ControllerKind.Scsi) => Generation == 2,
            (DiskDriveKind.Dvd or DiskDriveKind.KeyStorage, ControllerKind.Ide) => true,
            _ => false,
        };
    }

    /// <summary>Whether the state allows to add, move or remove the drives of a controller.</summary>
    public bool AllowsDrives(Controller controller)
    {
        ArgumentNullException.ThrowIfNull(controller);
        return Allows(controller.Kind == ControllerKind.Ide ? Edit.IdeDrive : Edit.ScsiDrive);
    }

    /// <summary>Add a drive to the first free location of a controller. Returns its identifier, or null when there is none.</summary>
    public string? AddDrive(string controller, DiskDriveKind kind)
    {
        if (Controller(controller) is not { } found || FreeLocations(found, "") is not [var location, ..])
        {
            return null;
        }

        var id = NewId();
        Drives.Add(new Drive { Id = id, Controller = controller, Location = location, Kind = kind });
        return id;
    }

    public string AddScsiController()
    {
        var id = NewId();
        Controllers.Add(new Controller { Id = id, Kind = ControllerKind.Scsi });
        return id;
    }

    public string AddNetworkAdapter(bool isLegacy)
    {
        var id = NewId();
        NetworkAdapters.Add(new NetworkAdapter(id, isLegacy, ""));
        return id;
    }

    public string AddFibreChannelAdapter()
    {
        var id = NewId();
        FibreChannelAdapters.Add(new FibreChannelAdapter { Id = id, Name = "Fibre Channel Adapter" });
        return id;
    }

    /// <summary>Remove a device, and with a controller its drives.</summary>
    public void RemoveDevice(string id)
    {
        Controllers.RemoveAll(controller => controller.Id == id);
        Drives.RemoveAll(drive => drive.Id == id || drive.Controller == id);
        NetworkAdapters.RemoveAll(adapter => adapter.Id == id);
        FibreChannelAdapters.RemoveAll(adapter => adapter.Id == id);
    }

    /// <summary>A name that no device has. Those of Hyper-V start with <c>Microsoft:</c>.</summary>
    private string NewId()
    {
        var used = Controllers.Select(device => device.Id)
            .Concat(Drives.Select(device => device.Id))
            .Concat(NetworkAdapters.Select(device => device.Id))
            .Concat(FibreChannelAdapters.Select(device => device.Id));
        var last = used
            .Select(id => id.StartsWith("new:", StringComparison.Ordinal)
                && uint.TryParse(id.AsSpan(4), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number)
                    ? number
                    : 0u)
            .DefaultIfEmpty(0u)
            .Max();
        return string.Create(CultureInfo.InvariantCulture, $"new:{last + 1}");
    }

    /// <summary>Whether devices were added, moved or removed since <paramref name="saved"/>: the boot order cannot be edited until they are saved.</summary>
    public bool HasOtherDevices(VmSettings saved)
    {
        ArgumentNullException.ThrowIfNull(saved);
        static IEnumerable<(string, string, uint)> DrivesOf(VmSettings settings) =>
            settings.Drives.Select(drive => (drive.Id, drive.Controller, drive.Location));
        static IEnumerable<string> AdaptersOf(VmSettings settings) => settings.NetworkAdapters.Select(adapter => adapter.Id);
        return !DrivesOf(this).SequenceEqual(DrivesOf(saved)) || !AdaptersOf(this).SequenceEqual(AdaptersOf(saved));
    }

    /// <summary>Virtual NUMA nodes and sockets that the settings give.</summary>
    public (ulong Nodes, ulong Sockets) NumaTopology()
    {
        var numa = Numa;
        var byProcessors = DivCeil(Processor.Count, Math.Max(numa.MaxProcessorsPerNode, 1u));
        var byMemory = DivCeil(Memory.StartupMb, Math.Max(numa.MaxMemoryMbPerNode, 1ul));

        // Dynamic memory hides the topology.
        var nodes = Memory.IsDynamic ? 1ul : Math.Max(Math.Max(byProcessors, byMemory), 1ul);
        return (nodes, DivCeil(nodes, Math.Max(numa.MaxNodesPerSocket, 1u)));

        static ulong DivCeil(ulong value, ulong divisor) => (value / divisor) + (value % divisor == 0 ? 0ul : 1ul);
    }

    /// <summary>The first reason why Hyper-V would refuse the settings, with the page to correct. <paramref name="saved"/> are those it has now.</summary>
    public (SettingsPage Page, string Text)? Problem(VmSettings saved, VmSettingsHost host)
    {
        ArgumentNullException.ThrowIfNull(saved);
        ArgumentNullException.ThrowIfNull(host);
        if (string.IsNullOrWhiteSpace(Name))
        {
            return (SettingsPage.Name, "Enter a name.");
        }

        if (IsCheckpoint)
        {
            return null;
        }

        if (MemoryProblem(saved, host) is { } memory)
        {
            return (SettingsPage.Memory, memory);
        }

        if (ProcessorProblem(host) is { } processor)
        {
            return (SettingsPage.Processor, processor);
        }

        if (DriveProblem() is { } drive)
        {
            return drive;
        }

        foreach (var adapter in NetworkAdapters)
        {
            if (adapter.Problem() is { } network)
            {
                return network;
            }
        }

        foreach (var adapter in FibreChannelAdapters)
        {
            if (adapter.Problem() is { } text)
            {
                return (SettingsPage.FibreChannel(adapter.Id), text);
            }
        }

        for (var index = 0; index < ComPorts.Count; index++)
        {
            var pipe = ComPorts[index].Pipe.Trim();
            if (pipe.Length != 0 && !IsPipe(pipe))
            {
                return (SettingsPage.ComPort(index), @"Enter a named pipe as \\.\pipe\name.");
            }
        }

        return ReplicationProblem(saved);

        static bool IsPipe(string pipe)
        {
            if (!pipe.StartsWith(@"\\", StringComparison.Ordinal))
            {
                return false;
            }

            var rest = pipe[2..];
            var slash = rest.IndexOf('\\', StringComparison.Ordinal);
            if (slash < 0)
            {
                return false;
            }

            var (server, path) = (rest[..slash], rest[(slash + 1)..]);
            return server.Length != 0 && path.StartsWith(@"pipe\", StringComparison.OrdinalIgnoreCase) && path.Length > 5;
        }
    }

    private string? MemoryProblem(VmSettings saved, VmSettingsHost host)
    {
        var memory = Memory;
        var (smallest, largest) = host.MemoryRangeMb;
        ulong[] sizes = memory.IsDynamic ? [memory.StartupMb, memory.MinimumMb, memory.MaximumMb] : [memory.StartupMb];
        if (sizes.Any(size => size < smallest || size > largest))
        {
            return string.Create(
                CultureInfo.InvariantCulture, $"The memory of a virtual machine is between {smallest} MB and {largest} MB.");
        }

        if (sizes.Any(size => size % VmSettingsLimits.MemoryStepMb != 0))
        {
            return string.Create(CultureInfo.InvariantCulture, $"Memory sizes are multiples of {VmSettingsLimits.MemoryStepMb} MB.");
        }

        if (memory.IsDynamic)
        {
            if (memory.MinimumMb > memory.StartupMb || memory.StartupMb > memory.MaximumMb)
            {
                return "The startup memory must be between the minimum and the maximum.";
            }

            if (IsActive && (memory.MinimumMb > saved.Memory.MinimumMb || memory.MaximumMb < saved.Memory.MaximumMb))
            {
                return "While the virtual machine runs, the minimum can only be lowered and the maximum only raised.";
            }
        }

        return null;
    }

    private string? ProcessorProblem(VmSettingsHost host)
    {
        var processor = Processor;
        if (processor.Count == 0)
        {
            return "A virtual machine needs a processor.";
        }

        if (host.LogicalProcessors > 0 && processor.Count > host.LogicalProcessors)
        {
            return string.Create(CultureInfo.InvariantCulture, $"The host has {host.LogicalProcessors} logical processors.");
        }

        return processor.ReservePercent > processor.LimitPercent ? "The reserve cannot be more than the limit." : null;
    }

    private (SettingsPage Page, string Text)? DriveProblem()
    {
        foreach (var drive in Drives)
        {
            var page = SettingsPage.Drive(drive.Id);
            var name = ControllerName(drive.Controller);
            if (Drives.Any(other => other.Id != drive.Id && other.Controller == drive.Controller && other.Location == drive.Location))
            {
                return (page, string.Create(CultureInfo.InvariantCulture, $"Two drives use the location {drive.Location} of the {name}."));
            }

            switch (drive.Media)
            {
                case DriveMedia.FileMedia file when string.IsNullOrWhiteSpace(file.Path):
                    return (page, "Choose a file, or no media.");
                case DriveMedia.PhysicalMedia physical when physical.Id.Length == 0:
                    return (page, "Choose a drive of the host.");
                case DriveMedia.FileMedia file when !drive.IsDvd:
                    var path = file.Path.Trim();
                    if (Drives.Any(other => other.Id != drive.Id && other.File() is { } otherPath
                        && otherPath.Equals(path, StringComparison.OrdinalIgnoreCase)))
                    {
                        return (page, "Another drive uses the same virtual hard disk.");
                    }

                    break;
                case DriveMedia.NoMedia when drive.Kind == DiskDriveKind.SharedDisk:
                    return (page, "Choose the virtual hard disk to share.");
                default:
                    break;
            }

            if (drive.MaxIops != 0 && drive.MaxIops < drive.MinIops)
            {
                return (SettingsPage.DriveQuality(drive.Id), "The maximum IOPS cannot be less than the minimum.");
            }
        }

        return null;
    }

    private (SettingsPage Page, string Text)? ReplicationProblem(VmSettings saved)
    {
        if (Replication is not { } details || Equals(Replication, saved.Replication))
        {
            return null;
        }

        if (details.Settings.Problem() is { } text)
        {
            return (SettingsPage.Replication(ReplicationLink.Primary), text);
        }

        return details.ExtendedSettings?.Problem() is { } extended
            ? (SettingsPage.Replication(ReplicationLink.Extended), extended)
            : null;
    }
}

public sealed partial class HyperVClient
{
    /// <summary>The hexadecimal digits of <paramref name="text"/>, in upper case, without separators. Empty when it holds something else.</summary>
    public static string HexDigits(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var digits = new System.Text.StringBuilder();
        foreach (var character in text.Trim())
        {
            if (character is '-' or ':' or ' ')
            {
                continue;
            }

            if (!char.IsAsciiHexDigit(character))
            {
                return "";
            }

            digits.Append(char.ToUpperInvariant(character));
        }

        return digits.ToString();
    }
}
