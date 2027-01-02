using System.Globalization;
using System.Net;

namespace Devolutions.HvManager.Core;

// What the details pane shows about the selected virtual machine or checkpoint: the Rust model/details.rs.

public sealed record VmDetails
{
    public string VmId { get; init; } = "";

    public IReadOnlyList<CheckpointNode> Checkpoints { get; init; } = [];

    /// <summary>Whether it is a resource of a failover cluster.</summary>
    public bool IsClustered { get; init; }

    public DeviceDetails Devices { get; init; } = new();

    public VmReplicationInfo Replication { get; init; } = new();

    public VmThumbnail? Thumbnail { get; init; }

    public bool Equals(VmDetails? other) =>
        other is not null
        && VmId == other.VmId
        && Checkpoints.SequenceEqual(other.Checkpoints)
        && IsClustered == other.IsClustered
        && Devices == other.Devices
        && Replication == other.Replication
        && Thumbnail == other.Thumbnail;

    public override int GetHashCode() => HashCode.Combine(VmId, Checkpoints.Count);
}

/// <summary>What a checkpoint holds.</summary>
public sealed record CheckpointDetails
{
    public string CheckpointId { get; init; } = "";

    public DeviceDetails Devices { get; init; } = new();

    public VmThumbnail? Thumbnail { get; init; }
}

public sealed record DeviceDetails
{
    public MemoryDetails Memory { get; init; } = new();

    public IReadOnlyList<AdapterDetails> Adapters { get; init; } = [];

    public bool Equals(DeviceDetails? other) =>
        other is not null && Memory == other.Memory && Adapters.SequenceEqual(other.Adapters);

    public override int GetHashCode() => HashCode.Combine(Memory, Adapters.Count);
}

public sealed record MemoryDetails
{
    public ulong StartupMb { get; init; }

    public bool IsDynamic { get; init; }

    public ulong MinimumMb { get; init; }

    public ulong MaximumMb { get; init; }

    /// <summary>What the guest needs; null when Hyper-V does not know.</summary>
    public ulong? DemandMb { get; init; }

    public MemoryStatus? Status { get; init; }
}

/// <summary>How a virtual machine that runs copes with its memory.</summary>
public enum MemoryStatus
{
    Enough,

    /// <summary>The buffer that it should have is not complete.</summary>
    Low,

    /// <summary>It needs more than it has.</summary>
    TooLow,

    /// <summary>It uses a file on the host's disk as memory.</summary>
    Paging,

    /// <summary>Its memory is on several nodes of the host, which is slower.</summary>
    SpansNumaNodes,
}

public static class MemoryStatuses
{
    /// <summary>The most <c>AvailableMemoryBuffer</c> that is not enough, as a percentage of the buffer that was asked for.</summary>
    private const int LowBuffer = 80;

    /// <summary><paramref name="buffer"/> is <c>AvailableMemoryBuffer</c>, null when Hyper-V does not know it.</summary>
    internal static MemoryStatus? Read(VmState state, bool isDynamic, int? buffer, bool isPaging, bool spansNumaNodes)
    {
        if (state is not (VmState.Running or VmState.Paused or VmState.Stopping))
        {
            return null;
        }

        if (!isDynamic)
        {
            return spansNumaNodes ? MemoryStatus.SpansNumaNodes : null;
        }

        return buffer switch
        {
            _ when isPaging => MemoryStatus.Paging,
            null => null,
            < 0 => MemoryStatus.TooLow,
            <= LowBuffer => MemoryStatus.Low,
            _ => MemoryStatus.Enough,
        };
    }

    public static string Label(this MemoryStatus status) => status switch
    {
        MemoryStatus.Enough => "Enough memory",
        MemoryStatus.Low => "Low: part of the buffer is in use",
        MemoryStatus.TooLow => "Too low: the guest needs more memory than it has",
        MemoryStatus.Paging => "Too low: a paging file on the host stands in for memory",
        _ => "Spread over several NUMA nodes of the host",
    };

    public static bool IsWarning(this MemoryStatus status) => status is MemoryStatus.TooLow or MemoryStatus.Paging;
}

/// <summary>A network adapter of a virtual machine or of a checkpoint.</summary>
public sealed record AdapterDetails
{
    public string Name { get; init; } = "";

    public bool IsLegacy { get; init; }

    /// <summary>Empty when Hyper-V will choose one at the first start.</summary>
    public string MacAddress { get; init; } = "";

    public bool HasStaticMac { get; init; }

    public Vlan Vlan { get; init; } = Vlan.None;

    public AdapterConnection Connection { get; init; } = AdapterConnection.Disconnected;

    /// <summary>As the integration services of the guest tell them.</summary>
    public IReadOnlyList<IPAddress> Addresses { get; init; } = [];

    /// <summary>Null when it is not connected, or when the virtual machine does not run.</summary>
    public AdapterStatus? Status { get; init; }

    public bool Equals(AdapterDetails? other) =>
        other is not null
        && Name == other.Name
        && IsLegacy == other.IsLegacy
        && MacAddress == other.MacAddress
        && HasStaticMac == other.HasStaticMac
        && Vlan == other.Vlan
        && Connection == other.Connection
        && Addresses.SequenceEqual(other.Addresses)
        && Status == other.Status;

    public override int GetHashCode() => HashCode.Combine(Name, IsLegacy, MacAddress, Vlan, Connection);
}

/// <summary>The virtual networks that an adapter takes part in.</summary>
public abstract record Vlan
{
    private Vlan()
    {
    }

    public static Vlan None { get; } = new NoVlan();

    public static Vlan Access(ushort id) => new AccessVlan(id);

    public static Vlan Trunk(ushort native, IReadOnlyList<ushort> allowed) => new TrunkVlan(native, allowed);

    public static Vlan Private(ushort primary, IReadOnlyList<ushort> secondary, PrivateVlanMode mode) =>
        new PrivateVlan(primary, secondary, mode);

    public string? Label()
    {
        static string List(IReadOnlyList<ushort> ids) =>
            ids.Count == 0 ? "none" : string.Join(", ", ids.Select(id => id.ToString(CultureInfo.InvariantCulture)));
        return this switch
        {
            AccessVlan access => string.Create(CultureInfo.InvariantCulture, $"VLAN {access.Id}"),
            TrunkVlan trunk => string.Create(
                CultureInfo.InvariantCulture, $"VLAN trunk, native {trunk.Native}, allowed {List(trunk.Allowed)}"),
            PrivateVlan vlan => string.Create(
                CultureInfo.InvariantCulture,
                $"Private VLAN, {vlan.Mode.Label()}, primary {vlan.Primary}, secondary {List(vlan.Secondary)}"),
            _ => null,
        };
    }

    public sealed record NoVlan : Vlan;

    public sealed record AccessVlan(ushort Id) : Vlan;

    public sealed record TrunkVlan(ushort Native, IReadOnlyList<ushort> Allowed) : Vlan
    {
        public bool Equals(TrunkVlan? other) => other is not null && Native == other.Native && Allowed.SequenceEqual(other.Allowed);

        public override int GetHashCode() => HashCode.Combine(Native, Allowed.Count);
    }

    public sealed record PrivateVlan(ushort Primary, IReadOnlyList<ushort> Secondary, PrivateVlanMode Mode) : Vlan
    {
        public bool Equals(PrivateVlan? other) =>
            other is not null && Primary == other.Primary && Mode == other.Mode && Secondary.SequenceEqual(other.Secondary);

        public override int GetHashCode() => HashCode.Combine(Primary, Mode, Secondary.Count);
    }
}

public enum PrivateVlanMode
{
    Isolated,
    Community,
    Promiscuous,
}

public static class PrivateVlanModes
{
    internal static PrivateVlanMode FromCode(ushort code) => code switch
    {
        1 => PrivateVlanMode.Isolated,
        2 => PrivateVlanMode.Community,
        _ => PrivateVlanMode.Promiscuous,
    };

    internal static string Label(this PrivateVlanMode mode) => mode switch
    {
        PrivateVlanMode.Isolated => "isolated",
        PrivateVlanMode.Community => "community",
        _ => "promiscuous",
    };
}

public abstract record AdapterConnection
{
    private AdapterConnection()
    {
    }

    public static AdapterConnection Disconnected { get; } = new NotConnected();

    /// <summary>To a switch that the host does not have.</summary>
    public static AdapterConnection Missing { get; } = new MissingSwitch();

    /// <summary>To the virtual switch of this name.</summary>
    public static AdapterConnection Switch(string name) => new SwitchConnection(name);

    /// <summary>To any switch of a resource pool, which has this name.</summary>
    public static AdapterConnection Pool(string name) => new PoolConnection(name);

    public string Label() => this switch
    {
        SwitchConnection connection => connection.Name,
        PoolConnection { Name.Length: 0 } => "Chosen at start",
        PoolConnection pool => $"Chosen at start from the pool \u201c{pool.Name}\u201d",
        MissingSwitch => "The virtual switch does not exist",
        _ => "Not connected",
    };

    public sealed record NotConnected : AdapterConnection;

    public sealed record SwitchConnection(string Name) : AdapterConnection;

    public sealed record PoolConnection(string Name) : AdapterConnection;

    public sealed record MissingSwitch : AdapterConnection;
}

/// <summary>How the driver in the guest does with an adapter.</summary>
public readonly record struct AdapterStatus(AdapterHealth Health, Acceleration Acceleration)
{
    public string Label()
    {
        var acceleration = Acceleration switch
        {
            Acceleration.Queue => "VMQ active",
            Acceleration.SriovIdle => "SR-IOV assigned",
            Acceleration.Sriov => "SR-IOV active",
            _ => null,
        };
        return acceleration is null ? Health.Label() : $"{Health.Label()} ({acceleration})";
    }
}

public enum AdapterHealth
{
    Good,

    /// <summary>The integration services of the guest have another version than those of the host.</summary>
    OtherVersion,

    /// <summary>The host is not set up for SR-IOV.</summary>
    SriovNotConfigured,

    /// <summary>The physical adapter cannot serve one more adapter with SR-IOV.</summary>
    SriovResources,

    /// <summary>The guest has no driver for SR-IOV.</summary>
    SriovNoDriver,
    Degraded,
    NoContact,
    LostContact,
    Failed,
}

/// <summary>What the physical adapter does for a virtual one.</summary>
public enum Acceleration
{
    None,

    /// <summary>A queue of the physical adapter.</summary>
    Queue,

    /// <summary>SR-IOV is set up, but the guest does not use it.</summary>
    SriovIdle,
    Sriov,
}

public static class AdapterHealths
{
    /// <summary>From the <c>OperationalStatus</c> of <c>Msvm_LANEndpoint</c>.</summary>
    internal static AdapterHealth FromCodes(IReadOnlyList<ushort> codes) =>
        (codes.Count > 0 ? codes[0] : (ushort?)null, codes.Count > 1 ? codes[1] : (ushort?)null) switch
        {
            (2, _) => AdapterHealth.Good,
            (3, 32775) => AdapterHealth.OtherVersion,
            (3, 32785) => AdapterHealth.SriovNotConfigured,
            (3, 32786) => AdapterHealth.SriovResources,
            (3, 32787) => AdapterHealth.SriovNoDriver,
            (3, _) => AdapterHealth.Degraded,
            (13, _) => AdapterHealth.LostContact,
            (null or 12, _) => AdapterHealth.NoContact,
            _ => AdapterHealth.Failed,
        };

    internal static string Label(this AdapterHealth health) => health switch
    {
        AdapterHealth.Good => "OK",
        AdapterHealth.OtherVersion => "OK, with integration services of another version",
        AdapterHealth.SriovNotConfigured => "Degraded: the host is not set up for SR-IOV",
        AdapterHealth.SriovResources => "Degraded: the physical adapter has no room for SR-IOV",
        AdapterHealth.SriovNoDriver => "Degraded: the guest has no driver for SR-IOV",
        AdapterHealth.Degraded => "Degraded",
        AdapterHealth.NoContact => "The guest does not answer",
        AdapterHealth.LostContact => "The guest no longer answers",
        _ => "Error",
    };
}
