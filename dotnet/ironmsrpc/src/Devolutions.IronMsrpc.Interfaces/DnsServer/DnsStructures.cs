using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.WindowsTypes;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary><c>DNS_ZONE_TYPE</c> (MS-DNSP 2.2.5.1.1).</summary>
public enum DnsZoneType : uint
{
    Cache = 0,
    Primary = 1,
    Secondary = 2,
    Stub = 3,
    Forwarder = 4,
    SecondaryCache = 5,
}

/// <summary><c>DNS_RPC_ZONE_FLAGS</c> (MS-DNSP 2.2.5.2.2).</summary>
[Flags]
public enum DnsZoneFlags : uint
{
    None = 0,
    Paused = 0x0001,
    Shutdown = 0x0002,
    Reverse = 0x0004,
    AutoCreated = 0x0008,
    DsIntegrated = 0x0010,
    Aging = 0x0020,

    /// <summary>The bits of <see cref="DnsZone.DynamicUpdate"/>.</summary>
    UpdateMask = 0x00C0,
    ReadOnly = 0x0100,
}

/// <summary>The dynamic updates that a zone takes (<c>DNS_ZONE_UPDATE</c>, MS-DNSP 2.2.6.1.1).</summary>
public enum DnsDynamicUpdate : uint
{
    Off = 0,
    Unsecure = 1,

    /// <summary>Only for a zone in the directory.</summary>
    Secure = 2,
}

/// <summary>
/// <c>ZONE_REQUEST_FILTERS</c> (MS-DNSP 2.2.5.1.4): the zones to list, by type, by direction, by storage and by
/// directory partition. A group without a bit does not restrict.
/// </summary>
[Flags]
public enum DnsZoneFilters : uint
{
    None = 0,
    Primary = 0x0001,
    Secondary = 0x0002,
    Cache = 0x0004,
    Auto = 0x0008,
    Forward = 0x0010,
    Reverse = 0x0020,
    Forwarder = 0x0040,
    Stub = 0x0080,
    Ds = 0x0100,
    NonDs = 0x0200,
    DomainPartition = 0x0400,
    ForestPartition = 0x0800,
    CustomPartition = 0x1000,
    LegacyPartition = 0x2000,

    /// <summary>
    /// The zones that an administrator made: no cache and no zones that the server creates by itself.
    /// </summary>
    Configured = Primary | Secondary | Forwarder | Stub,
}

/// <summary>The directory partition of a zone (<c>DNS_RPC_DP_FLAGS</c>, MS-DNSP 2.2.7.1.1).</summary>
[Flags]
public enum DnsPartitionFlags : uint
{
    None = 0,
    AutoCreated = 0x01,
    Legacy = 0x02,
    DomainDefault = 0x04,
    ForestDefault = 0x08,
    Enlisted = 0x10,
    Deleted = 0x20,
}

/// <summary><c>TRUSTPOINT_STATE</c>.</summary>
public enum DnsTrustPointState : ushort
{
    Initialized = 0,
    DsPending = 1,
    Active = 2,
    DeletePending = 3,
    Deleted = 4,
}

/// <summary><c>TRUSTANCHOR_STATE</c>.</summary>
public enum DnsTrustAnchorState : ushort
{
    Initialized = 0,
    DsPending = 1,
    DsInvalid = 2,
    AddPending = 3,
    Valid = 4,
    Missing = 5,
    Revoked = 6,
    Deleted = 7,
}

/// <summary><c>IP4_ARRAY</c>: IPv4 addresses, as Windows Server 2003 sends them.</summary>
public sealed class DnsIPv4Array
{
    // In network byte order: the first octet is the low one.
    private static readonly NdrType<IPAddress> Address = Map(U32, ToWire, v => new IPAddress(v));

    internal static readonly NdrType<DnsIPv4Array> Ndr = Struct<DnsIPv4Array>()
        .Field(U32, a => (uint)a.Addresses.Length, (a, v) => a._count = v)
        .Field(Conformant(Address), a => a.Addresses, (a, v) => a.Addresses = Counts.Check(v, a._count, "IP4_ARRAY"));

    private uint _count;

    public IPAddress[] Addresses { get; set; } = [];

    private static uint ToWire(IPAddress address) => address.AddressFamily == AddressFamily.InterNetwork
        ? BinaryPrimitives.ReadUInt32LittleEndian(address.GetAddressBytes())
        : throw new ArgumentException($"{address} is not an IPv4 address");
}

/// <summary><c>DNS_ADDR</c>: an address with its port, in the layout of a socket address.</summary>
public sealed class DnsAddress
{
    internal static readonly NdrType<DnsAddress> Ndr = Struct<DnsAddress>()
        .Field(FixedBytes(32), a => a.SocketAddress, (a, v) => a.SocketAddress = v)
        .Field(Fixed(U32, 8), a => a.User, (a, v) => a.User = v);

    private const ushort FamilyIPv4 = 2;
    private const ushort FamilyIPv6 = 0x17;

    /// <summary>No address.</summary>
    public DnsAddress()
    {
    }

    public DnsAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var isIPv4 = address.AddressFamily == AddressFamily.InterNetwork;
        BinaryPrimitives.WriteUInt16LittleEndian(SocketAddress, isIPv4 ? FamilyIPv4 : FamilyIPv6);
        address.GetAddressBytes().CopyTo(SocketAddress, isIPv4 ? 4 : 8);
        User[0] = isIPv4 ? 16u : 28;
    }

    /// <summary>
    /// 32 bytes (<c>MaxSa</c>): the family, the port, then the address at an offset that depends on the family.
    /// </summary>
    public byte[] SocketAddress { get; private set; } = new byte[32];

    /// <summary>8 values: the length of the socket address, the length of a subnet, flags.</summary>
    public uint[] User { get; private set; } = new uint[8];

    /// <summary>The address; null when the family is neither IPv4 nor IPv6.</summary>
    public IPAddress? Address => BinaryPrimitives.ReadUInt16LittleEndian(SocketAddress) switch
    {
        FamilyIPv4 => new IPAddress(SocketAddress.AsSpan(4, 4)),
        FamilyIPv6 => new IPAddress(SocketAddress.AsSpan(8, 16)),
        _ => null,
    };
}

/// <summary><c>DNS_ADDR_ARRAY</c> (MS-DNSP 2.2.3.2.3).</summary>
public sealed class DnsAddressArray
{
    internal static readonly NdrType<DnsAddressArray> Ndr = Struct<DnsAddressArray>()
        .Field(U32, a => a.MaxCount, (a, v) => a.MaxCount = v)
        .Field(U32, a => (uint)a.Entries.Length, (a, v) => a._count = v)
        .Field(U32, a => a.Tag, (a, v) => a.Tag = v)
        .Field(U16, a => a.Family, (a, v) => a.Family = v)
        .Field(U16, a => a.Reserved, (a, v) => a.Reserved = v)
        .Field(U32, a => a.Flags, (a, v) => a.Flags = v)
        .Field(U32, a => a.MatchFlag, (a, v) => a.MatchFlag = v)
        .Field(U32, a => a.Reserved1, (a, v) => a.Reserved1 = v)
        .Field(U32, a => a.Reserved2, (a, v) => a.Reserved2 = v)
        .Field(
            Conformant(DnsAddress.Ndr),
            a => a.Entries,
            (a, v) => a.Entries = Counts.Check(v, a._count, "DNS_ADDR_ARRAY"));

    private uint _count;

    public DnsAddressArray()
    {
    }

    public DnsAddressArray(IEnumerable<IPAddress> addresses)
    {
        Entries = [.. addresses.Select(a => new DnsAddress(a))];
        MaxCount = (uint)Entries.Length;
    }

    public uint MaxCount { get; set; }

    public uint Tag { get; set; }

    /// <summary>The family of the addresses, 0 for any.</summary>
    public ushort Family { get; set; }

    public ushort Reserved { get; set; }

    public uint Flags { get; set; }

    public uint MatchFlag { get; set; }

    public uint Reserved1 { get; set; }

    public uint Reserved2 { get; set; }

    public DnsAddress[] Entries { get; set; } = [];

    /// <summary>The IPv4 and IPv6 addresses among the entries.</summary>
    public IReadOnlyList<IPAddress> Addresses => [.. Entries.Select(e => e.Address).OfType<IPAddress>()];
}

/// <summary>The name of a property or a node, and a number (<c>DNS_RPC_NAME_AND_PARAM</c>).</summary>
public sealed class DnsNameAndParameter
{
    internal static readonly NdrType<DnsNameAndParameter> Ndr = Struct<DnsNameAndParameter>()
        .Field(U32, n => n.Parameter, (n, v) => n.Parameter = v)
        .Field(Unique(DnsText.Ndr), n => n.Name, (n, v) => n.Name = v);

    public uint Parameter { get; set; }

    public DnsText? Name { get; set; }
}

/// <summary><c>DNS_RPC_UTF8_STRING_LIST</c>.</summary>
public sealed class DnsTextList
{
    internal static readonly NdrType<DnsTextList> Ndr = Struct<DnsTextList>()
        .Field(U32, l => (uint)l.Items.Length, (l, v) => l._count = v)
        .Field(
            Conformant(Unique(DnsText.Ndr)),
            l => l.Items,
            (l, v) => l.Items = Counts.Check(v, l._count, "DNS_RPC_UTF8_STRING_LIST"));

    private uint _count;

    public DnsText?[] Items { get; set; } = [];
}

/// <summary>A zone in a list (<c>DNS_RPC_ZONE_DOTNET</c>, MS-DNSP 2.2.5.2.1.2).</summary>
public sealed class DnsZone
{
    internal static readonly NdrType<DnsZone> Ndr = Struct<DnsZone>()
        .Field(U32, z => z.StructureVersion, (z, v) => z.StructureVersion = v)
        .Field(U32, z => z.Reserved, (z, v) => z.Reserved = v)
        .Field(Unique(WideString), z => z.Name, (z, v) => z.Name = v)
        .Field(U32, z => (uint)z.Flags, (z, v) => z.Flags = (DnsZoneFlags)v)
        .Field(U8, z => checked((byte)z.Type), (z, v) => z.Type = (DnsZoneType)v)
        .Field(U8, z => z.Version, (z, v) => z.Version = v)
        .Field(U32, z => (uint)z.PartitionFlags, (z, v) => z.PartitionFlags = (DnsPartitionFlags)v)
        .Field(Unique(DnsText.Ndr), z => z.Partition, (z, v) => z.Partition = v);

    private const int UpdateShift = 6;

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    public string? Name { get; set; }

    public DnsZoneFlags Flags { get; set; }

    public DnsZoneType Type { get; set; }

    /// <summary>The version of the RPC structures of the server.</summary>
    public byte Version { get; set; }

    public DnsPartitionFlags PartitionFlags { get; set; }

    /// <summary>The DNS name of the directory partition with the zone.</summary>
    public DnsText? Partition { get; set; }

    public bool IsPaused => Flags.HasFlag(DnsZoneFlags.Paused);

    public bool IsReverse => Flags.HasFlag(DnsZoneFlags.Reverse);

    public bool IsAutoCreated => Flags.HasFlag(DnsZoneFlags.AutoCreated);

    /// <summary>Whether the zone is in the directory.</summary>
    public bool IsDsIntegrated => Flags.HasFlag(DnsZoneFlags.DsIntegrated);

    public bool IsReadOnly => Flags.HasFlag(DnsZoneFlags.ReadOnly);

    /// <summary>The bits of <see cref="Flags"/> under <see cref="DnsZoneFlags.UpdateMask"/>.</summary>
    public DnsDynamicUpdate DynamicUpdate
    {
        get => (DnsDynamicUpdate)((uint)(Flags & DnsZoneFlags.UpdateMask) >> UpdateShift);
        set => Flags = (Flags & ~DnsZoneFlags.UpdateMask)
            | ((DnsZoneFlags)((uint)value << UpdateShift) & DnsZoneFlags.UpdateMask);
    }
}

/// <summary><c>DNS_RPC_ZONE_LIST_DOTNET</c>.</summary>
public sealed class DnsZoneList
{
    internal static readonly NdrType<DnsZoneList> Ndr = Struct<DnsZoneList>()
        .Field(U32, l => l.StructureVersion, (l, v) => l.StructureVersion = v)
        .Field(U32, l => l.Reserved, (l, v) => l.Reserved = v)
        .Field(U32, l => (uint)l.Items.Length, (l, v) => l._count = v)
        .Field(
            Conformant(Unique(DnsZone.Ndr)),
            l => l.Items,
            (l, v) => l.Items = Counts.Check(v, l._count, "DNS_RPC_ZONE_LIST"));

    private uint _count;

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    public DnsZone?[] Items { get; set; } = [];
}

/// <summary>Which zones to list (<c>DNS_RPC_ENUM_ZONES_FILTER</c>).</summary>
public sealed class DnsZoneFilter
{
    internal static readonly NdrType<DnsZoneFilter> Ndr = Struct<DnsZoneFilter>()
        .Field(U32, f => f.StructureVersion, (f, v) => f.StructureVersion = v)
        .Field(U32, f => f.Reserved, (f, v) => f.Reserved = v)
        .Field(U32, f => (uint)f.Filters, (f, v) => f.Filters = (DnsZoneFilters)v)
        .Field(Unique(DnsText.Ndr), f => f.Partition, (f, v) => f.Partition = v)
        .Field(Unique(DnsText.Ndr), f => f.Query, (f, v) => f.Query = v)
        .Field(Fixed(Unique(DnsText.Ndr), 6), f => f.ReservedTexts, (f, v) => f.ReservedTexts = v);

    public DnsZoneFilter()
    {
    }

    /// <summary>The zones that match these filters.</summary>
    /// <param name="filters">The kinds of zones.</param>
    /// <param name="partition">Only the zones of the directory partition of this DNS name.</param>
    public DnsZoneFilter(DnsZoneFilters filters, DnsText? partition = null)
    {
        Filters = partition is null ? filters : filters | DnsZoneFilters.CustomPartition;
        Partition = partition;
    }

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    public DnsZoneFilters Filters { get; set; }

    /// <summary>The DNS name of a directory partition, for <see cref="DnsZoneFilters.CustomPartition"/>.</summary>
    public DnsText? Partition { get; set; }

    /// <summary>Reserved for future use.</summary>
    public DnsText? Query { get; set; }

    /// <summary>6 values, reserved.</summary>
    public DnsText?[] ReservedTexts { get; set; } = new DnsText?[6];
}

/// <summary>A name with trust anchors (<c>DNS_RPC_TRUST_POINT</c>).</summary>
public sealed class DnsTrustPoint
{
    internal static readonly NdrType<DnsTrustPoint> Ndr = Struct<DnsTrustPoint>()
        .Field(U32, p => p.StructureVersion, (p, v) => p.StructureVersion = v)
        .Field(U32, p => p.Reserved, (p, v) => p.Reserved = v)
        .Field(Unique(DnsText.Ndr), p => p.Name, (p, v) => p.Name = v)
        .Field(Enum16, p => (ushort)p.State, (p, v) => p.State = (DnsTrustPointState)v)
        .Field(FileTime, p => p.LastActiveRefresh, (p, v) => p.LastActiveRefresh = v)
        .Field(FileTime, p => p.NextActiveRefresh, (p, v) => p.NextActiveRefresh = v)
        .Field(FileTime, p => p.LastSuccessfulActiveRefresh, (p, v) => p.LastSuccessfulActiveRefresh = v)
        .Field(U32, p => p.LastActiveRefreshResult, (p, v) => p.LastActiveRefreshResult = v)
        .Field(U32, p => p.Reserved1, (p, v) => p.Reserved1 = v);

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    public DnsText? Name { get; set; }

    public DnsTrustPointState State { get; set; }

    public DateTime? LastActiveRefresh { get; set; }

    public DateTime? NextActiveRefresh { get; set; }

    public DateTime? LastSuccessfulActiveRefresh { get; set; }

    /// <summary>A Win32 error, see <see cref="DnsError"/>.</summary>
    public uint LastActiveRefreshResult { get; set; }

    public uint Reserved1 { get; set; }
}

/// <summary><c>DNS_RPC_TRUST_POINT_LIST</c>.</summary>
public sealed class DnsTrustPointList
{
    internal static readonly NdrType<DnsTrustPointList> Ndr = Struct<DnsTrustPointList>()
        .Field(U32, l => l.StructureVersion, (l, v) => l.StructureVersion = v)
        .Field(U32, l => l.Reserved, (l, v) => l.Reserved = v)
        .Field(U32, l => (uint)l.Items.Length, (l, v) => l._count = v)
        .Field(
            Conformant(Unique(DnsTrustPoint.Ndr)),
            l => l.Items,
            (l, v) => l.Items = Counts.Check(v, l._count, "DNS_RPC_TRUST_POINT_LIST"));

    private uint _count;

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    public DnsTrustPoint?[] Items { get; set; } = [];
}

/// <summary>A key, or the digest of one, that a trust point accepts (<c>DNS_RPC_TRUST_ANCHOR</c>).</summary>
public sealed class DnsTrustAnchor
{
    internal static readonly NdrType<DnsTrustAnchor> Ndr = Struct<DnsTrustAnchor>()
        .Field(U32, a => a.StructureVersion, (a, v) => a.StructureVersion = v)
        .Field(U32, a => a.Reserved, (a, v) => a.Reserved = v)
        .Field(U16, a => (ushort)a.Type, (a, v) => a.Type = (DnsRecordType)v)
        .Field(U16, a => a.KeyTag, (a, v) => a.KeyTag = v)
        .Field(U16, a => checked((ushort)a.Data.Length), (a, v) => a._length = v)
        .Field(Enum16, a => (ushort)a.State, (a, v) => a.State = (DnsTrustAnchorState)v)
        .Field(FileTime, a => a.EnteredState, (a, v) => a.EnteredState = v)
        .Field(FileTime, a => a.NextState, (a, v) => a.NextState = v)
        .Field(U32, a => a.Reserved1, (a, v) => a.Reserved1 = v)
        .Field(ConformantBytes, a => a.Data, (a, v) => a.Data = Counts.Check(v, a._length, "DNS_RPC_TRUST_ANCHOR"));

    private ushort _length;

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    /// <summary><see cref="DnsRecordType.Dnskey"/> or <see cref="DnsRecordType.Ds"/>.</summary>
    public DnsRecordType Type { get; set; }

    public ushort KeyTag { get; set; }

    public DnsTrustAnchorState State { get; set; }

    /// <summary>When it came to its state.</summary>
    public DateTime? EnteredState { get; set; }

    /// <summary>When it goes to the next state.</summary>
    public DateTime? NextState { get; set; }

    public uint Reserved1 { get; set; }

    /// <summary>The data of a record of that type.</summary>
    public byte[] Data { get; set; } = [];

    /// <summary>The key or the digest; raw data for another type.</summary>
    public DnsRecordData Record => Type is DnsRecordType.Dnskey or DnsRecordType.Ds
        ? DnsRecordData.Decode(Type, DnsRecordFlags.None, Data)
        : new DnsRecordData.Raw(Data);
}

/// <summary><c>DNS_RPC_TRUST_ANCHOR_LIST</c>.</summary>
public sealed class DnsTrustAnchorList
{
    internal static readonly NdrType<DnsTrustAnchorList> Ndr = Struct<DnsTrustAnchorList>()
        .Field(U32, l => l.StructureVersion, (l, v) => l.StructureVersion = v)
        .Field(U32, l => l.Reserved, (l, v) => l.Reserved = v)
        .Field(U32, l => (uint)l.Items.Length, (l, v) => l._count = v)
        .Field(
            Conformant(Unique(DnsTrustAnchor.Ndr)),
            l => l.Items,
            (l, v) => l.Items = Counts.Check(v, l._count, "DNS_RPC_TRUST_ANCHOR_LIST"));

    private uint _count;

    public uint StructureVersion { get; set; } = 1;

    public uint Reserved { get; set; }

    public DnsTrustAnchor?[] Items { get; set; } = [];
}
