using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary><c>DHCP_SUBNET_STATE</c>.</summary>
public enum DhcpScopeState
{
    Enabled = 0,
    Disabled = 1,

    /// <summary>Enabled, and the default gateway of the clients is on their link.</summary>
    EnabledSwitched = 2,
    DisabledSwitched = 3,
}

/// <summary>An IPv4 scope (<c>DHCP_SUBNET_INFO</c>).</summary>
public sealed class DhcpScope
{
    internal static readonly NdrType<DhcpScope> Ndr = Struct<DhcpScope>()
        .Field(DhcpNdr.Address, s => s.Address, (s, v) => s.Address = v)
        .Field(DhcpNdr.Address, s => s.SubnetMask, (s, v) => s.SubnetMask = v)
        .Field(Text, s => s.Name, (s, v) => s.Name = v)
        .Field(Text, s => s.Comment, (s, v) => s.Comment = v)
        .Field(DhcpHost.Ndr, s => s.PrimaryHost, (s, v) => s.PrimaryHost = v)
        .Field(Enum16, s => (ushort)s.State, (s, v) => s.State = (DhcpScopeState)v);

    public IPAddress Address { get; set; } = IPAddress.Any;

    public IPAddress SubnetMask { get; set; } = IPAddress.Any;

    public string? Name { get; set; }

    public string? Comment { get; set; }

    /// <summary>Nobody uses it.</summary>
    public DhcpHost PrimaryHost { get; set; } = new();

    public DhcpScopeState State { get; set; }

    /// <summary>
    /// Whether the server gives addresses of the scope. A change leaves whether the gateway of the clients is on their
    /// link.
    /// </summary>
    public bool IsActive
    {
        get => State is DhcpScopeState.Enabled or DhcpScopeState.EnabledSwitched;
        set => State = State is DhcpScopeState.EnabledSwitched or DhcpScopeState.DisabledSwitched
            ? value ? DhcpScopeState.EnabledSwitched : DhcpScopeState.DisabledSwitched
            : value ? DhcpScopeState.Enabled : DhcpScopeState.Disabled;
    }

    /// <summary>
    /// A scope to create. It is not active: give it a range and its options first. The bits of <paramref name="address"/>
    /// outside of the mask are cleared, since the server wants the address of the subnet.
    /// </summary>
    public static DhcpScope Create(IPAddress address, IPAddress subnetMask, string name, string? comment = null) => new()
    {
        Address = FromNumber(ToNumber(address) & ToNumber(subnetMask)),
        SubnetMask = subnetMask,
        Name = name,
        Comment = comment,
        State = DhcpScopeState.Disabled,
    };
}

/// <summary>A range of addresses with both its ends (<c>DHCP_IP_RANGE</c>, and the one of DHCPv6).</summary>
public sealed record DhcpRange(IPAddress Start, IPAddress End)
{
    internal static readonly NdrType<DhcpRange> Ndr = Describe(DhcpNdr.Address);
    internal static readonly NdrType<DhcpRange> Ndr6 = Describe(Address6);

    private static NdrType<DhcpRange> Describe(NdrType<IPAddress> address) => Map(
        Struct<Ends>()
            .Field(address, e => e.Start, (e, v) => e.Start = v)
            .Field(address, e => e.End, (e, v) => e.End = v),
        r => new Ends { Start = r.Start, End = r.End },
        e => new DhcpRange(e.Start, e.End));

    private sealed class Ends
    {
        public IPAddress Start { get; set; } = IPAddress.Any;

        public IPAddress End { get; set; } = IPAddress.Any;
    }
}

/// <summary><c>DHCP_SUBNET_ELEMENT_TYPE</c>.</summary>
public enum DhcpElementType
{
    Ranges = 0,
    SecondaryHosts = 1,
    Reservations = 2,
    Exclusions = 3,
    UsedClusters = 4,
    RangesDhcpOnly = 5,

    /// <summary>In a request for the elements of a scope, all the ranges.</summary>
    RangesDhcpAndBootp = 6,
    RangesBootpOnly = 7,
}

/// <summary>A range of a scope (<c>DHCP_BOOTP_IP_RANGE</c>).</summary>
public sealed class DhcpScopeRange
{
    internal static readonly NdrType<DhcpScopeRange> Ndr = Struct<DhcpScopeRange>()
        .Field(DhcpNdr.Address, r => r.Start, (r, v) => r.Start = v)
        .Field(DhcpNdr.Address, r => r.End, (r, v) => r.End = v)
        .Field(U32, r => r.BootpAllocated, (r, v) => r.BootpAllocated = v)
        .Field(U32, r => r.MaximumBootp, (r, v) => r.MaximumBootp = v);

    public IPAddress Start { get; set; } = IPAddress.Any;

    public IPAddress End { get; set; } = IPAddress.Any;

    /// <summary>How many BOOTP clients have an address.</summary>
    public uint BootpAllocated { get; set; }

    /// <summary>How many BOOTP clients may have one.</summary>
    public uint MaximumBootp { get; set; } = uint.MaxValue;

    /// <summary>
    /// The clients that the range is for: <see cref="DhcpClientTypes.Dhcp"/>, <see cref="DhcpClientTypes.Bootp"/> or both.
    /// It is in the type of the element.
    /// </summary>
    public DhcpClientTypes ClientTypes { get; set; } = DhcpClientTypes.Dhcp;
}

/// <summary>An IPv4 address that is always for the same client (<c>DHCP_IP_RESERVATION_V4</c>).</summary>
public sealed class DhcpReservation
{
    internal static readonly NdrType<DhcpReservation> Ndr = Struct<DhcpReservation>()
        .Field(DhcpNdr.Address, r => r.Address, (r, v) => r.Address = v)
        .Field(Unique(DhcpClientId.Ndr), r => r.Client, (r, v) => r.Client = v ?? new([]))
        .Field(U8, r => (byte)r.ClientTypes, (r, v) => r.ClientTypes = (DhcpClientTypes)v);

    public IPAddress Address { get; set; } = IPAddress.Any;

    public DhcpClientId Client { get; set; } = new([]);

    /// <summary>DHCP and BOOTP, as the console makes them.</summary>
    public DhcpClientTypes ClientTypes { get; set; } = DhcpClientTypes.Both;
}

/// <summary>What a scope is made of, by its type (<c>DHCP_SUBNET_ELEMENT_DATA_V5</c>).</summary>
public sealed class DhcpSubnetElement
{
    internal static readonly NdrType<DhcpSubnetElement> Ndr = Struct<DhcpSubnetElement>()
        .Field(Enum16, e => (ushort)e.Type, (e, v) => e.Type = (DhcpElementType)v)
        .Field(
            Union<DhcpElementData>(NdrDiscriminant.Enum)
                .Arm(
                    0,
                    Unique(DhcpScopeRange.Ndr),
                    (DhcpElementData.Range d) => d.Value,
                    v => new DhcpElementData.Range(v))
                .Arm(
                    1,
                    Unique(DhcpHost.Ndr),
                    (DhcpElementData.SecondaryHost d) => d.Value,
                    v => new DhcpElementData.SecondaryHost(v))
                .Arm(
                    2,
                    Unique(DhcpReservation.Ndr),
                    (DhcpElementData.Reservation d) => d.Value,
                    v => new DhcpElementData.Reservation(v))
                .Arm(
                    3,
                    Unique(DhcpRange.Ndr),
                    (DhcpElementData.Exclusion d) => d.Value,
                    v => new DhcpElementData.Exclusion(v))
                .Arm(
                    4,
                    Unique(DhcpCluster.Ndr),
                    (DhcpElementData.UsedCluster d) => d.Value,
                    v => new DhcpElementData.UsedCluster(v)),
            e => e.Data,
            (e, v) => e.Data = v);

    public DhcpElementType Type { get; set; }

    /// <summary>All the types of ranges have a <see cref="DhcpElementData.Range"/>.</summary>
    public DhcpElementData Data { get; set; } = new DhcpElementData.Range(null);

    public static DhcpSubnetElement For(DhcpScopeRange range)
    {
        ArgumentNullException.ThrowIfNull(range);
        var type = range.ClientTypes switch
        {
            DhcpClientTypes.Both => DhcpElementType.RangesDhcpAndBootp,
            DhcpClientTypes.Bootp => DhcpElementType.RangesBootpOnly,
            _ => DhcpElementType.Ranges,
        };
        return new() { Type = type, Data = new DhcpElementData.Range(range) };
    }

    public static DhcpSubnetElement ForExclusion(DhcpRange range) =>
        new() { Type = DhcpElementType.Exclusions, Data = new DhcpElementData.Exclusion(range) };

    public static DhcpSubnetElement For(DhcpReservation reservation) =>
        new() { Type = DhcpElementType.Reservations, Data = new DhcpElementData.Reservation(reservation) };

    internal DhcpScopeRange ToRange()
    {
        if (Data is not DhcpElementData.Range { Value: { } range })
        {
            throw Unexpected("a range");
        }

        range.ClientTypes = Type switch
        {
            DhcpElementType.Ranges or DhcpElementType.RangesDhcpOnly => DhcpClientTypes.Dhcp,
            DhcpElementType.RangesDhcpAndBootp => DhcpClientTypes.Both,
            DhcpElementType.RangesBootpOnly => DhcpClientTypes.Bootp,
            _ => throw Unexpected("a range"),
        };
        return range;
    }

    internal DhcpRange ToExclusion() =>
        Data is DhcpElementData.Exclusion { Value: { } range } ? range : throw Unexpected("an exclusion");

    internal DhcpReservation ToReservation(IPAddress scope)
    {
        if (Data is not DhcpElementData.Reservation { Value: { } reservation })
        {
            throw Unexpected("a reservation");
        }

        reservation.Client = reservation.Client.WithoutScope(scope);
        return reservation;
    }

    private WireFormatException Unexpected(string expected) => new($"an element of type {Type} for {expected}");
}

/// <summary><c>DHCP_SUBNET_ELEMENT_UNION_V5</c>. The value is null only when a server gives none.</summary>
public abstract record DhcpElementData
{
    private DhcpElementData()
    {
    }

    public sealed record Range(DhcpScopeRange? Value) : DhcpElementData;

    public sealed record SecondaryHost(DhcpHost? Value) : DhcpElementData;

    public sealed record Reservation(DhcpReservation? Value) : DhcpElementData;

    public sealed record Exclusion(DhcpRange? Value) : DhcpElementData;

    public sealed record UsedCluster(DhcpCluster? Value) : DhcpElementData;
}

/// <summary>32 addresses, and which of them are in use (<c>DHCP_IP_CLUSTER</c>).</summary>
public sealed class DhcpCluster
{
    internal static readonly NdrType<DhcpCluster> Ndr = Struct<DhcpCluster>()
        .Field(DhcpNdr.Address, c => c.Address, (c, v) => c.Address = v)
        .Field(U32, c => c.Mask, (c, v) => c.Mask = v);

    public IPAddress Address { get; set; } = IPAddress.Any;

    public uint Mask { get; set; }
}

/// <summary>A scope in the table of superscopes (<c>DHCP_SUPER_SCOPE_TABLE_ENTRY</c>).</summary>
public sealed class DhcpSuperscopeEntry
{
    internal static readonly NdrType<DhcpSuperscopeEntry> Ndr = Struct<DhcpSuperscopeEntry>()
        .Field(DhcpNdr.Address, e => e.Scope, (e, v) => e.Scope = v)
        .Field(U32, e => e.Number, (e, v) => e.Number = v)
        .Field(U32, e => e.Next, (e, v) => e.Next = v)
        .Field(Text, e => e.Name, (e, v) => e.Name = v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    /// <summary>0 for a scope outside of any superscope.</summary>
    public uint Number { get; set; }

    public uint Next { get; set; }

    public string? Name { get; set; }
}

/// <summary>Scopes that serve one physical network.</summary>
public sealed record DhcpSuperscope(string Name, IReadOnlyList<IPAddress> Scopes)
{
    /// <summary>The superscopes of a table, in its order. The scopes outside of any are left out.</summary>
    public static IReadOnlyList<DhcpSuperscope> FromTable(IEnumerable<DhcpSuperscopeEntry> table) =>
        [.. table
            .Where(e => e.Number != 0 && !string.IsNullOrEmpty(e.Name))
            .GroupBy(e => e.Number)
            .Select(g => new DhcpSuperscope(g.First().Name!, [.. g.Select(e => e.Scope)]))];
}

/// <summary>An IPv6 scope: a prefix, all of whose addresses the server gives but for the exclusions.</summary>
public sealed class DhcpScope6
{
    internal static readonly NdrType<DhcpScope6> Ndr = Struct<DhcpScope6>()
        .Field(Address6, s => s.Prefix, (s, v) => s.Prefix = v)
        .Field(U32, s => s.PrefixLength, (s, v) => s.PrefixLength = v)
        .Field(U16, s => s.Preference, (s, v) => s.Preference = v)
        .Field(Text, s => s.Name, (s, v) => s.Name = v)
        .Field(Text, s => s.Comment, (s, v) => s.Comment = v)
        .Field(U32, s => (uint)s.State, (s, v) => s.State = (DhcpScopeState)v)
        .Field(U32, s => s.Id, (s, v) => s.Id = v);

    public IPAddress Prefix { get; set; } = IPAddress.IPv6Any;

    public uint PrefixLength { get; set; } = 64;

    public ushort Preference { get; set; }

    public string? Name { get; set; }

    public string? Comment { get; set; }

    public DhcpScopeState State { get; set; } = DhcpScopeState.Disabled;

    /// <summary>The server gives it.</summary>
    public uint Id { get; set; }
}

/// <summary>An IPv6 address that is always for the same client (<c>DHCP_IP_RESERVATION_V6</c>).</summary>
public sealed class DhcpReservation6
{
    internal static readonly NdrType<DhcpReservation6> Ndr = Struct<DhcpReservation6>()
        .Field(Address6, r => r.Address, (r, v) => r.Address = v)
        .Field(Unique(DhcpClientId.Ndr), r => r.Client, (r, v) => r.Client = v ?? new([]))
        .Field(U32, r => r.Iaid, (r, v) => r.Iaid = v);

    public IPAddress Address { get; set; } = IPAddress.IPv6Any;

    /// <summary>The DUID.</summary>
    public DhcpClientId Client { get; set; } = new([]);

    public uint Iaid { get; set; }
}

/// <summary>What an IPv6 scope is made of (<c>DHCP_SUBNET_ELEMENT_DATA_V6</c>).</summary>
public abstract record DhcpSubnetElement6
{
    internal static readonly NdrType<DhcpSubnetElement6> Ndr = Tagged(
        Union<DhcpSubnetElement6>(NdrDiscriminant.Enum)
            .Arm(0, Unique(DhcpRange.Ndr6), (Range e) => e.Value, v => new Range(v))
            .Arm(1, Unique(DhcpReservation6.Ndr), (Reservation e) => e.Value, v => new Reservation(v))
            .Arm(2, Unique(DhcpRange.Ndr6), (Exclusion e) => e.Value, v => new Exclusion(v)));

    internal const ushort Reservations = 1;
    internal const ushort Exclusions = 2;

    private DhcpSubnetElement6()
    {
    }

    /// <summary>The server does not use it: a scope has all the addresses of its prefix.</summary>
    public sealed record Range(DhcpRange? Value) : DhcpSubnetElement6;

    public sealed record Reservation(DhcpReservation6? Value) : DhcpSubnetElement6;

    public sealed record Exclusion(DhcpRange? Value) : DhcpSubnetElement6;
}
