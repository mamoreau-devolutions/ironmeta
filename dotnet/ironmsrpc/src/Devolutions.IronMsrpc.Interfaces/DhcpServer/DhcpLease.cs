using System.Net;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary><c>DATE_TIME</c>: a time in UTC, none, or one without end.</summary>
/// <param name="Ticks">Units of 100 ns since 1601.</param>
public readonly record struct DhcpTime(ulong Ticks)
{
    /// <summary>Units of 100 ns between the year 1 and 1601.</summary>
    private const ulong Origin = 504_911_232_000_000_000;

    /// <summary>The end of a lease that has none.</summary>
    public static DhcpTime Infinite { get; } = new(0x7FFF_FFFF_FFFF_FFFF);

    /// <summary>There is no lease: the address is reserved, and its client does not use it.</summary>
    public bool IsNone => Ticks == 0;

    public bool IsInfinite => this == Infinite;

    /// <summary>The time; null for none, for one without end, and beyond the year 9999.</summary>
    public DateTimeOffset? Value =>
        IsNone || Ticks > (ulong)DateTimeOffset.MaxValue.Ticks - Origin
            ? null
            : new DateTimeOffset((long)(Ticks + Origin), TimeSpan.Zero);

    /// <summary>The time of the protocol. One before 1601 becomes the first that it has.</summary>
    public static DhcpTime From(DateTimeOffset time) => new((ulong)Math.Max(time.UtcTicks - (long)Origin, 1));

    public override string ToString() =>
        IsNone ? "none" : IsInfinite ? "infinite" : Value?.ToString("u") ?? $"{Ticks} ticks";
}

/// <summary>
/// What identifies a client: usually its hardware address, or a DUID for DHCPv6. The server knows an IPv4 client by its
/// client-identifier, and keeps leases under a unique ID, which has the scope and the hardware type in front of it
/// (MS-DHCPM 2.2.1.2.5). <see cref="HardwareAddress"/> reads both.
/// </summary>
public sealed class DhcpClientId : IEquatable<DhcpClientId>
{
    internal const byte Ethernet = 1;

    internal static readonly NdrType<DhcpClientId> Ndr = Map(Binary, i => i._bytes, b => new DhcpClientId(b));

    private readonly byte[] _bytes;

    public DhcpClientId(ReadOnlySpan<byte> bytes) => _bytes = bytes.ToArray();

    public ReadOnlySpan<byte> Span => _bytes;

    /// <summary>The Ethernet address: six octets, alone, after their type, or after a scope and their type.</summary>
    public byte[]? HardwareAddress => _bytes switch
    {
        { Length: 6 } => [.. _bytes],
        { Length: 7 } when _bytes[0] == Ethernet => _bytes[1..],
        { Length: 11 } when _bytes[4] == Ethernet => _bytes[5..],
        _ => null,
    };

    public static bool operator ==(DhcpClientId? left, DhcpClientId? right) =>
        left is null ? right is null : left.Equals(right);

    public static bool operator !=(DhcpClientId? left, DhcpClientId? right) => !(left == right);

    /// <summary>The unique ID of this client-identifier in a scope.</summary>
    public DhcpClientId ToUniqueId(IPAddress scope) => new([.. Prefix(scope), .. _bytes]);

    /// <summary>
    /// The client-identifier: without the scope and the hardware type in front of it, when they are those of
    /// <paramref name="scope"/>.
    /// </summary>
    public DhcpClientId WithoutScope(IPAddress scope)
    {
        var prefix = Prefix(scope);
        return Span.StartsWith(prefix) ? new DhcpClientId(_bytes.AsSpan(prefix.Length)) : this;
    }

    public bool Equals(DhcpClientId? other) => other is not null && Span.SequenceEqual(other.Span);

    public override bool Equals(object? obj) => Equals(obj as DhcpClientId);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }

    /// <summary>Hexadecimal, with dashes; the hardware address alone when there is one.</summary>
    public override string ToString() => BitConverter.ToString(HardwareAddress ?? _bytes);

    private static byte[] Prefix(IPAddress scope)
    {
        var number = ToNumber(scope);
        return [(byte)number, (byte)(number >> 8), (byte)(number >> 16), (byte)(number >> 24), Ethernet];
    }
}

/// <summary>The bits of the type of a client (<c>CLIENT_TYPE_*</c>).</summary>
[Flags]
public enum DhcpClientTypes : byte
{
    Unspecified = 0,
    Dhcp = 1,
    Bootp = 2,
    Both = Dhcp | Bootp,

    /// <summary>There is a reservation for the client.</summary>
    Reservation = 4,
}

/// <summary>The state of the address of a lease.</summary>
public enum DhcpAddressState
{
    Offered = 0,
    Active = 1,

    /// <summary>The client found another machine at the address: the server does not offer it for a while.</summary>
    Declined = 2,

    /// <summary>The lease is about to be deleted.</summary>
    Doomed = 3,
}

/// <summary><c>DHCP_HOST_INFO</c>, and the one of DHCPv6.</summary>
public sealed class DhcpHost
{
    internal static readonly NdrType<DhcpHost> Ndr = Fields(DhcpNdr.Address);
    internal static readonly NdrType<DhcpHost> Ndr6 = Fields(Address6);

    public IPAddress Address { get; set; } = IPAddress.Any;

    public string? NetBiosName { get; set; }

    public string? HostName { get; set; }

    private static NdrStruct<DhcpHost> Fields(NdrType<IPAddress> address) => Struct<DhcpHost>()
        .Field(address, h => h.Address, (h, v) => h.Address = v)
        .Field(Text, h => h.NetBiosName, (h, v) => h.NetBiosName = v)
        .Field(Text, h => h.HostName, (h, v) => h.HostName = v);
}

/// <summary>An IPv4 lease (<c>DHCP_CLIENT_INFO_PB</c>, <c>_V5</c> and <c>_V4</c>).</summary>
public sealed class DhcpLease
{
    internal static readonly NdrType<DhcpLease> NdrV4 = Fields();

    internal static readonly NdrType<DhcpLease> NdrV5 = Fields()
        .Field(U8, l => l.StateBits, (l, v) => l.StateBits = v);

    internal static readonly NdrType<DhcpLease> Ndr = Fields()
        .Field(U8, l => l.StateBits, (l, v) => l.StateBits = v)
        .Field(Enum16, l => l.QuarantineStatus, (l, v) => l.QuarantineStatus = v)
        .Field(Time, l => l.ProbationEnds, (l, v) => l.ProbationEnds = v)
        .Field(U32, l => l.QuarantineCapable, (l, v) => l.QuarantineCapable = v)
        .Field(U32, l => l.FilterStatus, (l, v) => l.FilterStatus = v)
        .Field(Text, l => l.Policy, (l, v) => l.Policy = v);

    public IPAddress Address { get; set; } = IPAddress.Any;

    public IPAddress SubnetMask { get; set; } = IPAddress.Any;

    public DhcpClientId Client { get; set; } = new([]);

    public string? Name { get; set; }

    public string? Comment { get; set; }

    /// <summary>
    /// When the lease ends. A reservation whose client has no lease is in the list too, with <see cref="DhcpTime.IsNone"/>.
    /// </summary>
    public DhcpTime Ends { get; set; }

    /// <summary>The server that gave the lease.</summary>
    public DhcpHost Server { get; set; } = new();

    public DhcpClientTypes ClientType { get; set; }

    /// <summary>The state, and in the other bits what the server does for the client in DNS.</summary>
    public byte StateBits { get; set; }

    public DhcpAddressState State => (DhcpAddressState)(StateBits & 3);

    /// <summary>What the filters say of the client (<c>FILTER_STATUS_*</c>); 0 when the call does not give it.</summary>
    public uint FilterStatus { get; set; }

    /// <summary>The policy that chose the address.</summary>
    public string? Policy { get; set; }

    public bool IsReservation => ClientType.HasFlag(DhcpClientTypes.Reservation);

    /// <summary>The scope of the address.</summary>
    public IPAddress Scope => FromNumber(ToNumber(Address) & ToNumber(SubnetMask));

    internal ushort QuarantineStatus { get; set; }

    internal DhcpTime ProbationEnds { get; set; }

    internal uint QuarantineCapable { get; set; }

    private static NdrStruct<DhcpLease> Fields() => Struct<DhcpLease>()
        .Field(DhcpNdr.Address, l => l.Address, (l, v) => l.Address = v)
        .Field(DhcpNdr.Address, l => l.SubnetMask, (l, v) => l.SubnetMask = v)
        .Field(DhcpClientId.Ndr, l => l.Client, (l, v) => l.Client = v)
        .Field(Text, l => l.Name, (l, v) => l.Name = v)
        .Field(Text, l => l.Comment, (l, v) => l.Comment = v)
        .Field(Time, l => l.Ends, (l, v) => l.Ends = v)
        .Field(DhcpHost.Ndr, l => l.Server, (l, v) => l.Server = v)
        .Field(U8, l => (byte)l.ClientType, (l, v) => l.ClientType = (DhcpClientTypes)v);
}

/// <summary>An IPv6 lease (<c>DHCP_CLIENT_INFO_V6</c>).</summary>
public sealed class DhcpLease6
{
    internal static readonly NdrType<DhcpLease6> Ndr = Struct<DhcpLease6>()
        .Field(Address6, l => l.Address, (l, v) => l.Address = v)
        .Field(DhcpClientId.Ndr, l => l.Client, (l, v) => l.Client = v)
        .Field(U32, l => l.AddressType, (l, v) => l.AddressType = v)
        .Field(U32, l => l.Iaid, (l, v) => l.Iaid = v)
        .Field(Text, l => l.Name, (l, v) => l.Name = v)
        .Field(Text, l => l.Comment, (l, v) => l.Comment = v)
        .Field(Time, l => l.ValidUntil, (l, v) => l.ValidUntil = v)
        .Field(Time, l => l.PreferredUntil, (l, v) => l.PreferredUntil = v)
        .Field(DhcpHost.Ndr6, l => l.Server, (l, v) => l.Server = v);

    public IPAddress Address { get; set; } = IPAddress.IPv6Any;

    /// <summary>The DUID.</summary>
    public DhcpClientId Client { get; set; } = new([]);

    public uint Iaid { get; set; }

    public bool IsTemporary => AddressType != 0;

    public string? Name { get; set; }

    public string? Comment { get; set; }

    public DhcpTime ValidUntil { get; set; }

    public DhcpTime PreferredUntil { get; set; }

    /// <summary>The server that gave the lease.</summary>
    public DhcpHost Server { get; set; } = new() { Address = IPAddress.IPv6Any };

    internal uint AddressType { get; set; }
}

/// <summary>Which lease: by its address, its client or the name of that (<c>DHCP_SEARCH_INFO</c>).</summary>
public abstract record DhcpSearch
{
    internal static readonly NdrType<DhcpSearch> Ndr = Describe(DhcpNdr.Address);
    internal static readonly NdrType<DhcpSearch> Ndr6 = Describe(Address6);

    private DhcpSearch()
    {
    }

    /// <summary>The lease of a client in a scope, by its client-identifier.</summary>
    public static DhcpSearch Client(DhcpClientId client, IPAddress scope)
    {
        ArgumentNullException.ThrowIfNull(client);
        return new ById(client.ToUniqueId(scope));
    }

    private static NdrType<DhcpSearch> Describe(NdrType<IPAddress> address) => DhcpNdr.Tagged(
        Union<DhcpSearch>(NdrDiscriminant.Enum)
            .Arm(0, address, (ByAddress s) => s.Address, v => new ByAddress(v))
            .Arm(1, DhcpClientId.Ndr, (ById s) => s.Id, v => new ById(v))
            .Arm(2, Text, (ByName s) => s.Name, v => new ByName(v)));

    public sealed record ByAddress(IPAddress Address) : DhcpSearch;

    /// <summary>By the unique ID of an IPv4 client, or the DUID of an IPv6 one.</summary>
    public sealed record ById(DhcpClientId Id) : DhcpSearch;

    /// <summary>The first lease with this name.</summary>
    public sealed record ByName(string? Name) : DhcpSearch;
}
