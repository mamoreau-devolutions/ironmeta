using System.Net;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.Firewall.FirewallNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>
/// The ports of one side. Traffic matches with one of the keywords or ranges; without any, all ports match.
/// </summary>
public sealed class FirewallPorts
{
    internal static readonly NdrType<FirewallPorts> Ndr = Struct<FirewallPorts>()
        .Field(U16, p => (ushort)p.Keywords, (p, v) => p.Keywords = (FirewallPortKeywords)v)
        .Field(List(FirewallPortRange.Ndr), p => p.Ranges, (p, v) => p.Ranges = v);

    public FirewallPorts()
    {
    }

    public FirewallPorts(params FirewallPortRange[] ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        Ranges = ranges;
    }

    public FirewallPortKeywords Keywords { get; set; }

    public FirewallPortRange[] Ranges { get; set; } = [];

    /// <summary>Whether all ports match.</summary>
    public bool IsAny => Keywords == FirewallPortKeywords.None && Ranges.Length == 0;

    public override string ToString() => Join(Keywords, Ranges);
}

/// <summary>The ports from the first to the last, both included.</summary>
public readonly record struct FirewallPortRange(ushort First, ushort Last)
{
    internal static readonly NdrType<FirewallPortRange> Ndr =
        Pair(U16, U16, r => (r.First, r.Last), (first, last) => new FirewallPortRange(first, last));

    /// <summary>One port.</summary>
    public static implicit operator FirewallPortRange(ushort port) => new(port, port);

    public override string ToString() => First == Last ? $"{First}" : $"{First}-{Last}";
}

/// <summary>
/// The addresses of one side. Traffic matches with one of the keywords, subnets or ranges; without any, all addresses
/// match. With conditions for IPv4 only, no IPv6 address matches.
/// </summary>
public sealed class FirewallAddresses
{
    internal static readonly NdrType<FirewallAddresses> Ndr = Struct<FirewallAddresses>()
        .Field(U32, a => (uint)a.Keywords4, (a, v) => a.Keywords4 = (FirewallAddressKeywords)v)
        .Field(U32, a => (uint)a.Keywords6, (a, v) => a.Keywords6 = (FirewallAddressKeywords)v)
        .Field(List(FirewallSubnet4.Ndr), a => a.Subnets4, (a, v) => a.Subnets4 = v)
        .Field(List(FirewallAddressRange.Ndr4), a => a.Ranges4, (a, v) => a.Ranges4 = v)
        .Field(List(FirewallSubnet6.Ndr), a => a.Subnets6, (a, v) => a.Subnets6 = v)
        .Field(List(FirewallAddressRange.Ndr6), a => a.Ranges6, (a, v) => a.Ranges6 = v);

    /// <summary>For IPv4.</summary>
    public FirewallAddressKeywords Keywords4 { get; set; }

    /// <summary>For IPv6.</summary>
    public FirewallAddressKeywords Keywords6 { get; set; }

    public FirewallSubnet4[] Subnets4 { get; set; } = [];

    public FirewallAddressRange[] Ranges4 { get; set; } = [];

    public FirewallSubnet6[] Subnets6 { get; set; } = [];

    public FirewallAddressRange[] Ranges6 { get; set; } = [];

    /// <summary>Whether all addresses match.</summary>
    public bool IsAny =>
        (Keywords4 | Keywords6) == FirewallAddressKeywords.None
        && Subnets4.Length + Ranges4.Length + Subnets6.Length + Ranges6.Length == 0;

    public override string ToString() => IsAny
        ? "any"
        : string.Join(
            ", ",
            ((IEnumerable<string>)[
                Keywords4 == 0 ? "" : $"IPv4 {Keywords4}",
                Keywords6 == 0 ? "" : $"IPv6 {Keywords6}",
                .. Subnets4.Select(s => s.ToString()),
                .. Ranges4.Select(r => r.ToString()),
                .. Subnets6.Select(s => s.ToString()),
                .. Ranges6.Select(r => r.ToString()),
            ]).Where(s => s.Length > 0));
}

/// <summary>An IPv4 subnet. The mask is not always that of a prefix: it stays as it is.</summary>
public sealed record FirewallSubnet4(IPAddress Address, IPAddress Mask)
{
    internal static readonly NdrType<FirewallSubnet4> Ndr =
        Pair(Address4, Address4, s => (s.Address, s.Mask), (address, mask) => new FirewallSubnet4(address, mask));

    public override string ToString() => $"{Address}/{Mask}";
}

/// <summary>An IPv6 subnet.</summary>
/// <param name="Address">The address.</param>
/// <param name="PrefixLength">0 to 128.</param>
public sealed record FirewallSubnet6(IPAddress Address, uint PrefixLength)
{
    internal static readonly NdrType<FirewallSubnet6> Ndr = Pair(
        Address6, U32, s => (s.Address, s.PrefixLength), (address, length) => new FirewallSubnet6(address, length));

    public override string ToString() => $"{Address}/{PrefixLength}";
}

/// <summary>The addresses from the first to the last, both included.</summary>
public sealed record FirewallAddressRange(IPAddress First, IPAddress Last)
{
    internal static readonly NdrType<FirewallAddressRange> Ndr4 =
        Pair(Address4, Address4, r => (r.First, r.Last), (first, last) => new FirewallAddressRange(first, last));

    internal static readonly NdrType<FirewallAddressRange> Ndr6 =
        Pair(Address6, Address6, r => (r.First, r.Last), (first, last) => new FirewallAddressRange(first, last));

    public override string ToString() => $"{First}-{Last}";
}

/// <summary>An ICMP type, with a code or all of them.</summary>
/// <param name="Type">The type.</param>
/// <param name="Code">0 to 255, or <see cref="AnyCode"/>.</param>
public readonly record struct FirewallIcmpType(byte Type, ushort Code = FirewallIcmpType.AnyCode)
{
    public const ushort AnyCode = 0x100;

    internal static readonly NdrType<FirewallIcmpType> Ndr =
        Pair(U8, U16, t => (t.Type, t.Code), (type, code) => new FirewallIcmpType(type, code));

    public override string ToString() => Code == AnyCode ? $"{Type}" : $"{Type}:{Code}";
}

/// <summary>A version of Windows that a rule is for (<c>FW_OS_PLATFORM</c>).</summary>
/// <param name="Platform">The platform (2 for Windows NT) in the low 3 bits, the comparison in the others.</param>
/// <param name="Major">The major version.</param>
/// <param name="Minor">The minor version.</param>
/// <param name="Reserved">Reserved.</param>
public readonly record struct FirewallPlatform(byte Platform, byte Major, byte Minor, byte Reserved = 0)
{
    internal static readonly NdrType<FirewallPlatform> Ndr = Map(
        FixedBytes(4),
        p => [p.Platform, p.Major, p.Minor, p.Reserved],
        b => new FirewallPlatform(b[0], b[1], b[2], b[3]));

    /// <summary>Whether the rule is also for later versions.</summary>
    public bool OrLater => Platform >> 3 == 1;
}

/// <summary>What the server knows about a rule that it enforces (<see cref="FirewallListFlags.IncludeMetadata"/>).</summary>
public sealed class FirewallRuleMetadata
{
    internal static readonly NdrType<FirewallRuleMetadata> Ndr = Struct<FirewallRuleMetadata>()
        .Field(U64, m => m.FilterContext, (m, v) => m.FilterContext = v)
        .Field(
            List(Map(Enum16, s => (ushort)s, v => (FirewallEnforcementState)v)),
            m => m.States,
            (m, v) => m.States = v);

    /// <summary>The context of the filters of this rule in the Windows Filtering Platform.</summary>
    public ulong FilterContext { get; set; }

    /// <summary>Why the rule is or is not enforced.</summary>
    public FirewallEnforcementState[] States { get; set; } = [];
}
