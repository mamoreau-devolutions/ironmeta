using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>What a condition of a policy looks at (<c>DHCP_POL_ATTR_TYPE</c>).</summary>
public enum DhcpPolicyAttribute
{
    HardwareAddress = 0,
    Option = 1,
    SubOption = 2,
    Fqdn = 3,
    FqdnSingleLabel = 4,
}

/// <summary><c>DHCP_POL_COMPARATOR</c>.</summary>
public enum DhcpPolicyComparison
{
    Equal = 0,
    NotEqual = 1,
    BeginsWith = 2,
    NotBeginsWith = 3,
    EndsWith = 4,
    NotEndsWith = 5,
}

/// <summary>A condition of a policy (<c>DHCP_POL_COND</c>).</summary>
public sealed class DhcpPolicyCondition
{
    internal static readonly NdrType<DhcpPolicyCondition> Ndr = Checked(
        Struct<DhcpPolicyCondition>()
            .Field(U32, c => c.Parent, (c, v) => c.Parent = v)
            .Field(Enum16, c => (ushort)c.Attribute, (c, v) => c.Attribute = (DhcpPolicyAttribute)v)
            .Field(U32, c => c.OptionId, (c, v) => c.OptionId = v)
            .Field(U32, c => c.SubOptionId, (c, v) => c.SubOptionId = v)
            .Field(Text, c => c.VendorName, (c, v) => c.VendorName = v)
            .Field(Enum16, c => (ushort)c.Comparison, (c, v) => c.Comparison = (DhcpPolicyComparison)v)
            .Field(Unique(ConformantBytes), c => c.Value.Length == 0 ? null : c.Value, (c, v) => c.Value = v ?? [])
            .Field(U32, c => c._length ?? (uint)c.Value.Length, (c, v) => c._length = v),
        c => c.CheckLength());

    /// <summary>Only while the condition is read.</summary>
    private uint? _length;

    /// <summary>The index of the expression that has this condition.</summary>
    public uint Parent { get; set; }

    public DhcpPolicyAttribute Attribute { get; set; }

    public uint OptionId { get; set; }

    public uint SubOptionId { get; set; }

    public string? VendorName { get; set; }

    public DhcpPolicyComparison Comparison { get; set; }

    public byte[] Value { get; set; } = [];

    private void CheckLength()
    {
        if (_length != Value.Length)
        {
            throw new WireFormatException($"a condition with a length of {_length} for {Value.Length} bytes");
        }

        _length = null;
    }
}

/// <summary>
/// How conditions, and other expressions, are put together (<c>DHCP_POL_EXPR</c>): a tree, the first one at its top.
/// </summary>
public sealed class DhcpPolicyExpression
{
    internal static readonly NdrType<DhcpPolicyExpression> Ndr = Struct<DhcpPolicyExpression>()
        .Field(U32, e => e.Parent, (e, v) => e.Parent = v)
        .Field(Enum16, e => e.IsAnd ? (ushort)1 : (ushort)0, (e, v) => e.IsAnd = v != 0);

    /// <summary>The index of the expression around this one, 0 for the first one itself.</summary>
    public uint Parent { get; set; }

    /// <summary>Whether all must be true, not only one.</summary>
    public bool IsAnd { get; set; }
}

/// <summary>
/// A policy: the clients that its conditions choose get the addresses of its ranges, and its options (<c>DHCP_POLICY</c>).
/// </summary>
public sealed class DhcpPolicy
{
    internal static readonly NdrType<DhcpPolicy> Ndr = Struct<DhcpPolicy>()
        .Field(Text, p => p.Name, (p, v) => p.Name = v)
        .Field(Bool32, p => p.IsServerPolicy, (p, v) => p.IsServerPolicy = v)
        .Field(Address, p => p.Scope, (p, v) => p.Scope = v)
        .Field(U32, p => p.ProcessingOrder, (p, v) => p.ProcessingOrder = v)
        .Field(Unique(Counted(DhcpPolicyCondition.Ndr)), p => p.Conditions, (p, v) => p.Conditions = v ?? [])
        .Field(Unique(Counted(DhcpPolicyExpression.Ndr)), p => p.Expressions, (p, v) => p.Expressions = v ?? [])
        .Field(Unique(Counted(DhcpRange.Ndr)), p => p.Ranges, (p, v) => p.Ranges = v ?? [])
        .Field(Text, p => p.Description, (p, v) => p.Description = v)
        .Field(Bool32, p => p.IsEnabled, (p, v) => p.IsEnabled = v);

    public string? Name { get; set; }

    /// <summary>Whether the policy is one of the server and not of a scope.</summary>
    public bool IsServerPolicy { get; set; }

    /// <summary>The scope; 0.0.0.0 for a policy of the server.</summary>
    public IPAddress Scope { get; set; } = IPAddress.Any;

    /// <summary>The server goes through the policies in this order, from 1.</summary>
    public uint ProcessingOrder { get; set; }

    public DhcpPolicyCondition[] Conditions { get; set; } = [];

    public DhcpPolicyExpression[] Expressions { get; set; } = [];

    /// <summary>Only for the policy of a scope.</summary>
    public DhcpRange[] Ranges { get; set; } = [];

    public string? Description { get; set; }

    public bool IsEnabled { get; set; }
}

/// <summary>Which list of filters (<c>DHCP_FILTER_LIST_TYPE</c>).</summary>
public enum DhcpFilterList
{
    /// <summary>The server does not answer these clients.</summary>
    Deny = 0,

    /// <summary>The server answers these clients only.</summary>
    Allow = 1,
}

/// <summary>Whether the server uses its lists of filters (<c>DHCP_FILTER_GLOBAL_INFO</c>).</summary>
public sealed class DhcpFilterSettings
{
    internal static readonly NdrType<DhcpFilterSettings> Ndr = Struct<DhcpFilterSettings>()
        .Field(Bool32, s => s.UsesAllowList, (s, v) => s.UsesAllowList = v)
        .Field(Bool32, s => s.UsesDenyList, (s, v) => s.UsesDenyList = v);

    public bool UsesAllowList { get; set; }

    public bool UsesDenyList { get; set; }
}

/// <summary>The hardware addresses that a filter is for (<c>DHCP_ADDR_PATTERN</c>).</summary>
public sealed class DhcpHardwarePattern : IEquatable<DhcpHardwarePattern>
{
    /// <summary>The most octets that a pattern has.</summary>
    public const int MaxLength = 255;

    /// <summary>The resume handle of a first page.</summary>
    internal static readonly DhcpHardwarePattern None = new([], hardwareType: null);

    internal static readonly NdrType<DhcpHardwarePattern> Ndr = Map(
        Struct<Wire>()
            .Field(Bool32, w => w.MatchesType, (w, v) => w.MatchesType = v)
            .Field(U8, w => w.Type, (w, v) => w.Type = v)
            .Field(Bool32, w => w.IsPrefix, (w, v) => w.IsPrefix = v)
            .Field(U8, w => w.Length, (w, v) => w.Length = v)
            .Field(FixedBytes(MaxLength), w => w.Pattern, (w, v) => w.Pattern = v),
        p => p.ToWire(),
        w => new DhcpHardwarePattern(w.Pattern.AsSpan(0, w.Length), w.IsPrefix, w.MatchesType ? w.Type : null));

    private readonly byte[] _octets;

    /// <param name="octets">At most 255. Without any, a prefix is a hardware type that the filters let through.</param>
    /// <param name="isPrefix">Whether an address only has to start with these octets.</param>
    /// <param name="hardwareType">The only hardware type, Ethernet by default; null for all.</param>
    public DhcpHardwarePattern(
        ReadOnlySpan<byte> octets, bool isPrefix = false, byte? hardwareType = DhcpClientId.Ethernet)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(octets.Length, MaxLength, nameof(octets));
        (_octets, IsPrefix, HardwareType) = (octets.ToArray(), isPrefix, hardwareType);
    }

    public ReadOnlySpan<byte> Octets => _octets;

    public bool IsPrefix { get; }

    public byte? HardwareType { get; }

    public static bool operator ==(DhcpHardwarePattern? left, DhcpHardwarePattern? right) =>
        left is null ? right is null : left.Equals(right);

    public static bool operator !=(DhcpHardwarePattern? left, DhcpHardwarePattern? right) => !(left == right);

    public bool Equals(DhcpHardwarePattern? other) =>
        other is not null && IsPrefix == other.IsPrefix && HardwareType == other.HardwareType
        && Octets.SequenceEqual(other.Octets);

    public override bool Equals(object? obj) => Equals(obj as DhcpHardwarePattern);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_octets);
        hash.Add(IsPrefix);
        hash.Add(HardwareType);
        return hash.ToHashCode();
    }

    /// <summary><c>00-15-5D-*</c>, or a whole address.</summary>
    public override string ToString() =>
        BitConverter.ToString(_octets) + (!IsPrefix ? "" : _octets.Length == 0 ? "*" : "-*");

    private Wire ToWire()
    {
        var wire = new Wire
        {
            MatchesType = HardwareType is not null,
            Type = HardwareType ?? 0,
            IsPrefix = IsPrefix,
            Length = (byte)_octets.Length,
        };
        _octets.CopyTo(wire.Pattern, 0);
        return wire;
    }

    private sealed class Wire
    {
        public bool MatchesType { get; set; }

        public byte Type { get; set; }

        public bool IsPrefix { get; set; }

        public byte Length { get; set; }

        public byte[] Pattern { get; set; } = new byte[MaxLength];
    }
}

/// <summary>A link-layer filter (<c>DHCP_FILTER_RECORD</c>, and <c>DHCP_FILTER_ADD_INFO</c> with its list).</summary>
public sealed class DhcpFilter
{
    internal static readonly NdrType<DhcpFilter> Ndr = Struct<DhcpFilter>()
        .Field(DhcpHardwarePattern.Ndr, f => f.Pattern, (f, v) => f.Pattern = v)
        .Field(Text, f => f.Comment, (f, v) => f.Comment = v);

    internal static readonly NdrType<DhcpFilter> NdrWithList = Struct<DhcpFilter>()
        .Field(DhcpHardwarePattern.Ndr, f => f.Pattern, (f, v) => f.Pattern = v)
        .Field(Text, f => f.Comment, (f, v) => f.Comment = v)
        .Field(Enum16, f => (ushort)f.List, (f, v) => f.List = (DhcpFilterList)v);

    public DhcpHardwarePattern Pattern { get; set; } = new([]);

    public string? Comment { get; set; }

    public DhcpFilterList List { get; set; }
}

/// <summary><c>DHCP_FAILOVER_MODE</c>.</summary>
public enum DhcpFailoverMode
{
    LoadBalance = 0,
    HotStandby = 1,
}

/// <summary>The state of a failover relationship (<c>FSM_STATE</c>).</summary>
public enum DhcpFailoverState
{
    None = 0,
    Init = 1,
    Startup = 2,
    Normal = 3,
    CommunicationInterrupted = 4,
    PartnerDown = 5,
    PotentialConflict = 6,
    ConflictDone = 7,
    ResolutionInterrupted = 8,
    Recover = 9,
    RecoverWait = 10,
    RecoverDone = 11,
}

/// <summary>
/// Two servers that share scopes (<c>DHCP_FAILOVER_RELATIONSHIP</c>). The server gives the shared secret to its
/// administrators, and this class does not give it on.
/// </summary>
public sealed class DhcpFailoverRelationship
{
    internal static readonly NdrType<DhcpFailoverRelationship> Ndr = Struct<DhcpFailoverRelationship>()
        .Field(Address, r => r.PrimaryServer, (r, v) => r.PrimaryServer = v)
        .Field(Address, r => r.SecondaryServer, (r, v) => r.SecondaryServer = v)
        .Field(Enum16, r => (ushort)r.Mode, (r, v) => r.Mode = (DhcpFailoverMode)v)
        .Field(Enum16, r => r.IsPrimary ? (ushort)0 : (ushort)1, (r, v) => r.IsPrimary = v == 0)
        .Field(Enum16, r => (ushort)r.State, (r, v) => r.State = (DhcpFailoverState)v)
        .Field(Enum16, r => (ushort)r.PreviousState, (r, v) => r.PreviousState = (DhcpFailoverState)v)
        .Field(U32, r => r.MaximumClientLeadTime, (r, v) => r.MaximumClientLeadTime = v)
        .Field(U32, r => r.SafePeriod, (r, v) => r.SafePeriod = v)
        .Field(Text, r => r.Name, (r, v) => r.Name = v)
        .Field(Text, r => r.PrimaryServerName, (r, v) => r.PrimaryServerName = v)
        .Field(Text, r => r.SecondaryServerName, (r, v) => r.SecondaryServerName = v)
        .Field(Unique(Counted(Address)), r => r.Scopes, (r, v) => r.Scopes = v ?? [])
        .Field(U8, r => r.Percentage, (r, v) => r.Percentage = v)
        .Field(Text, r => r.SharedSecret, (r, v) => r.SharedSecret = v);

    public string? Name { get; set; }

    public IPAddress PrimaryServer { get; set; } = IPAddress.Any;

    public string? PrimaryServerName { get; set; }

    public IPAddress SecondaryServer { get; set; } = IPAddress.Any;

    public string? SecondaryServerName { get; set; }

    /// <summary>Whether the server that answers is the primary one.</summary>
    public bool IsPrimary { get; set; } = true;

    public DhcpFailoverMode Mode { get; set; }

    public DhcpFailoverState State { get; set; }

    public DhcpFailoverState PreviousState { get; set; }

    /// <summary>In seconds.</summary>
    public uint MaximumClientLeadTime { get; set; }

    /// <summary>How long, in seconds, a server without its partner waits before it takes over.</summary>
    public uint SafePeriod { get; set; }

    /// <summary>
    /// The part of the clients that the primary server answers, or the part of the addresses that a standby server keeps.
    /// </summary>
    public byte Percentage { get; set; }

    public IPAddress[] Scopes { get; set; } = [];

    internal string? SharedSecret { get; set; }
}

/// <summary>
/// The addresses of a scope, in all and for each partner (<c>DHCP_FAILOVER_STATISTICS</c>).
/// </summary>
public sealed class DhcpFailoverStatistics
{
    internal static readonly NdrType<DhcpFailoverStatistics> Ndr = Struct<DhcpFailoverStatistics>()
        .Field(U32, s => s.Addresses, (s, v) => s.Addresses = v)
        .Field(U32, s => s.Free, (s, v) => s.Free = v)
        .Field(U32, s => s.InUse, (s, v) => s.InUse = v)
        .Field(U32, s => s.PartnerFree, (s, v) => s.PartnerFree = v)
        .Field(U32, s => s.ThisFree, (s, v) => s.ThisFree = v)
        .Field(U32, s => s.PartnerInUse, (s, v) => s.PartnerInUse = v)
        .Field(U32, s => s.ThisInUse, (s, v) => s.ThisInUse = v);

    public uint Addresses { get; set; }

    public uint Free { get; set; }

    public uint InUse { get; set; }

    public uint PartnerFree { get; set; }

    public uint ThisFree { get; set; }

    public uint PartnerInUse { get; set; }

    public uint ThisInUse { get; set; }
}
