using System.Net;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>The bits that say what to change of a <see cref="DhcpServerConfiguration"/>.</summary>
[Flags]
public enum DhcpConfigurationFields : uint
{
    None = 0,
    ApiProtocolSupport = 0x0001,
    DatabaseName = 0x0002,
    DatabasePath = 0x0004,
    BackupPath = 0x0008,
    BackupInterval = 0x0010,
    DatabaseLogging = 0x0020,
    Restore = 0x0040,
    DatabaseCleanupInterval = 0x0080,
    Debug = 0x0100,
    PingRetries = 0x0200,
    BootFileTable = 0x0400,
    AuditLog = 0x0800,
}

/// <summary>The settings of the server (<c>DHCP_SERVER_CONFIG_INFO_V4</c>).</summary>
public sealed class DhcpServerConfiguration
{
    internal static readonly NdrType<DhcpServerConfiguration> Ndr = Struct<DhcpServerConfiguration>()
        .Field(U32, c => c.ApiProtocolSupport, (c, v) => c.ApiProtocolSupport = v)
        .Field(Text, c => c.DatabaseName, (c, v) => c.DatabaseName = v)
        .Field(Text, c => c.DatabasePath, (c, v) => c.DatabasePath = v)
        .Field(Text, c => c.BackupPath, (c, v) => c.BackupPath = v)
        .Field(U32, c => c.BackupInterval, (c, v) => c.BackupInterval = v)
        .Field(U32, c => c.DatabaseLogging, (c, v) => c.DatabaseLogging = v)
        .Field(U32, c => c.Restore, (c, v) => c.Restore = v)
        .Field(U32, c => c.DatabaseCleanupInterval, (c, v) => c.DatabaseCleanupInterval = v)
        .Field(U32, c => c.Debug, (c, v) => c.Debug = v)
        .Field(U32, c => c.PingRetries, (c, v) => c.PingRetries = v)
        .Field(CountedMembers(U16), c => c.BootTable, (c, v) => c.BootTable = v)
        .Field(Bool32, c => c.HasAuditLog, (c, v) => c.HasAuditLog = v);

    public uint ApiProtocolSupport { get; set; }

    public string? DatabaseName { get; set; }

    public string? DatabasePath { get; set; }

    public string? BackupPath { get; set; }

    /// <summary>In minutes.</summary>
    public uint BackupInterval { get; set; }

    public uint DatabaseLogging { get; set; }

    public uint Restore { get; set; }

    /// <summary>In minutes.</summary>
    public uint DatabaseCleanupInterval { get; set; }

    public uint Debug { get; set; }

    /// <summary>How many times the server pings an address before it offers it, at most 5.</summary>
    public uint PingRetries { get; set; }

    /// <summary>
    /// The characters of <c>generic boot file,server,boot file</c> strings, each with its terminator.
    /// </summary>
    public ushort[] BootTable { get; set; } = [];

    public bool HasAuditLog { get; set; }
}

/// <summary>How the addresses of an IPv4 scope are used (<c>SCOPE_MIB_INFO_V5</c>).</summary>
public sealed class DhcpScopeStatistics
{
    internal static readonly NdrType<DhcpScopeStatistics> Ndr = Struct<DhcpScopeStatistics>()
        .Field(Address, s => s.Scope, (s, v) => s.Scope = v)
        .Field(U32, s => s.InUse, (s, v) => s.InUse = v)
        .Field(U32, s => s.Free, (s, v) => s.Free = v)
        .Field(U32, s => s.PendingOffers, (s, v) => s.PendingOffers = v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    public uint InUse { get; set; }

    public uint Free { get; set; }

    public uint PendingOffers { get; set; }
}

/// <summary>What the server counted since it started (<c>DHCP_MIB_INFO_V5</c>).</summary>
public sealed class DhcpStatistics
{
    internal static readonly NdrType<DhcpStatistics> Ndr = Struct<DhcpStatistics>()
        .Field(U32, s => s.Discovers, (s, v) => s.Discovers = v)
        .Field(U32, s => s.Offers, (s, v) => s.Offers = v)
        .Field(U32, s => s.Requests, (s, v) => s.Requests = v)
        .Field(U32, s => s.Acks, (s, v) => s.Acks = v)
        .Field(U32, s => s.Naks, (s, v) => s.Naks = v)
        .Field(U32, s => s.Declines, (s, v) => s.Declines = v)
        .Field(U32, s => s.Releases, (s, v) => s.Releases = v)
        .Field(Time, s => s.Started, (s, v) => s.Started = v)
        .Field(Fixed(U32, 7), s => s.Quarantine, (s, v) => s.Quarantine = v)
        .Field(U32, s => s.DelayedOffers, (s, v) => s.DelayedOffers = v)
        .Field(U32, s => s.ScopesWithDelayedOffers, (s, v) => s.ScopesWithDelayedOffers = v)
        .Field(CountedMembers(DhcpScopeStatistics.Ndr), s => s.Scopes, (s, v) => s.Scopes = v);

    public uint Discovers { get; set; }

    public uint Offers { get; set; }

    public uint Requests { get; set; }

    public uint Acks { get; set; }

    public uint Naks { get; set; }

    public uint Declines { get; set; }

    public uint Releases { get; set; }

    public DhcpTime Started { get; set; }

    public uint DelayedOffers { get; set; }

    public uint ScopesWithDelayedOffers { get; set; }

    public DhcpScopeStatistics[] Scopes { get; set; } = [];

    /// <summary>The counters of a feature that is gone.</summary>
    internal uint[] Quarantine { get; set; } = new uint[7];
}

/// <summary>The version of the server.</summary>
public sealed class DhcpServerVersion
{
    internal static readonly NdrType<DhcpServerVersion> Ndr = Struct<DhcpServerVersion>()
        .Field(U32, v => v.Major, (v, n) => v.Major = n)
        .Field(U32, v => v.Minor, (v, n) => v.Minor = n);

    public uint Major { get; set; }

    public uint Minor { get; set; }

    /// <summary>The first Windows Server with this version (MS-DHCPM note 32), null for another one.</summary>
    public string? Release => (Major, Minor) switch
    {
        (5, 0 or 5) => "Windows 2000 Server",
        (5, 6) => "Windows Server 2003",
        (5, 7) => "Windows Server 2008",
        (6, 1) => "Windows Server 2008 R2",
        (6, 2) => "Windows Server 2012",
        (6, 3) => "Windows Server 2012 R2",
        (10, 0) => "Windows Server 2016",
        _ => null,
    };
}

/// <summary><c>DHCP_ATTRIB_ID</c>.</summary>
public enum DhcpAttributeId : uint
{
    /// <summary>The server is not authorized in the directory.</summary>
    IsRogue = 1,
    IsDynamicBootp = 2,
    IsDomainMember = 3,
    IsBindingAware = 4,

    /// <summary>The caller is an administrator of the server.</summary>
    IsAdministrator = 5,
    RestoreStatus = 6,
}

/// <summary>An attribute of the server (<c>DHCP_ATTRIB</c>).</summary>
public sealed class DhcpAttribute
{
    internal static readonly NdrType<DhcpAttribute> Ndr = Struct<DhcpAttribute>()
        .Field(U32, a => (uint)a.Id, (a, v) => a.Id = (DhcpAttributeId)v)
        .Field(U32, a => a.Value is DhcpAttributeValue.Flag ? 1u : 2u, (_, _) => { })
        .Field(
            Union<DhcpAttributeValue>(NdrDiscriminant.UInt32)
                .Arm(1, U32, (DhcpAttributeValue.Flag f) => f.Number, v => new DhcpAttributeValue.Flag(v))
                .Arm(2, U32, (DhcpAttributeValue.Count c) => c.Number, v => new DhcpAttributeValue.Count(v)),
            a => a.Value,
            (a, v) => a.Value = v);

    public DhcpAttributeId Id { get; set; }

    public DhcpAttributeValue Value { get; set; } = new DhcpAttributeValue.Flag(0);
}

/// <summary>The value of a <see cref="DhcpAttribute"/>.</summary>
public abstract record DhcpAttributeValue(uint Number)
{
    /// <summary>A flag, which is set unless it is 0.</summary>
    public sealed record Flag(uint Number) : DhcpAttributeValue(Number);

    public sealed record Count(uint Number) : DhcpAttributeValue(Number);
}

/// <summary>A network connection of the server (<c>DHCP_BIND_ELEMENT</c>).</summary>
public sealed class DhcpBinding
{
    internal static readonly NdrType<DhcpBinding> Ndr = Struct<DhcpBinding>()
        .Field(U32, b => b.Flags, (b, v) => b.Flags = v)
        .Field(Bool32, b => b.IsBound, (b, v) => b.IsBound = v)
        .Field(DhcpNdr.Address, b => b.Address, (b, v) => b.Address = v)
        .Field(DhcpNdr.Address, b => b.Subnet, (b, v) => b.Subnet = v)
        .Field(Text, b => b.Description, (b, v) => b.Description = v)
        .Field(CountedMembers(U8), b => b.InterfaceId, (b, v) => b.InterfaceId = v);

    /// <summary>1 when the binding cannot change.</summary>
    public uint Flags { get; set; }

    /// <summary>Whether the server answers clients there.</summary>
    public bool IsBound { get; set; }

    public IPAddress Address { get; set; } = IPAddress.Any;

    public IPAddress Subnet { get; set; } = IPAddress.Any;

    public string? Description { get; set; }

    public byte[] InterfaceId { get; set; } = [];
}

/// <summary>The settings of the server or of a scope for DHCPv6, with times in seconds.</summary>
public sealed class DhcpServerConfiguration6
{
    internal static readonly NdrType<DhcpServerConfiguration6> Ndr = Struct<DhcpServerConfiguration6>()
        .Field(Bool32, c => c.AllowsUnicast, (c, v) => c.AllowsUnicast = v)
        .Field(Bool32, c => c.AllowsRapidCommit, (c, v) => c.AllowsRapidCommit = v)
        .Field(U32, c => c.PreferredLifetime, (c, v) => c.PreferredLifetime = v)
        .Field(U32, c => c.ValidLifetime, (c, v) => c.ValidLifetime = v)
        .Field(U32, c => c.T1, (c, v) => c.T1 = v)
        .Field(U32, c => c.T2, (c, v) => c.T2 = v)
        .Field(U32, c => c.PreferredLifetimeTemporary, (c, v) => c.PreferredLifetimeTemporary = v)
        .Field(U32, c => c.ValidLifetimeTemporary, (c, v) => c.ValidLifetimeTemporary = v)
        .Field(Bool32, c => c.HasAuditLog, (c, v) => c.HasAuditLog = v);

    public bool AllowsUnicast { get; set; }

    public bool AllowsRapidCommit { get; set; }

    public uint PreferredLifetime { get; set; }

    public uint ValidLifetime { get; set; }

    public uint T1 { get; set; }

    public uint T2 { get; set; }

    public uint PreferredLifetimeTemporary { get; set; }

    public uint ValidLifetimeTemporary { get; set; }

    public bool HasAuditLog { get; set; }
}

/// <summary>How the addresses of an IPv6 scope are used (<c>SCOPE_MIB_INFO_V6</c>).</summary>
public sealed class DhcpScopeStatistics6
{
    internal static readonly NdrType<DhcpScopeStatistics6> Ndr = Struct<DhcpScopeStatistics6>()
        .Field(Address6, s => s.Prefix, (s, v) => s.Prefix = v)
        .Field(U64, s => s.InUse, (s, v) => s.InUse = v)
        .Field(U64, s => s.Free, (s, v) => s.Free = v)
        .Field(U64, s => s.PendingAdvertises, (s, v) => s.PendingAdvertises = v);

    public IPAddress Prefix { get; set; } = IPAddress.IPv6Any;

    public ulong InUse { get; set; }

    public ulong Free { get; set; }

    public ulong PendingAdvertises { get; set; }
}

/// <summary>What the server counted for DHCPv6 since it started (<c>DHCP_MIB_INFO_V6</c>).</summary>
public sealed class DhcpStatistics6
{
    internal static readonly NdrType<DhcpStatistics6> Ndr = Struct<DhcpStatistics6>()
        .Field(U32, s => s.Solicits, (s, v) => s.Solicits = v)
        .Field(U32, s => s.Advertises, (s, v) => s.Advertises = v)
        .Field(U32, s => s.Requests, (s, v) => s.Requests = v)
        .Field(U32, s => s.Renews, (s, v) => s.Renews = v)
        .Field(U32, s => s.Rebinds, (s, v) => s.Rebinds = v)
        .Field(U32, s => s.Replies, (s, v) => s.Replies = v)
        .Field(U32, s => s.Confirms, (s, v) => s.Confirms = v)
        .Field(U32, s => s.Declines, (s, v) => s.Declines = v)
        .Field(U32, s => s.Releases, (s, v) => s.Releases = v)
        .Field(U32, s => s.Informs, (s, v) => s.Informs = v)
        .Field(Time, s => s.Started, (s, v) => s.Started = v)
        .Field(CountedMembers(DhcpScopeStatistics6.Ndr), s => s.Scopes, (s, v) => s.Scopes = v);

    public uint Solicits { get; set; }

    public uint Advertises { get; set; }

    public uint Requests { get; set; }

    public uint Renews { get; set; }

    public uint Rebinds { get; set; }

    public uint Replies { get; set; }

    public uint Confirms { get; set; }

    public uint Declines { get; set; }

    public uint Releases { get; set; }

    public uint Informs { get; set; }

    public DhcpTime Started { get; set; }

    public DhcpScopeStatistics6[] Scopes { get; set; } = [];
}
