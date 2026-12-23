using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>The settings and the state of a zone (<c>DNS_RPC_ZONE_INFO_LONGHORN</c>, MS-DNSP 2.2.5.2.4.3).</summary>
public sealed class DnsZoneInfo
{
    internal static readonly NdrType<DnsZoneInfo> Ndr = Struct<DnsZoneInfo>()
        .Field(U32, z => z.StructureVersion, (z, v) => z.StructureVersion = v)
        .Field(U32, z => z.Reserved, (z, v) => z.Reserved = v)
        .Field(Unique(DnsText.Ndr), z => z.Name, (z, v) => z.Name = v)
        .Field(U32, z => (uint)z.Type, (z, v) => z.Type = (DnsZoneType)v)
        .Field(Bool32, z => z.IsReverse, (z, v) => z.IsReverse = v)
        .Field(U32, z => (uint)z.DynamicUpdate, (z, v) => z.DynamicUpdate = (DnsDynamicUpdate)v)
        .Field(Bool32, z => z.IsPaused, (z, v) => z.IsPaused = v)
        .Field(Bool32, z => z.IsShutdown, (z, v) => z.IsShutdown = v)
        .Field(Bool32, z => z.IsAutoCreated, (z, v) => z.IsAutoCreated = v)
        .Field(Bool32, z => z.IsDsIntegrated, (z, v) => z.IsDsIntegrated = v)
        .Field(Unique(DnsText.Ndr), z => z.DataFile, (z, v) => z.DataFile = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.Masters, (z, v) => z.Masters = v)
        .Field(U32, z => z.SecureSecondaries, (z, v) => z.SecureSecondaries = v)
        .Field(U32, z => z.NotifyLevel, (z, v) => z.NotifyLevel = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.Secondaries, (z, v) => z.Secondaries = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.Notify, (z, v) => z.Notify = v)
        .Field(Bool32, z => z.UsesWins, (z, v) => z.UsesWins = v)
        .Field(Bool32, z => z.UsesNbstat, (z, v) => z.UsesNbstat = v)
        .Field(Bool32, z => z.Aging, (z, v) => z.Aging = v)
        .Field(U32, z => z.NoRefreshInterval, (z, v) => z.NoRefreshInterval = v)
        .Field(U32, z => z.RefreshInterval, (z, v) => z.RefreshInterval = v)
        .Field(U32, z => z.AvailableForScavenging, (z, v) => z.AvailableForScavenging = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.ScavengeServers, (z, v) => z.ScavengeServers = v)
        .Field(U32, z => z.ForwarderTimeout, (z, v) => z.ForwarderTimeout = v)
        .Field(Bool32, z => z.IsForwarderSlave, (z, v) => z.IsForwarderSlave = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.LocalMasters, (z, v) => z.LocalMasters = v)
        .Field(U32, z => (uint)z.PartitionFlags, (z, v) => z.PartitionFlags = (DnsPartitionFlags)v)
        .Field(Unique(DnsText.Ndr), z => z.Partition, (z, v) => z.Partition = v)
        .Field(Unique(WideString), z => z.DistinguishedName, (z, v) => z.DistinguishedName = v)
        .Field(U32, z => z.LastSuccessfulSoaCheck, (z, v) => z.LastSuccessfulSoaCheck = v)
        .Field(U32, z => z.LastSuccessfulTransfer, (z, v) => z.LastSuccessfulTransfer = v)
        .Field(Bool32, z => z.IsQueuedForBackgroundLoad, (z, v) => z.IsQueuedForBackgroundLoad = v)
        .Field(Bool32, z => z.IsBackgroundLoadInProgress, (z, v) => z.IsBackgroundLoadInProgress = v)
        .Field(Bool32, z => z.IsReadOnly, (z, v) => z.IsReadOnly = v)
        .Field(U32, z => z.LastTransferAttempt, (z, v) => z.LastTransferAttempt = v)
        .Field(U32, z => z.LastTransferResult, (z, v) => z.LastTransferResult = v);

    public uint StructureVersion { get; set; } = 2;

    public uint Reserved { get; set; }

    public DnsText? Name { get; set; }

    public DnsZoneType Type { get; set; }

    public bool IsReverse { get; set; }

    public DnsDynamicUpdate DynamicUpdate { get; set; }

    public bool IsPaused { get; set; }

    public bool IsShutdown { get; set; }

    public bool IsAutoCreated { get; set; }

    /// <summary>The zone is in the directory.</summary>
    public bool IsDsIntegrated { get; set; }

    public DnsText? DataFile { get; set; }

    public DnsAddressArray? Masters { get; set; }

    /// <summary>
    /// Who may transfer the zone: 0 anybody, 1 its name servers, 2 the secondaries of the list, 3 nobody.
    /// </summary>
    public uint SecureSecondaries { get; set; }

    /// <summary>Who hears of changes: 0 nobody, 1 all secondaries, 2 the servers of the list.</summary>
    public uint NotifyLevel { get; set; }

    public DnsAddressArray? Secondaries { get; set; }

    public DnsAddressArray? Notify { get; set; }

    public bool UsesWins { get; set; }

    public bool UsesNbstat { get; set; }

    public bool Aging { get; set; }

    /// <summary>In hours.</summary>
    public uint NoRefreshInterval { get; set; }

    /// <summary>In hours.</summary>
    public uint RefreshInterval { get; set; }

    /// <summary>In hours since 1601.</summary>
    public uint AvailableForScavenging { get; set; }

    public DnsAddressArray? ScavengeServers { get; set; }

    /// <summary>In seconds.</summary>
    public uint ForwarderTimeout { get; set; }

    public bool IsForwarderSlave { get; set; }

    public DnsAddressArray? LocalMasters { get; set; }

    public DnsPartitionFlags PartitionFlags { get; set; }

    /// <summary>The DNS name of the directory partition with the zone.</summary>
    public DnsText? Partition { get; set; }

    /// <summary>The name of the zone in the directory.</summary>
    public string? DistinguishedName { get; set; }

    /// <summary>A time stamp, as the other two times: by the specification, in hours since 1601.</summary>
    public uint LastSuccessfulSoaCheck { get; set; }

    public uint LastSuccessfulTransfer { get; set; }

    public bool IsQueuedForBackgroundLoad { get; set; }

    public bool IsBackgroundLoadInProgress { get; set; }

    public bool IsReadOnly { get; set; }

    public uint LastTransferAttempt { get; set; }

    /// <summary>A Win32 error, see <see cref="DnsError"/>.</summary>
    public uint LastTransferResult { get; set; }
}

/// <summary>
/// A zone to create (<c>DNS_RPC_ZONE_CREATE_INFO_LONGHORN</c>, MS-DNSP 2.2.5.2.7.3). <see cref="NewZone"/> fills it
/// in.
/// </summary>
public sealed class DnsZoneCreateInfo
{
    internal static readonly NdrType<DnsZoneCreateInfo> Ndr = Struct<DnsZoneCreateInfo>()
        .Field(U32, z => z.StructureVersion, (z, v) => z.StructureVersion = v)
        .Field(U32, z => z.Reserved, (z, v) => z.Reserved = v)
        .Field(Unique(DnsText.Ndr), z => z.Name, (z, v) => z.Name = v)
        .Field(U32, z => (uint)z.Type, (z, v) => z.Type = (DnsZoneType)v)
        .Field(U32, z => (uint)z.DynamicUpdate, (z, v) => z.DynamicUpdate = (DnsDynamicUpdate)v)
        .Field(Bool32, z => z.Aging, (z, v) => z.Aging = v)
        .Field(U32, z => z.Flags, (z, v) => z.Flags = v)
        .Field(Unique(DnsText.Ndr), z => z.DataFile, (z, v) => z.DataFile = v)
        .Field(Bool32, z => z.IsDsIntegrated, (z, v) => z.IsDsIntegrated = v)
        .Field(Bool32, z => z.LoadExisting, (z, v) => z.LoadExisting = v)
        .Field(Unique(DnsText.Ndr), z => z.Administrator, (z, v) => z.Administrator = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.Masters, (z, v) => z.Masters = v)
        .Field(Unique(DnsAddressArray.Ndr), z => z.Secondaries, (z, v) => z.Secondaries = v)
        .Field(U32, z => z.SecureSecondaries, (z, v) => z.SecureSecondaries = v)
        .Field(U32, z => z.NotifyLevel, (z, v) => z.NotifyLevel = v)
        .Field(U32, z => z.Timeout, (z, v) => z.Timeout = v)
        .Field(Bool32, z => z.RecurseAfterForwarding, (z, v) => z.RecurseAfterForwarding = v)
        .Field(U32, z => (uint)z.PartitionFlags, (z, v) => z.PartitionFlags = (DnsPartitionFlags)v)
        .Field(Unique(DnsText.Ndr), z => z.Partition, (z, v) => z.Partition = v)
        .Field(Fixed(U32, 32), z => z.ReservedValues, (z, v) => z.ReservedValues = v);

    public uint StructureVersion { get; set; } = 2;

    public uint Reserved { get; set; }

    public DnsText? Name { get; set; }

    public DnsZoneType Type { get; set; }

    public DnsDynamicUpdate DynamicUpdate { get; set; }

    public bool Aging { get; set; }

    public uint Flags { get; set; }

    public DnsText? DataFile { get; set; }

    public bool IsDsIntegrated { get; set; }

    public bool LoadExisting { get; set; }

    public DnsText? Administrator { get; set; }

    public DnsAddressArray? Masters { get; set; }

    public DnsAddressArray? Secondaries { get; set; }

    public uint SecureSecondaries { get; set; }

    public uint NotifyLevel { get; set; }

    public uint Timeout { get; set; }

    public bool RecurseAfterForwarding { get; set; }

    public DnsPartitionFlags PartitionFlags { get; set; }

    public DnsText? Partition { get; set; }

    /// <summary>32 values.</summary>
    public uint[] ReservedValues { get; set; } = new uint[32];
}

/// <summary>The settings of the server (<c>DNS_RPC_SERVER_INFO_LONGHORN</c>, MS-DNSP 2.2.4.2.2.3).</summary>
public sealed class DnsServerInfo
{
    internal static readonly NdrType<DnsServerInfo> Ndr = Struct<DnsServerInfo>()
        .Field(U32, s => s.StructureVersion, (s, v) => s.StructureVersion = v)
        .Field(U32, s => s.Reserved, (s, v) => s.Reserved = v)
        .Field(U32, s => s.Version, (s, v) => s.Version = v)
        .Field(U8, s => s.BootMethod, (s, v) => s.BootMethod = v)
        .Field(Bool, s => s.IsAdminConfigured, (s, v) => s.IsAdminConfigured = v)
        .Field(Bool, s => s.AllowUpdate, (s, v) => s.AllowUpdate = v)
        .Field(Bool, s => s.IsDsAvailable, (s, v) => s.IsDsAvailable = v)
        .Field(Unique(DnsText.Ndr), s => s.ServerName, (s, v) => s.ServerName = v)
        .Field(Unique(WideString), s => s.DsContainer, (s, v) => s.DsContainer = v)
        .Field(Unique(DnsAddressArray.Ndr), s => s.ServerAddresses, (s, v) => s.ServerAddresses = v)
        .Field(Unique(DnsAddressArray.Ndr), s => s.ListenAddresses, (s, v) => s.ListenAddresses = v)
        .Field(Unique(DnsAddressArray.Ndr), s => s.Forwarders, (s, v) => s.Forwarders = v)
        .Field(Unique(DnsAddressArray.Ndr), s => s.LogFilter, (s, v) => s.LogFilter = v)
        .Field(Unique(WideString), s => s.LogFilePath, (s, v) => s.LogFilePath = v)
        .Field(Unique(DnsText.Ndr), s => s.DomainName, (s, v) => s.DomainName = v)
        .Field(Unique(DnsText.Ndr), s => s.ForestName, (s, v) => s.ForestName = v)
        .Field(Unique(DnsText.Ndr), s => s.DomainPartition, (s, v) => s.DomainPartition = v)
        .Field(Unique(DnsText.Ndr), s => s.ForestPartition, (s, v) => s.ForestPartition = v)
        .Field(Fixed(Unique(DnsText.Ndr), 6), s => s.Extensions, (s, v) => s.Extensions = v)
        .Field(U32, s => s.LogLevel, (s, v) => s.LogLevel = v)
        .Field(U32, s => s.DebugLevel, (s, v) => s.DebugLevel = v)
        .Field(U32, s => s.ForwardTimeout, (s, v) => s.ForwardTimeout = v)
        .Field(U32, s => s.RpcProtocol, (s, v) => s.RpcProtocol = v)
        .Field(U32, s => s.NameCheckFlag, (s, v) => s.NameCheckFlag = v)
        .Field(U32, s => s.AddressAnswerLimit, (s, v) => s.AddressAnswerLimit = v)
        .Field(U32, s => s.RecursionRetry, (s, v) => s.RecursionRetry = v)
        .Field(U32, s => s.RecursionTimeout, (s, v) => s.RecursionTimeout = v)
        .Field(U32, s => s.MaxCacheTtl, (s, v) => s.MaxCacheTtl = v)
        .Field(U32, s => s.DsPollingInterval, (s, v) => s.DsPollingInterval = v)
        .Field(U32, s => s.LocalNetPriorityNetMask, (s, v) => s.LocalNetPriorityNetMask = v)
        .Field(U32, s => s.ScavengingInterval, (s, v) => s.ScavengingInterval = v)
        .Field(U32, s => s.DefaultRefreshInterval, (s, v) => s.DefaultRefreshInterval = v)
        .Field(U32, s => s.DefaultNoRefreshInterval, (s, v) => s.DefaultNoRefreshInterval = v)
        .Field(U32, s => s.LastScavengeTime, (s, v) => s.LastScavengeTime = v)
        .Field(U32, s => s.EventLogLevel, (s, v) => s.EventLogLevel = v)
        .Field(U32, s => s.LogFileMaxSize, (s, v) => s.LogFileMaxSize = v)
        .Field(U32, s => s.DsForestVersion, (s, v) => s.DsForestVersion = v)
        .Field(U32, s => s.DsDomainVersion, (s, v) => s.DsDomainVersion = v)
        .Field(U32, s => s.DsDsaVersion, (s, v) => s.DsDsaVersion = v)
        .Field(Bool, s => s.IsReadOnlyDomainController, (s, v) => s.IsReadOnlyDomainController = v)
        .Field(Fixed(U32, 3), s => s.ReservedValues, (s, v) => s.ReservedValues = v)
        .Field(Bool, s => s.AutoReverseZones, (s, v) => s.AutoReverseZones = v)
        .Field(Bool, s => s.AutoCacheUpdate, (s, v) => s.AutoCacheUpdate = v)
        .Field(Bool, s => s.RecurseAfterForwarding, (s, v) => s.RecurseAfterForwarding = v)
        .Field(Bool, s => s.ForwardDelegations, (s, v) => s.ForwardDelegations = v)
        .Field(Bool, s => s.NoRecursion, (s, v) => s.NoRecursion = v)
        .Field(Bool, s => s.SecureResponses, (s, v) => s.SecureResponses = v)
        .Field(Bool, s => s.RoundRobin, (s, v) => s.RoundRobin = v)
        .Field(Bool, s => s.LocalNetPriority, (s, v) => s.LocalNetPriority = v)
        .Field(Bool, s => s.BindSecondaries, (s, v) => s.BindSecondaries = v)
        .Field(Bool, s => s.WriteAuthorityNs, (s, v) => s.WriteAuthorityNs = v)
        .Field(Bool, s => s.StrictFileParsing, (s, v) => s.StrictFileParsing = v)
        .Field(Bool, s => s.LooseWildcarding, (s, v) => s.LooseWildcarding = v)
        .Field(Bool, s => s.DefaultAgingState, (s, v) => s.DefaultAgingState = v)
        .Field(FixedBytes(15), s => s.ReservedFlags, (s, v) => s.ReservedFlags = v);

    public uint StructureVersion { get; set; } = 2;

    public uint Reserved { get; set; }

    /// <summary>The version of Windows: major, minor, then the build in the high 16 bits.</summary>
    public uint Version { get; set; }

    public byte BootMethod { get; set; }

    public bool IsAdminConfigured { get; set; }

    public bool AllowUpdate { get; set; }

    public bool IsDsAvailable { get; set; }

    public DnsText? ServerName { get; set; }

    public string? DsContainer { get; set; }

    public DnsAddressArray? ServerAddresses { get; set; }

    public DnsAddressArray? ListenAddresses { get; set; }

    public DnsAddressArray? Forwarders { get; set; }

    public DnsAddressArray? LogFilter { get; set; }

    public string? LogFilePath { get; set; }

    public DnsText? DomainName { get; set; }

    public DnsText? ForestName { get; set; }

    public DnsText? DomainPartition { get; set; }

    public DnsText? ForestPartition { get; set; }

    /// <summary>6 values, reserved.</summary>
    public DnsText?[] Extensions { get; set; } = new DnsText?[6];

    public uint LogLevel { get; set; }

    public uint DebugLevel { get; set; }

    public uint ForwardTimeout { get; set; }

    public uint RpcProtocol { get; set; }

    public uint NameCheckFlag { get; set; }

    public uint AddressAnswerLimit { get; set; }

    public uint RecursionRetry { get; set; }

    public uint RecursionTimeout { get; set; }

    public uint MaxCacheTtl { get; set; }

    public uint DsPollingInterval { get; set; }

    public uint LocalNetPriorityNetMask { get; set; }

    public uint ScavengingInterval { get; set; }

    public uint DefaultRefreshInterval { get; set; }

    public uint DefaultNoRefreshInterval { get; set; }

    public uint LastScavengeTime { get; set; }

    public uint EventLogLevel { get; set; }

    public uint LogFileMaxSize { get; set; }

    public uint DsForestVersion { get; set; }

    public uint DsDomainVersion { get; set; }

    public uint DsDsaVersion { get; set; }

    public bool IsReadOnlyDomainController { get; set; }

    /// <summary>3 values.</summary>
    public uint[] ReservedValues { get; set; } = new uint[3];

    public bool AutoReverseZones { get; set; }

    public bool AutoCacheUpdate { get; set; }

    public bool RecurseAfterForwarding { get; set; }

    public bool ForwardDelegations { get; set; }

    public bool NoRecursion { get; set; }

    public bool SecureResponses { get; set; }

    public bool RoundRobin { get; set; }

    public bool LocalNetPriority { get; set; }

    public bool BindSecondaries { get; set; }

    public bool WriteAuthorityNs { get; set; }

    public bool StrictFileParsing { get; set; }

    public bool LooseWildcarding { get; set; }

    public bool DefaultAgingState { get; set; }

    /// <summary>15 values.</summary>
    public byte[] ReservedFlags { get; set; } = new byte[15];
}
