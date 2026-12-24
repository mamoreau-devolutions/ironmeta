using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DfsNamespaces;

/// <summary>The Win32 errors that the operations return most.</summary>
public static class DfsStatus
{
    public const uint Success = 0;

    /// <summary>The folder or the root has no such target.</summary>
    public const uint FileNotFound = 2;
    public const uint AccessDenied = 5;
    public const uint NotSupported = 50;

    /// <summary>The folder, or its target, is already there, or folders are below its path.</summary>
    public const uint FileExists = 80;
    public const uint InvalidParameter = 87;

    /// <summary>What Windows 2000 answers to a level that it does not have.</summary>
    public const uint InvalidLevel = 124;

    /// <summary>The namespace is already there.</summary>
    public const uint AlreadyExists = 183;
    public const uint NoMoreItems = 259;
    public const uint NotFound = 1168;

    /// <summary>The server looked for the share of the target, and there is none.</summary>
    public const uint ShareNotFound = 2310;
}

/// <summary>
/// How much to read of each root or folder: the level of the call. More takes a server that has the level, and the
/// server more time.
/// </summary>
public enum DfsDetail : uint
{
    /// <summary>The path.</summary>
    Path = 1,

    /// <summary>Also the comment, the state and the number of targets.</summary>
    Summary = 2,

    /// <summary>Also the targets, without their priority.</summary>
    Targets = 3,

    /// <summary>Also the time to live and the GUID.</summary>
    Identity = 4,

    /// <summary>All but the targets and the security descriptor.</summary>
    Settings = 5,

    /// <summary>All but the security descriptor.</summary>
    Full = 6,

    /// <summary>All but the targets. Not for a domain-based namespace in Windows 2000 mode.</summary>
    SettingsWithSecurity = 8,

    /// <summary>All. Not for a domain-based namespace in Windows 2000 mode.</summary>
    FullWithSecurity = 9,
}

/// <summary>The state of a root or a folder (MS-DFSNM 2.2.2.13).</summary>
public enum DfsState : uint
{
    /// <summary>The state from the start: clients get its targets.</summary>
    Ok = 1,

    /// <summary>Clients get none of its targets.</summary>
    Offline = 3,
    Online = 4,
}

/// <summary>Where the configuration of a namespace is.</summary>
public enum DfsNamespaceKind : uint
{
    /// <summary>The server does not say.</summary>
    Unknown = 0,

    /// <summary>On its server.</summary>
    Standalone = 0x100,

    /// <summary>In the directory.</summary>
    DomainBased = 0x200,
}

/// <summary><c>PropertyFlags</c>.</summary>
[Flags]
public enum DfsProperties : uint
{
    None = 0,

    /// <summary>Clients get only targets of their own site.</summary>
    InsiteReferrals = 0x01,

    /// <summary>
    /// Servers read the namespace from any domain controller. Only for the root of a domain-based namespace.
    /// </summary>
    RootScalability = 0x02,

    /// <summary>Targets are ordered by the cost of their site. Only for a root.</summary>
    SiteCosting = 0x04,

    /// <summary>Clients go back to a better target when it returns.</summary>
    TargetFailback = 0x08,
    ClusterEnabled = 0x10,
    AccessBasedEnumeration = 0x20,
}

/// <summary>The state of a target.</summary>
[Flags]
public enum DfsTargetState : uint
{
    None = 0,
    Offline = 1,

    /// <summary>Clients get this target.</summary>
    Online = 2,
}

/// <summary>
/// The class of a target. Clients get <see cref="GlobalHigh"/> first, then <see cref="SiteCostHigh"/>,
/// <see cref="SiteCostNormal"/>, <see cref="SiteCostLow"/> and <see cref="GlobalLow"/>: not the order of the numbers.
/// </summary>
public enum DfsPriorityClass : uint
{
    /// <summary>The one that a target has from the start.</summary>
    SiteCostNormal = 0,
    GlobalHigh = 1,
    SiteCostHigh = 2,
    SiteCostLow = 3,
    GlobalLow = 4,
}

/// <summary>The place of a target among the others.</summary>
/// <param name="Class">The class.</param>
/// <param name="Rank">The place in the class: from 0, the first, to 31.</param>
public readonly record struct DfsTargetPriority(DfsPriorityClass Class, ushort Rank);

/// <summary>A shared folder behind a root or a folder of a namespace.</summary>
public sealed record DfsTarget
{
    /// <summary><c>DFS_STORAGE_INFO</c>.</summary>
    internal static readonly NdrType<DfsTarget> Info = Named();

    /// <summary><c>DFS_STORAGE_INFO_1</c>. The priority is a structure in it, which is aligned as its first field.</summary>
    internal static readonly NdrType<DfsTarget> Info1 = Named()
        .Field(U32, t => (uint)(t.Priority?.Class ?? 0), (t, v) => t.Priority = new((DfsPriorityClass)v, t.Priority?.Rank ?? 0))
        .Field(U16, t => t.Priority?.Rank ?? 0, (t, v) => t.Priority = new(t.Priority?.Class ?? 0, v))
        .Field(U16, _ => (ushort)0, (_, _) => { });

    public string Server { get; set; } = "";

    /// <summary>The share, and the path in it if there is one.</summary>
    public string Share { get; set; } = "";

    public DfsTargetState State { get; set; }

    /// <summary>With <see cref="DfsDetail.Full"/> and <see cref="DfsDetail.FullWithSecurity"/> only.</summary>
    public DfsTargetPriority? Priority { get; set; }

    private static NdrStruct<DfsTarget> Named() => Struct<DfsTarget>()
        .Field(U32, t => (uint)t.State, (t, v) => t.State = (DfsTargetState)v)
        .Field(Unique(WideString), t => t.Server, (t, v) => t.Server = v ?? "")
        .Field(Unique(WideString), t => t.Share, (t, v) => t.Share = v ?? "");
}

/// <summary>
/// The root of a namespace, or one of its folders (links), from <c>DFS_INFO_1</c> to <c>DFS_INFO_9</c> and the levels
/// that have one of its values. What the level does not have is null.
/// </summary>
public sealed record DfsEntry
{
    private const uint StateMask = 0x0F;
    private const uint KindMask = 0x300;

    internal static readonly (uint Level, NdrType<DfsEntry> Type)[] Levels =
    [
        (1, Named()),
        (2, Summary().Field(U32, e => e.TargetCount ?? 0, (e, v) => e.TargetCount = v)),
        (3, WithTargets(Summary(), DfsTarget.Info)),
        (4, WithTargets(Identity(), DfsTarget.Info)),
        (5, Settings().Field(U32, e => e.TargetCount ?? 0, (e, v) => e.TargetCount = v)),
        (6, WithTargets(Settings(), DfsTarget.Info1)),
        (8, WithSecurity(Settings()).Field(U32, e => e.TargetCount ?? 0, (e, v) => e.TargetCount = v)),
        (9, WithTargets(WithSecurity(Settings()), DfsTarget.Info1)),
    ];

    /// <summary><c>DFS_INFO_7</c>, <c>DFS_INFO_50</c>, <c>DFS_INFO_100</c> and <c>DFS_INFO_150</c>.</summary>
    internal static readonly (uint Level, NdrType<DfsEntry> Type)[] ValueLevels =
    [
        (7, Struct<DfsEntry>().Field(Uuid, e => e.Generation ?? default, (e, v) => e.Generation = v)),
        (50, Struct<DfsEntry>()
            .Field(
                U32,
                e => (uint)(e.NamespaceVersion?.Major ?? 0),
                (e, v) => e.NamespaceVersion = VersionOf(v, (uint)(e.NamespaceVersion?.Minor ?? 0)))
            .Field(
                U32,
                e => (uint)(e.NamespaceVersion?.Minor ?? 0),
                (e, v) => e.NamespaceVersion = VersionOf((uint)(e.NamespaceVersion?.Major ?? 0), v))
            .Field(U64, _ => 0ul, (_, _) => { })),
        (100, Struct<DfsEntry>().Field(Unique(WideString), e => e.Comment, (e, v) => e.Comment = v ?? "")),
        (150, WithSecurity(Struct<DfsEntry>())),
    ];

    /// <summary><c>\\server or domain\namespace</c>, and for a folder its path in the namespace.</summary>
    public string Path { get; set; } = "";

    public string? Comment { get; set; }

    public DfsState? State { get; set; }

    /// <summary>Which kind of namespace it is in.</summary>
    public DfsNamespaceKind? Kind { get; set; }

    /// <summary>How long clients keep the targets that they got.</summary>
    public TimeSpan? TimeToLive { get; set; }

    public Guid? Guid { get; set; }

    public DfsProperties? Properties { get; set; }

    /// <summary>The size of the whole namespace in bytes, for a root; 0 for a folder.</summary>
    public uint? MetadataSize { get; set; }

    /// <summary>Self-relative (MS-DTYP 2.4.6). Null too when the folder has none of its own.</summary>
    public byte[]? SecurityDescriptor { get; set; }

    public uint? TargetCount { get; set; }

    public IReadOnlyList<DfsTarget>? Targets { get; set; }

    /// <summary>Level 7 only: see <see cref="DfsNamespaceClient.GetGenerationAsync"/>.</summary>
    public Guid? Generation { get; set; }

    /// <summary>Level 50 only: see <see cref="DfsNamespaceClient.GetNamespaceVersionAsync"/>.</summary>
    public Version? NamespaceVersion { get; set; }

    internal static Version VersionOf(uint major, uint minor) => major <= int.MaxValue && minor <= int.MaxValue
        ? new Version((int)major, (int)minor)
        : throw new WireFormatException($"{major}.{minor} is no version of a namespace");

    private static NdrStruct<DfsEntry> Named() =>
        Struct<DfsEntry>().Field(Unique(WideString), e => e.Path, (e, v) => e.Path = v ?? "");

    private static NdrStruct<DfsEntry> Summary() => Named()
        .Field(Unique(WideString), e => e.Comment, (e, v) => e.Comment = v ?? "")
        .Field(U32, e => (uint)(e.State ?? 0) | (uint)(e.Kind ?? 0), SetState);

    private static NdrStruct<DfsEntry> Identity() => Summary()
        .Field(
            U32,
            e => (uint)(e.TimeToLive ?? default).TotalSeconds,
            (e, v) => e.TimeToLive = TimeSpan.FromSeconds(v))
        .Field(Uuid, e => e.Guid ?? default, (e, v) => e.Guid = v);

    private static NdrStruct<DfsEntry> Settings() => Identity()
        .Field(U32, e => (uint)(e.Properties ?? 0), (e, v) => e.Properties = (DfsProperties)v)
        .Field(U32, e => e.MetadataSize ?? 0, (e, v) => e.MetadataSize = v);

    private static NdrStruct<DfsEntry> WithSecurity(NdrStruct<DfsEntry> fields) => fields.Field(
        DhcpNdr.CountedMembers(U8),
        e => e.SecurityDescriptor ?? [],
        (e, v) => e.SecurityDescriptor = v is { Length: > 0 } ? v : null);

    private static NdrStruct<DfsEntry> WithTargets(NdrStruct<DfsEntry> fields, NdrType<DfsTarget> target) => fields.Field(
        DhcpNdr.CountedMembers(target),
        e => [.. e.Targets ?? []],
        SetTargets);

    private static void SetState(DfsEntry entry, uint value)
    {
        entry.State = (DfsState)(value & StateMask);
        entry.Kind = (value & KindMask) == KindMask ? DfsNamespaceKind.Unknown : (DfsNamespaceKind)(value & KindMask);
    }

    private static void SetTargets(DfsEntry entry, DfsTarget[] targets)
    {
        entry.Targets = targets;
        entry.TargetCount = (uint)(targets?.Length ?? 0);
    }
}

/// <summary>A namespace, from <c>DFS_INFO_300</c>, or from <c>DFS_INFO_200</c>, which only has its name.</summary>
public sealed record DfsRoot
{
    internal static readonly NdrType<DfsRoot> Level200 = Struct<DfsRoot>()
        .Field(Unique(WideString), r => r.Path, (r, v) => r.Path = v ?? "");

    internal static readonly NdrType<DfsRoot> Level300 = Struct<DfsRoot>()
        .Field(U32, r => (uint)r.Kind, (r, v) => r.Kind = (DfsNamespaceKind)v)
        .Field(Unique(WideString), r => r.Path, (r, v) => r.Path = v ?? "");

    /// <summary><c>\\server or domain\namespace</c>; only its last part for the namespaces of a domain.</summary>
    public string Path { get; set; } = "";

    public DfsNamespaceKind Kind { get; set; } = DfsNamespaceKind.DomainBased;
}

/// <summary>
/// <c>DFS_SUPPORTED_NAMESPACE_VERSION_INFO</c>: the highest versions of namespaces. 0.0 for one that is not known.
/// </summary>
public sealed record DfsSupportedVersions
{
    /// <summary>The capability of access-based enumeration.</summary>
    public const ulong AccessBasedEnumeration = 1;

    internal static readonly NdrType<DfsSupportedVersions> Ndr = Struct<DfsSupportedVersions>()
        .Field(
            U32,
            i => (uint)i.DomainBased.Major,
            (i, v) => i.DomainBased = DfsEntry.VersionOf(v, (uint)i.DomainBased.Minor))
        .Field(
            U32,
            i => (uint)i.DomainBased.Minor,
            (i, v) => i.DomainBased = DfsEntry.VersionOf((uint)i.DomainBased.Major, v))
        .Field(U64, i => i.DomainBasedCapabilities, (i, v) => i.DomainBasedCapabilities = v)
        .Field(
            U32,
            i => (uint)i.Standalone.Major,
            (i, v) => i.Standalone = DfsEntry.VersionOf(v, (uint)i.Standalone.Minor))
        .Field(
            U32,
            i => (uint)i.Standalone.Minor,
            (i, v) => i.Standalone = DfsEntry.VersionOf((uint)i.Standalone.Major, v))
        .Field(U64, i => i.StandaloneCapabilities, (i, v) => i.StandaloneCapabilities = v);

    /// <summary>2.0 for Windows Server 2008 mode.</summary>
    public Version DomainBased { get; set; } = new(0, 0);

    public ulong DomainBasedCapabilities { get; set; }

    public Version Standalone { get; set; } = new(0, 0);

    public ulong StandaloneCapabilities { get; set; }
}
