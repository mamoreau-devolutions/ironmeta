using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DfsNamespaces;

/// <summary>
/// The operations of <c>netdfs</c> (MS-DFSNM 3.1.4), on the named pipe <see cref="Pipe"/>. The statuses are
/// Win32 errors (<see cref="DfsStatus"/>).
/// </summary>
public static class DfsNamespaceManagement
{
    public const string Pipe = "netdfs";

    /// <summary><c>Flags</c> of <see cref="Move"/>: take the place of a folder that has the new path.</summary>
    public const uint MoveReplace = 1;

    /// <summary>
    /// <c>Flags</c> of <see cref="RemoveRootTarget"/> and <see cref="RemoveDomainRoot"/>: only from the directory, when the
    /// server of the target is gone.
    /// </summary>
    public const uint RemoveForced = 0x8000_0000;

    public static readonly SyntaxId Interface = new("4fc742e0-4a10-11cf-8273-00aa004ae673", 3, 0);

    /// <summary><c>NetrDfsManagerGetVersion</c>, which returns the version and no status.</summary>
    public static readonly RpcOperation<ValueTuple, uint> GetVersion =
        new(Interface, 0, "NetrDfsManagerGetVersion", Parameters(), Parameters(U32));

    /// <summary><c>NetrDfsGetInfo</c>. Servers ignore the names of the server and the share.</summary>
    public static readonly RpcOperation<
        (string Path, string? ServerName, string? ShareName, uint Level),
        (LeveledInfo<DfsEntry> Info, uint Status)> GetInfo =
        new(
            Interface,
            4,
            "NetrDfsGetInfo",
            Parameters(WideString, Unique(WideString), Unique(WideString), U32),
            Parameters(new LeveledInfoType<DfsEntry>([.. DfsEntry.Levels, .. DfsEntry.ValueLevels]), U32));

    /// <summary>
    /// <c>NetrDfsEnumEx</c>, for the levels of <see cref="DfsDetail"/>. The server divides the preferred length by the
    /// size of a structure to get the number of entries.
    /// </summary>
    public static readonly RpcOperation<
        (string Path, uint Level, uint PreferredLength, LeveledInfo<EntryContainer<DfsEntry>>? Info, uint? ResumeHandle),
        (LeveledInfo<EntryContainer<DfsEntry>>? Info, uint? ResumeHandle, uint Status)> EnumEntries =
        new(
            Interface,
            21,
            "NetrDfsEnumEx",
            Parameters(WideString, U32, U32, Unique(Enumeration(DfsEntry.Levels)), UniqueValue(U32)),
            Parameters(Unique(Enumeration(DfsEntry.Levels)), UniqueValue(U32), U32));

    /// <summary>
    /// <c>NetrDfsEnumEx</c> too: for level 200, the namespaces of a domain, and 300, those that a server hosts.
    /// </summary>
    public static readonly RpcOperation<
        (string Name, uint Level, uint PreferredLength, LeveledInfo<EntryContainer<DfsRoot>>? Info, uint? ResumeHandle),
        (LeveledInfo<EntryContainer<DfsRoot>>? Info, uint? ResumeHandle, uint Status)> EnumRoots =
        new(
            Interface,
            21,
            "NetrDfsEnumEx",
            Parameters(WideString, U32, U32, Unique(Roots), UniqueValue(U32)),
            Parameters(Unique(Roots), UniqueValue(U32), U32));

    /// <summary>
    /// <c>NetrDfsGetSupportedNamespaceVersion</c>. The origin is 1 for the server and 2 for the domain; 0, for what both
    /// have, is refused by Windows Server.
    /// </summary>
    public static readonly RpcOperation<
        (ushort Origin, string? Name), (DfsSupportedVersions Versions, uint Status)> GetSupportedVersions =
        new(
            Interface,
            25,
            "NetrDfsGetSupportedNamespaceVersion",
            Parameters(Enum16, Unique(WideString)),
            Parameters(DfsSupportedVersions.Ndr, U32));

    /// <summary>
    /// <c>NetrDfsAdd</c>: adds a folder, or a target to a folder. The flags are <see cref="DfsAddOptions"/>.
    /// </summary>
    public static readonly RpcOperation<
        (string Path, string ServerName, string? ShareName, string? Comment, uint Flags), uint> Add =
        new(
            Interface,
            1,
            "NetrDfsAdd",
            Parameters(WideString, WideString, Unique(WideString), Unique(WideString), U32),
            Parameters(U32));

    /// <summary>
    /// <c>NetrDfsRemove</c>: removes a target from a folder, or the folder without the names of the server and the share.
    /// </summary>
    public static readonly RpcOperation<(string Path, string? ServerName, string? ShareName), uint> Remove =
        new(
            Interface,
            2,
            "NetrDfsRemove",
            Parameters(WideString, Unique(WideString), Unique(WideString)),
            Parameters(U32));

    /// <summary>
    /// <c>NetrDfsSetInfo</c>: changes a target, or the root or the folder without the names of the server and the share.
    /// </summary>
    public static readonly RpcOperation<
        (string Path, string? ServerName, string? ShareName, uint Level, LeveledInfo<DfsSettings> Info), uint> SetInfo =
        new(
            Interface,
            3,
            "NetrDfsSetInfo",
            Parameters(
                WideString,
                Unique(WideString),
                Unique(WideString),
                U32,
                new LeveledInfoType<DfsSettings>(DfsSettings.Levels)),
            Parameters(U32));

    /// <summary>
    /// <c>NetrDfsMove</c>: gives a folder, or all those below a path, another path in the namespace. The flags are 0 or
    /// <see cref="MoveReplace"/>.
    /// </summary>
    public static readonly RpcOperation<(string Path, string NewPath, uint Flags), uint> Move =
        new(Interface, 6, "NetrDfsMove", Parameters(WideString, WideString, U32), Parameters(U32));

    /// <summary>
    /// <c>NetrDfsAddFtRoot</c>: adds a target to the root of a domain-based namespace in Windows 2000 mode, or creates the
    /// namespace. The domain controller is the one with the role of primary domain controller, the distinguished name that
    /// of the object of the namespace, and the flags are 0. Give a list without targets.
    /// </summary>
    public static readonly RpcOperation<
        (string ServerName, string DomainController, string RootShare, string Name,
            (string Comment, string DistinguishedName) Texts, bool IsNew, uint Flags, DfsRootList? RootList),
        (DfsRootList? RootList, uint Status)> AddDomainRoot =
        new(
            Interface,
            10,
            "NetrDfsAddFtRoot",
            Parameters(
                WideString,
                WideString,
                WideString,
                WideString,
                new StringPair(),
                Bool,
                U32,
                Unique(DfsRootList.Ndr)),
            Parameters(Unique(DfsRootList.Ndr), U32));

    /// <summary>
    /// <c>NetrDfsRemoveFtRoot</c>: removes a target from the root of a domain-based namespace in Windows 2000 mode. The
    /// flags are 0 or <see cref="RemoveForced"/>. Give a list without targets.
    /// </summary>
    public static readonly RpcOperation<
        (string ServerName, string DomainController, string RootShare, string Name, uint Flags, DfsRootList? RootList),
        (DfsRootList? RootList, uint Status)> RemoveDomainRoot =
        new(
            Interface,
            11,
            "NetrDfsRemoveFtRoot",
            Parameters(WideString, WideString, WideString, WideString, U32, Unique(DfsRootList.Ndr)),
            Parameters(Unique(DfsRootList.Ndr), U32));

    /// <summary><c>NetrDfsAddStdRoot</c>: creates a stand-alone namespace. The flags are 0.</summary>
    public static readonly RpcOperation<
        (string ServerName, string RootShare, string Comment, uint Flags), uint> AddStandaloneRoot =
        new(
            Interface,
            12,
            "NetrDfsAddStdRoot",
            Parameters(WideString, WideString, WideString, U32),
            Parameters(U32));

    /// <summary><c>NetrDfsRemoveStdRoot</c>: removes a stand-alone namespace. The flags are 0.</summary>
    public static readonly RpcOperation<
        (string ServerName, string RootShare, uint Flags), uint> RemoveStandaloneRoot =
        new(Interface, 13, "NetrDfsRemoveStdRoot", Parameters(WideString, WideString, U32), Parameters(U32));

    /// <summary>
    /// <c>NetrDfsAddRootTarget</c>: creates a namespace, or adds a target to the root of one. The version is 0 with an
    /// existing namespace, and the flags are 0.
    /// </summary>
    public static readonly RpcOperation<
        (string? Path, string? Target, uint MajorVersion, string? Comment, bool IsNew, uint Flags), uint> AddRootTarget =
        new(
            Interface,
            23,
            "NetrDfsAddRootTarget",
            Parameters(Unique(WideString), Unique(WideString), U32, Unique(WideString), Bool, U32),
            Parameters(U32));

    /// <summary>
    /// <c>NetrDfsRemoveRootTarget</c>: removes a target from the root of a domain-based namespace, or a stand-alone
    /// namespace, without a target. The flags are 0 or <see cref="RemoveForced"/>.
    /// </summary>
    public static readonly RpcOperation<(string? Path, string? Target, uint Flags), uint> RemoveRootTarget =
        new(
            Interface,
            24,
            "NetrDfsRemoveRootTarget",
            Parameters(Unique(WideString), Unique(WideString), U32),
            Parameters(U32));

    /// <summary>
    /// The operations that read, for the rules of a proxy: also <c>NetrDfsEnum</c> and <c>NetrDfsGetDcAddress</c>, which
    /// are not here.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            0, // NetrDfsManagerGetVersion
            4, // NetrDfsGetInfo
            5, // NetrDfsEnum
            16, // NetrDfsGetDcAddress
            21, // NetrDfsEnumEx
            25, // NetrDfsGetSupportedNamespaceVersion
        ],
        [
            1, // NetrDfsAdd
            2, // NetrDfsRemove
            3, // NetrDfsSetInfo
            6, // NetrDfsMove
            10, // NetrDfsAddFtRoot
            11, // NetrDfsRemoveFtRoot
            12, // NetrDfsAddStdRoot
            13, // NetrDfsRemoveStdRoot
            14, // NetrDfsManagerInitialize
            15, // NetrDfsAddStdRootForced
            17, // NetrDfsSetDcAddress
            18, // NetrDfsFlushFtTable
            19, // NetrDfsAdd2
            20, // NetrDfsRemove2
            22, // NetrDfsSetInfo2
            23, // NetrDfsAddRootTarget
            24, // NetrDfsRemoveRootTarget
        ]);

    private static NdrType<LeveledInfo<EntryContainer<DfsRoot>>> Roots =>
        Enumeration<DfsRoot>([(200, DfsRoot.Level200), (300, DfsRoot.Level300)]);

    /// <summary>
    /// <c>DFS_INFO_ENUM_STRUCT</c>: a level, then the union of the containers that it selects, whose count must be the
    /// number of entries.
    /// </summary>
    private static NdrType<LeveledInfo<EntryContainer<T>>> Enumeration<T>((uint Level, NdrType<T> Entry)[] levels) =>
        Struct<LeveledInfo<EntryContainer<T>>>()
            .Field(U32, i => i.Level, (i, v) => i.Level = v)
            .Field(
                new LeveledInfoType<EntryContainer<T>>([.. levels.Select(l => (l.Level, Container(l.Entry)))]),
                i => i,
                SetValue);

    private static NdrType<EntryContainer<T>> Container<T>(NdrType<T> entry) => Struct<EntryContainer<T>>()
        .Field(DhcpNdr.CountedMembers(entry), c => c.Entries ?? [], (c, v) => c.Entries = v);

    private static void SetValue<T>(LeveledInfo<EntryContainer<T>> info, LeveledInfo<EntryContainer<T>> union)
    {
        if (union.Level != info.Level)
        {
            throw new WireFormatException($"level {info.Level} with the union of level {union.Level}");
        }

        info.Value = union.Value;
    }
}
