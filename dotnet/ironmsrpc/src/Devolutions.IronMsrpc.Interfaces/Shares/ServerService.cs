using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Shares;

/// <summary>
/// The operations of <c>srvsvc</c>, the server service (MS-SRVS 3.1.4), on the named pipe <see cref="Pipe"/>. Servers
/// ignore the server name. The statuses are Win32 errors (<see cref="ServerStatus"/>).
/// </summary>
public static class ServerService
{
    public const string Pipe = "srvsvc";

    public static readonly SyntaxId Interface = new("4b324fc8-1670-01d3-1278-5a47bf6ee188", 3, 0);

    /// <summary>
    /// <c>NetrConnectionEnum</c>, for level 1. The qualifier is a share, or a client as <c>\\name</c>.
    /// </summary>
    public static readonly RpcOperation<
        (string? ServerName, string? Qualifier, LeveledInfo<EntryContainer<ShareConnection>> Info,
            uint PreferredLength, uint? ResumeHandle),
        (LeveledInfo<EntryContainer<ShareConnection>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)>
        ConnectionEnum =
        new(
            Interface,
            8,
            "NetrConnectionEnum",
            Parameters(Unique(WideString), Unique(WideString), Connections, U32, UniqueValue(U32)),
            Parameters(Connections, U32, UniqueValue(U32), U32));

    /// <summary><c>NetrFileEnum</c>, for level 3.</summary>
    public static readonly RpcOperation<
        (string? ServerName, string? BasePath, string? UserName, LeveledInfo<EntryContainer<OpenFile>> Info,
            uint PreferredLength, uint? ResumeHandle),
        (LeveledInfo<EntryContainer<OpenFile>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)> FileEnum =
        new(
            Interface,
            9,
            "NetrFileEnum",
            Parameters(
                Unique(WideString), Unique(WideString), Unique(WideString), Files, U32, UniqueValue(U32)),
            Parameters(Files, U32, UniqueValue(U32), U32));

    public static readonly RpcOperation<(string? ServerName, uint FileId), uint> FileClose =
        new(Interface, 11, "NetrFileClose", Parameters(Unique(WideString), U32), Parameters(U32));

    /// <summary><c>NetrSessionEnum</c>, for levels 10 and 502.</summary>
    public static readonly RpcOperation<
        (string? ServerName, string? ClientName, string? UserName,
            LeveledInfo<EntryContainer<SessionInformation>> Info, uint PreferredLength, uint? ResumeHandle),
        (LeveledInfo<EntryContainer<SessionInformation>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)>
        SessionEnum =
        new(
            Interface,
            12,
            "NetrSessionEnum",
            Parameters(
                Unique(WideString), Unique(WideString), Unique(WideString), Sessions, U32, UniqueValue(U32)),
            Parameters(Sessions, U32, UniqueValue(U32), U32));

    public static readonly RpcOperation<
        (string? ServerName, string? ClientName, string? UserName), uint> SessionDel =
        new(
            Interface,
            13,
            "NetrSessionDel",
            Parameters(Unique(WideString), Unique(WideString), Unique(WideString)),
            Parameters(U32));

    /// <summary>
    /// <c>NetrShareAdd</c>, for levels 2 and 502. After <see cref="ServerStatus.InvalidParameter"/>,
    /// <c>ParameterError</c> is the index of the member at fault (MS-SRVS 2.2.2.11).
    /// </summary>
    public static readonly RpcOperation<
        (string? ServerName, uint Level, LeveledInfo<ShareInformation> Info, uint? ParameterError),
        (uint? ParameterError, uint Status)> ShareAdd =
        new(
            Interface,
            14,
            "NetrShareAdd",
            Parameters(Unique(WideString), U32, Share, UniqueValue(U32)),
            Parameters(UniqueValue(U32), U32));

    /// <summary><c>NetrShareEnum</c>, for levels 1, 2 and 502.</summary>
    public static readonly RpcOperation<
        (string? ServerName, LeveledInfo<EntryContainer<ShareInformation>> Info, uint PreferredLength,
            uint? ResumeHandle),
        (LeveledInfo<EntryContainer<ShareInformation>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)>
        ShareEnum =
        new(
            Interface,
            15,
            "NetrShareEnum",
            Parameters(Unique(WideString), Shares, U32, UniqueValue(U32)),
            Parameters(Shares, U32, UniqueValue(U32), U32));

    /// <summary><c>NetrShareGetInfo</c>, for levels 1, 2 and 502.</summary>
    public static readonly RpcOperation<
        (string? ServerName, string Name, uint Level), (LeveledInfo<ShareInformation> Info, uint Status)>
        ShareGetInfo =
        new(
            Interface,
            16,
            "NetrShareGetInfo",
            Parameters(Unique(WideString), WideString, U32),
            Parameters(Share, U32));

    /// <summary>
    /// <c>NetrShareSetInfo</c>, for levels 1004 (the remark), 1006 (the limit of users) and 1501 (the permissions), and
    /// for levels 2 and 502.
    /// </summary>
    public static readonly RpcOperation<
        (string? ServerName, string Name, uint Level, LeveledInfo<ShareInformation> Info, uint? ParameterError),
        (uint? ParameterError, uint Status)> ShareSetInfo =
        new(
            Interface,
            17,
            "NetrShareSetInfo",
            Parameters(Unique(WideString), WideString, U32, Share, UniqueValue(U32)),
            Parameters(UniqueValue(U32), U32));

    public static readonly RpcOperation<(string? ServerName, string Name, uint Reserved), uint> ShareDel =
        new(Interface, 18, "NetrShareDel", Parameters(Unique(WideString), WideString, U32), Parameters(U32));

    /// <summary><c>NetrServerGetInfo</c>, for level 101.</summary>
    public static readonly RpcOperation<
        (string? ServerName, uint Level), (LeveledInfo<ServerInformation> Info, uint Status)> ServerGetInfo =
        new(
            Interface,
            21,
            "NetrServerGetInfo",
            Parameters(Unique(WideString), U32),
            Parameters(new LeveledInfoType<ServerInformation>((101, ServerInformation.Level101)), U32));

    public static readonly RpcOperation<string?, (ServerTime? Time, uint Status)> RemoteTod =
        new(
            Interface,
            28,
            "NetrRemoteTOD",
            Parameters(Unique(WideString)),
            Parameters(Unique(ServerTime.Ndr), U32));

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. Those that this class does not describe are there by their
    /// number.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            ConnectionEnum.Opnum,
            FileEnum.Opnum,
            10, // NetrFileGetInfo
            SessionEnum.Opnum,
            ShareEnum.Opnum,
            ShareGetInfo.Opnum,
            20, // NetrShareCheck
            ServerGetInfo.Opnum,
            23, // NetrServerDiskEnum
            24, // NetrServerStatisticsGet
            26, // NetrServerTransportEnum
            RemoteTod.Opnum,
            30, // NetprPathType
            31, // NetprPathCanonicalize
            32, // NetprPathCompare
            33, // NetprNameValidate
            34, // NetprNameCanonicalize
            35, // NetprNameCompare
            36, // NetrShareEnumSticky
            39, // NetrpGetFileSecurity
            43, // NetrDfsGetVersion
            52, // NetrDfsManagerReportSiteInfo
            55, // NetrServerAliasEnum
        ],
        [
            FileClose.Opnum,
            SessionDel.Opnum,
            ShareAdd.Opnum,
            ShareSetInfo.Opnum,
            ShareDel.Opnum,
            19, // NetrShareDelSticky
            22, // NetrServerSetInfo
            25, // NetrServerTransportAdd
            27, // NetrServerTransportDel
            37, // NetrShareDelStart
            38, // NetrShareDelCommit
            40, // NetrpSetFileSecurity
            41, // NetrServerTransportAddEx
            44, // NetrDfsCreateLocalPartition
            45, // NetrDfsDeleteLocalPartition
            46, // NetrDfsSetLocalVolumeState
            48, // NetrDfsCreateExitPoint
            49, // NetrDfsDeleteExitPoint
            50, // NetrDfsModifyPrefix
            51, // NetrDfsFixLocalVolume
            53, // NetrServerTransportDelEx
            54, // NetrServerAliasAdd
            56, // NetrServerAliasDel
            57, // NetrShareDelEx
        ]);

    private static NdrType<LeveledInfo<EntryContainer<ShareConnection>>> Connections =>
        ServerNdr.Enumeration((1, ShareConnection.Level1));

    private static NdrType<LeveledInfo<EntryContainer<OpenFile>>> Files =>
        ServerNdr.Enumeration((3, OpenFile.Level3));

    private static NdrType<LeveledInfo<EntryContainer<SessionInformation>>> Sessions =>
        ServerNdr.Enumeration((10, SessionInformation.Level10), (502, SessionInformation.Level502));

    private static NdrType<LeveledInfo<EntryContainer<ShareInformation>>> Shares =>
        ServerNdr.Enumeration(
            (1, ShareInformation.Level1), (2, ShareInformation.Level2), (502, ShareInformation.Level502));

    /// <summary><c>SHARE_INFO</c>.</summary>
    private static LeveledInfoType<ShareInformation> Share => new(
        (1, ShareInformation.Level1),
        (2, ShareInformation.Level2),
        (502, ShareInformation.Level502),
        (1004, ShareInformation.Level1004),
        (1006, ShareInformation.Level1006),
        (1501, ShareInformation.Level1501));
}
