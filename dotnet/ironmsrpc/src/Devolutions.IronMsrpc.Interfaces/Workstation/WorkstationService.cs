using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Workstation;

/// <summary>
/// The operations of <c>wkssvc</c>, the workstation service, that only read (MS-WKST 3.2.4), on the named pipe
/// <see cref="Pipe"/>. Servers ignore the server name. The statuses are Win32 errors (<see cref="WorkstationStatus"/>).
/// Windows refuses the validation of names and of joins (<c>NetrValidateName2</c>) to remote callers, so they are not
/// here.
/// </summary>
public static class WorkstationService
{
    public const string Pipe = "wkssvc";

    public static readonly SyntaxId Interface = new("6bffd098-a112-3610-9833-46c3f87e345a", 1, 0);

    /// <summary><c>NetrWkstaGetInfo</c>, for level 100.</summary>
    public static readonly RpcOperation<
        (string? ServerName, uint Level), (LeveledInfo<WorkstationInformation> Info, uint Status)> GetInfo =
        new(
            Interface,
            0,
            "NetrWkstaGetInfo",
            Parameters(Unique(WideString), U32),
            Parameters(new LeveledInfoType<WorkstationInformation>((100, WorkstationInformation.Level100)), U32));

    /// <summary><c>NetrWkstaUserEnum</c>, for level 1.</summary>
    public static readonly RpcOperation<
        (string? ServerName, LeveledInfo<EntryContainer<LoggedOnUser>> Info, uint PreferredLength,
            uint? ResumeHandle),
        (LeveledInfo<EntryContainer<LoggedOnUser>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)>
        UserEnum = Enumeration(2, "NetrWkstaUserEnum", ServerNdr.Enumeration((1, LoggedOnUser.Level1)));

    /// <summary><c>NetrWkstaTransportEnum</c>, for level 0.</summary>
    public static readonly RpcOperation<
        (string? ServerName, LeveledInfo<EntryContainer<WorkstationTransport>> Info, uint PreferredLength,
            uint? ResumeHandle),
        (LeveledInfo<EntryContainer<WorkstationTransport>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)>
        TransportEnum = Enumeration(
            5, "NetrWkstaTransportEnum", ServerNdr.Enumeration((0, WorkstationTransport.Level0)));

    /// <summary><c>NetrGetJoinInformation</c>. The name of the request is ignored.</summary>
    public static readonly RpcOperation<
        (string? ServerName, string? Name), (string? Name, ushort JoinStatus, uint Status)> GetJoinInformation =
        new(
            Interface,
            20,
            "NetrGetJoinInformation",
            Parameters(Unique(WideString), Unique(WideString)),
            Parameters(Unique(WideString), Enum16, U32));

    /// <summary><c>NetrEnumerateComputerNames</c>. The reserved parameter is 0.</summary>
    public static readonly RpcOperation<
        (string? ServerName, ushort NameType, uint Reserved),
        (string?[]? Names, uint Status)> EnumerateComputerNames =
        new(
            Interface,
            30,
            "NetrEnumerateComputerNames",
            Parameters(Unique(WideString), Enum16, U32),
            Parameters(Unique(SamNdr.Counted(UnicodeString)), U32));

    private static RpcOperation<
        (string? ServerName, LeveledInfo<EntryContainer<T>> Info, uint PreferredLength, uint? ResumeHandle),
        (LeveledInfo<EntryContainer<T>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)> Enumeration<T>(
        ushort opnum, string name, NdrType<LeveledInfo<EntryContainer<T>>> info) => new(
        Interface,
        opnum,
        name,
        Parameters(Unique(WideString), info, U32, UniqueValue(U32)),
        Parameters(info, U32, UniqueValue(U32), U32));
}
