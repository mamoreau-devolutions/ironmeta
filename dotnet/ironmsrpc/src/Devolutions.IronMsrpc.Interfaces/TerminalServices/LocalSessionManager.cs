using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>WINSTATIONSTATECLASS</c>: the state of a session.</summary>
public enum SessionState
{
    /// <summary>A user is logged on and connected.</summary>
    Active,
    Connected,
    ConnectQuery,
    Shadow,

    /// <summary>A user is logged on, but the client is gone.</summary>
    Disconnected,
    Idle,

    /// <summary>A listener, such as <c>RDP-Tcp</c>.</summary>
    Listen,
    Reset,
    Down,
    Init,
}

/// <summary><c>SESSIONTYPE</c>.</summary>
public enum SessionType : uint
{
    Unknown,
    Services,
    Listener,
    RegularDesktop,
    AlternateShell,
    RemoteApp,
    MediaCenterExtender,
}

/// <summary>A session of the server.</summary>
public sealed record Session
{
    private static readonly NdrType<Session> Level1 = Struct<Session>()
        .Field(I32, s => s.Id, (s, v) => s.Id = v)
        .Field(I32, s => (int)s.State, (s, v) => s.State = (SessionState)v)
        .Field(TerminalServicesTypes.FixedText(33), s => s.Name, (s, v) => s.Name = v);

    private static readonly NdrType<Session> Level2 = AtLevel2();

    private static readonly NdrType<Session> Level3 = AtLevel2()
        .Field(U32, s => (uint)(s.ProtocolData?.Length ?? 0), (_, _) => { })
        .Field(Unique(ConformantBytes), s => s.ProtocolData, (s, v) => s.ProtocolData = v);

    /// <summary><c>SESSIONENUM</c>, at levels 1 and 2.</summary>
    internal static readonly NdrType<Session> Ndr =
        new LeveledType<Session>(s => s.Level, (s, v) => s.Level = v, (1, Level1), (2, Level2));

    /// <summary><c>SESSIONENUM_EX</c>, at levels 1 to 3.</summary>
    internal static readonly NdrType<Session> ExtendedNdr =
        new LeveledType<Session>(s => s.Level, (s, v) => s.Level = v, (1, Level1), (2, Level2), (3, Level3));

    /// <summary>
    /// How much the server said: <see cref="IsFullDesktop"/> and <see cref="TypeId"/> come with level 2,
    /// <see cref="ProtocolData"/> with level 3.
    /// </summary>
    public uint Level { get; set; } = 1;

    public int Id { get; set; }

    public SessionState State { get; set; }

    /// <summary>
    /// The WinStation: <c>Console</c>, <c>RDP-Tcp#3</c>, <c>Services</c>, <c>RDP-Tcp</c> (the listener), ...
    /// </summary>
    public string Name { get; set; } = "";

    /// <summary>Whether the session shows a desktop, and not single applications.</summary>
    public bool IsFullDesktop { get; set; }

    /// <summary>
    /// The type, one of <see cref="SessionTypeIds"/>. Windows Server 2025 leaves it all zeros, also for the sessions
    /// that <see cref="SessionEnumeration.FilterBySessionTypeAsync"/> finds.
    /// </summary>
    public Guid TypeId { get; set; }

    /// <summary>
    /// <c>PROTOCOLSTATUSEX</c>, which <see cref="ProtocolStatus.Decode"/> reads; null if there is none.
    /// </summary>
    public byte[]? ProtocolData { get; set; }

    private static NdrStruct<Session> AtLevel2() => Struct<Session>()
        .Field(I32, s => s.Id, (s, v) => s.Id = v)
        .Field(I32, s => (int)s.State, (s, v) => s.State = (SessionState)v)
        .Field(TerminalServicesTypes.FixedText(33), s => s.Name, (s, v) => s.Name = v)
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(Bool32, s => s.IsFullDesktop, (s, v) => s.IsFullDesktop = v)
        .Field(Uuid, s => s.TypeId, (s, v) => s.TypeId = v);
}

/// <summary>The types of <see cref="Session.TypeId"/>.</summary>
public static class SessionTypeIds
{
    /// <summary>The session of the services.</summary>
    public static readonly Guid Services = new("88f5767d-d13f-404d-a348-8b8e030294a9");

    public static readonly Guid RegularDesktop = new("0f0a4bf8-8362-435d-938c-222a518a8b78");

    public static readonly Guid RemoteApp = new("eddcc3ce-6e7e-4f4b-8439-3d9ad4c9440f");

    public static readonly Guid MediaCenterExtender = new("8dc86f1d-9969-4379-91c1-06fe1dc60575");
}

/// <summary><c>LSMSESSIONINFORMATION</c>: the user and the times of a session.</summary>
public sealed record SessionInformation
{
    internal static readonly NdrType<SessionInformation> Ndr = Struct<SessionInformation>()
        .Field(Unique(WideString), i => i.UserName, (i, v) => i.UserName = v)
        .Field(Unique(WideString), i => i.Domain, (i, v) => i.Domain = v)
        .Field(Unique(WideString), i => i.TerminalName, (i, v) => i.TerminalName = v)
        .Field(I32, i => (int)i.State, (i, v) => i.State = (SessionState)v)
        .Field(Bool32, i => i.IsDesktopLocked, (i, v) => i.IsDesktopLocked = v)
        .Field(WindowsTypes.FileTime, i => i.ConnectTime, (i, v) => i.ConnectTime = v)
        .Field(WindowsTypes.FileTime, i => i.DisconnectTime, (i, v) => i.DisconnectTime = v)
        .Field(WindowsTypes.FileTime, i => i.LogonTime, (i, v) => i.LogonTime = v);

    public string? UserName { get; set; }

    public string? Domain { get; set; }

    /// <summary>The WinStation.</summary>
    public string? TerminalName { get; set; }

    public SessionState State { get; set; }

    public bool IsDesktopLocked { get; set; }

    /// <summary>In UTC, as the other times; null when it does not apply.</summary>
    public DateTime? ConnectTime { get; set; }

    public DateTime? DisconnectTime { get; set; }

    public DateTime? LogonTime { get; set; }
}

/// <summary>
/// The operations of the local session manager, <c>TermSrvEnumeration</c> and <c>TermSrvSession</c> (MS-TSTS 3.3), on
/// the named pipe <see cref="Pipe"/>.
/// </summary>
public static class LocalSessionManager
{
    /// <summary>The named pipe of both interfaces.</summary>
    public const string Pipe = "LSM_API_service";

    /// <summary>The largest count that <c>RpcGetSessionIds</c> takes.</summary>
    internal const uint MaxSessionIds = 0xFFFF;

    /// <summary><c>TermSrvSession</c>.</summary>
    public static readonly SyntaxId SessionInterface = new("484809d6-4239-471b-b5bc-61df8c23ac48", 1, 0);

    /// <summary><c>TermSrvEnumeration</c>.</summary>
    public static readonly SyntaxId EnumerationInterface = new("88143fd0-c28d-4b2b-8fef-8d882f6a9390", 1, 0);

    public static readonly RpcOperation<ValueTuple, (ContextHandle Handle, uint Status)> OpenEnum =
        new(EnumerationInterface, 0, "RpcOpenEnum", Parameters(), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> CloseEnum =
        new(EnumerationInterface, 1, "RpcCloseEnum", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    /// <summary>Keeps the sessions in a state, or with the last argument those that are in another one.</summary>
    public static readonly RpcOperation<(ContextHandle Handle, int State, bool Invert), uint> FilterByState =
        new(
            EnumerationInterface,
            2,
            "RpcFilterByState",
            Parameters(ContextHandle.Ndr, I32, Bool32),
            Parameters(U32));

    public static readonly RpcOperation<ContextHandle, uint> FilterByCallersName =
        new(EnumerationInterface, 3, "RpcFilterByCallersName", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<(ContextHandle Handle, ContextHandle Filter), uint> EnumAddFilter =
        new(
            EnumerationInterface,
            4,
            "RpcEnumAddFilter",
            Parameters(ContextHandle.Ndr, ContextHandle.Ndr),
            Parameters(U32));

    /// <summary><c>RpcGetEnumResult</c>, for levels 1 and 2.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Level), (Session[]? Sessions, uint Count, uint Status)> GetEnumResult =
        new(
            EnumerationInterface,
            5,
            "RpcGetEnumResult",
            Parameters(ContextHandle.Ndr, U32),
            Parameters(Unique(Conformant(Session.Ndr)), U32, U32));

    /// <summary>The type is a reference pointer, which adds nothing in front of it.</summary>
    public static readonly RpcOperation<(ContextHandle Handle, Guid TypeId), uint> FilterBySessionType =
        new(
            EnumerationInterface,
            6,
            "RpcFilterBySessionType",
            Parameters(ContextHandle.Ndr, Uuid),
            Parameters(U32));

    /// <summary>
    /// The only filter of the protocol is 0, <c>SF_SERVICES_SESSION_POPUP</c>. Windows Server 2025 answers
    /// <c>E_NOTIMPL</c>.
    /// </summary>
    public static readonly RpcOperation<
        (ushort Filter, uint MaximumCount), (int[]? SessionIds, uint Status)> GetSessionIds =
        new(
            EnumerationInterface,
            8,
            "RpcGetSessionIds",
            Parameters(Enum16, Ranged(U32, 0, MaxSessionIds)),
            Parameters(TerminalServicesTypes.CountedArray(I32), U32));

    /// <summary><c>RpcGetEnumResultEx</c>, for levels 1 to 3.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Level), (Session[]? Sessions, uint Status)> GetEnumResultEx =
        new(
            EnumerationInterface,
            9,
            "RpcGetEnumResultEx",
            Parameters(ContextHandle.Ndr, U32),
            Parameters(TerminalServicesTypes.CountedArray(Session.ExtendedNdr), U32));

    /// <summary>For levels 1 and 2. The server answers the level that it used.</summary>
    public static readonly RpcOperation<
        uint, (uint Level, ExecutionEnvironment[]? Environments, uint Status)> GetAllSessions =
        new(
            EnumerationInterface,
            10,
            "RpcGetAllSessions",
            Parameters(U32),
            Parameters(U32, TerminalServicesTypes.CountedArray(ExecutionEnvironment.Ndr), U32));

    /// <summary>For level 1, which has more than level 2 of <see cref="GetAllSessions"/>.</summary>
    public static readonly RpcOperation<
        uint, (ExecutionEnvironment[]? Environments, uint Status)> GetAllSessionsEx =
        new(
            EnumerationInterface,
            11,
            "RpcGetAllSessionsEx",
            Parameters(U32),
            Parameters(TerminalServicesTypes.CountedArray(ExecutionEnvironment.ExtendedNdr), U32));

    public static readonly RpcOperation<int, (ContextHandle Session, uint Status)> OpenSession =
        new(SessionInterface, 0, "RpcOpenSession", Parameters(I32), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Session, uint Status)> CloseSession =
        new(SessionInterface, 1, "RpcCloseSession", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    /// <summary>Windows answers 1 when it connected the session.</summary>
    public static readonly RpcOperation<ConnectSessionRequest, uint> Connect =
        new(SessionInterface, 2, "RpcConnect", ConnectSessionRequest.Ndr, Parameters(U32));

    public static readonly RpcOperation<ContextHandle, uint> Disconnect =
        new(SessionInterface, 3, "RpcDisconnect", Parameters(ContextHandle.Ndr), Parameters(U32));

    /// <summary>Windows answers 0x10000000 when it logs the session off.</summary>
    public static readonly RpcOperation<ContextHandle, uint> Logoff =
        new(SessionInterface, 4, "RpcLogoff", Parameters(ContextHandle.Ndr), Parameters(U32));

    /// <summary>The status is 0x800703F0 for a session without a user.</summary>
    public static readonly RpcOperation<
        ContextHandle, (string? UserName, string? Domain, uint Status)> GetUserName =
        new(
            SessionInterface,
            5,
            "RpcGetUserName",
            Parameters(ContextHandle.Ndr),
            Parameters(Unique(WideString), Unique(WideString), U32));

    public static readonly RpcOperation<ContextHandle, (string? Name, uint Status)> GetTerminalName =
        new(
            SessionInterface,
            6,
            "RpcGetTerminalName",
            Parameters(ContextHandle.Ndr),
            Parameters(Unique(WideString), U32));

    public static readonly RpcOperation<ContextHandle, (int State, uint Status)> GetState =
        new(SessionInterface, 7, "RpcGetState", Parameters(ContextHandle.Ndr), Parameters(I32, U32));

    /// <summary>0 is a locked desktop, and any other value one that is not.</summary>
    public static readonly RpcOperation<ContextHandle, uint> IsSessionDesktopLocked =
        new(SessionInterface, 8, "RpcIsSessionDesktopLocked", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<
        (ContextHandle Session, string Title, string Message, uint Style, uint Timeout, bool DoNotWait),
        (uint Response, uint Status)> ShowMessageBox =
        new(
            SessionInterface,
            9,
            "RpcShowMessageBox",
            Parameters(ContextHandle.Ndr, WideString, WideString, U32, U32, Bool32),
            Parameters(U32, U32));

    public static readonly RpcOperation<
        ContextHandle, (DateTime? Connect, DateTime? Disconnect, DateTime? Logon, uint Status)> GetTimes =
        new(
            SessionInterface,
            10,
            "RpcGetTimes",
            Parameters(ContextHandle.Ndr),
            Parameters(WindowsTypes.FileTime, WindowsTypes.FileTime, WindowsTypes.FileTime, U32));

    /// <summary>The caller names the counters and the server fills them in.</summary>
    public static readonly RpcOperation<
        SessionCounter[], (SessionCounter[] Counters, uint Status)> GetSessionCounters =
        new(
            SessionInterface,
            11,
            "RpcGetSessionCounters",
            Parameters(TerminalServicesTypes.Counted(Conformant(SessionCounter.Ndr), a => a.Length, uint.MaxValue)),
            Parameters(Conformant(SessionCounter.Ndr), U32));

    public static readonly RpcOperation<int, (SessionInformation Information, uint Status)> GetSessionInformation =
        new(
            SessionInterface,
            12,
            "RpcGetSessionInformation",
            Parameters(I32),
            Parameters(SessionInformation.Ndr, U32));

    public static readonly RpcOperation<int, (uint Type, uint Status)> GetSessionType =
        new(SessionInterface, 16, "RpcGetSessionType", Parameters(I32), Parameters(U32, U32));

    public static readonly RpcOperation<
        ValueTuple, (uint UserSessions, uint DeviceSessions, uint Status)> GetLoggedOnCount =
        new(SessionInterface, 15, "RpcGetLoggedOnCount", Parameters(), Parameters(U32, U32, U32));

    /// <summary>For level 1.</summary>
    public static readonly RpcOperation<
        (int SessionId, uint Level),
        (ExtendedSessionInformation Information, uint Status)> GetSessionInformationEx =
        new(
            SessionInterface,
            17,
            "RpcGetSessionInformationEx",
            Parameters(I32, U32),
            Parameters(ExtendedSessionInformation.Ndr, U32));

    /// <summary>
    /// Since Windows 11 version 22H2 and Windows Server 2025. The IDL has a pointer to a pointer, but the ID comes
    /// alone.
    /// </summary>
    public static readonly RpcOperation<ContextHandle, (Guid ActivityId, uint Status)> GetActivityId =
        new(
            SessionInterface,
            21,
            "RpcGetActivityId",
            Parameters(ContextHandle.Ndr),
            Parameters(Uuid, U32));
}
