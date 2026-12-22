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
    /// <summary><c>SESSIONENUM</c> at level 1.</summary>
    internal static readonly NdrType<Session> Ndr = Struct<Session>()
        .Field(U32, _ => 1u, (_, _) => { })
        .Field(
            Union<Session>(NdrDiscriminant.UInt32).Arm<Session, Session>(
                1,
                Struct<Session>()
                    .Field(I32, s => s.Id, (s, v) => s.Id = v)
                    .Field(I32, s => (int)s.State, (s, v) => s.State = (SessionState)v)
                    .Field(Fixed(U16, 33), s => WindowsTypes.Units(s.Name, 33), (s, v) => s.Name = WindowsTypes.Text(v)),
                s => s,
                s => s),
            s => s,
            (s, v) => (s.Id, s.State, s.Name) = (v.Id, v.State, v.Name));

    public int Id { get; set; }

    public SessionState State { get; set; }

    /// <summary>The WinStation: <c>Console</c>, <c>RDP-Tcp#3</c>, <c>Services</c>, <c>RDP-Tcp</c> (the listener), ...</summary>
    public string Name { get; set; } = "";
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
/// The operations of the local session manager, <c>TermSrvEnumeration</c> and <c>TermSrvSession</c> (MS-TSTS 3.3), on the
/// named pipe <see cref="Pipe"/>.
/// </summary>
public static class LocalSessionManager
{
    /// <summary>The named pipe of both interfaces.</summary>
    public const string Pipe = "LSM_API_service";

    /// <summary><c>TermSrvSession</c>.</summary>
    public static readonly SyntaxId SessionInterface = new("484809d6-4239-471b-b5bc-61df8c23ac48", 1, 0);

    /// <summary><c>TermSrvEnumeration</c>.</summary>
    public static readonly SyntaxId EnumerationInterface = new("88143fd0-c28d-4b2b-8fef-8d882f6a9390", 1, 0);

    public static readonly RpcOperation<ValueTuple, (ContextHandle Handle, uint Status)> OpenEnum =
        new(EnumerationInterface, 0, "RpcOpenEnum", Parameters(), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> CloseEnum =
        new(EnumerationInterface, 1, "RpcCloseEnum", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    /// <summary><c>RpcGetEnumResult</c>, for level 1.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Level), (Session[]? Sessions, uint Count, uint Status)> GetEnumResult =
        new(
            EnumerationInterface,
            5,
            "RpcGetEnumResult",
            Parameters(ContextHandle.Ndr, U32),
            Parameters(Unique(Conformant(Session.Ndr)), U32, U32));

    public static readonly RpcOperation<int, (ContextHandle Session, uint Status)> OpenSession =
        new(SessionInterface, 0, "RpcOpenSession", Parameters(I32), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Session, uint Status)> CloseSession =
        new(SessionInterface, 1, "RpcCloseSession", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, uint> Disconnect =
        new(SessionInterface, 3, "RpcDisconnect", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, uint> Logoff =
        new(SessionInterface, 4, "RpcLogoff", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (int State, uint Status)> GetState =
        new(SessionInterface, 7, "RpcGetState", Parameters(ContextHandle.Ndr), Parameters(I32, U32));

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

    public static readonly RpcOperation<int, (SessionInformation Information, uint Status)> GetSessionInformation =
        new(
            SessionInterface,
            12,
            "RpcGetSessionInformation",
            Parameters(I32),
            Parameters(SessionInformation.Ndr, U32));

    public static readonly RpcOperation<int, (uint Type, uint Status)> GetSessionType =
        new(SessionInterface, 16, "RpcGetSessionType", Parameters(I32), Parameters(U32, U32));
}
