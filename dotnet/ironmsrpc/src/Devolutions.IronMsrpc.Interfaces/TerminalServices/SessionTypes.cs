using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>The request of <c>RpcConnect</c>. It is not a record, whose text would show the password.</summary>
public sealed class ConnectSessionRequest
{
    /// <summary>
    /// The text calls the password optional, but the IDL has a reference pointer, which cannot be null: no password
    /// is an empty one.
    /// </summary>
    internal static readonly NdrParameters<ConnectSessionRequest> Ndr = ParametersOf<ConnectSessionRequest>()
        .With(ContextHandle.Ndr, r => r.Session, (r, v) => r.Session = v)
        .With(I32, r => r.TargetSessionId, (r, v) => r.TargetSessionId = v)
        .With(WideString, r => r.Password, (r, v) => r.Password = v);

    /// <summary>The session to connect.</summary>
    public ContextHandle Session { get; set; }

    /// <summary>The session whose client goes over to <see cref="Session"/>.</summary>
    public int TargetSessionId { get; set; }

    /// <summary>The password of the user of <see cref="Session"/>.</summary>
    public string Password { get; set; } = "";
}

/// <summary>Whether a session is locked (<c>SessionFlags</c> of <c>LSM_SESSIONINFO_EX_LEVEL1</c>).</summary>
public enum SessionLockState : uint
{
    Locked = 0,
    Unlocked = 1,
    Unknown = 0xFFFF_FFFF,
}

/// <summary><c>LSM_SESSIONINFO_EX_LEVEL1</c>: a session in one call, without a handle.</summary>
public sealed record ExtendedSessionInformation
{
    internal static readonly NdrType<ExtendedSessionInformation> Ndr = new LeveledType<ExtendedSessionInformation>(
        _ => 1,
        (_, _) => { },
        (1, Struct<ExtendedSessionInformation>()
            .Field(I32, i => (int)i.State, (i, v) => i.State = (SessionState)v)
            .Field(U32, i => (uint)i.LockState, (i, v) => i.LockState = (SessionLockState)v)
            .Field(TerminalServicesTypes.FixedText(33), i => i.Name, (i, v) => i.Name = v)
            .Field(TerminalServicesTypes.FixedText(18), i => i.Domain, (i, v) => i.Domain = v)
            .Field(TerminalServicesTypes.FixedText(21), i => i.UserName, (i, v) => i.UserName = v)
            .Field(WindowsTypes.FileTime, i => i.ConnectTime, (i, v) => i.ConnectTime = v)
            .Field(WindowsTypes.FileTime, i => i.DisconnectTime, (i, v) => i.DisconnectTime = v)
            .Field(WindowsTypes.FileTime, i => i.LogonTime, (i, v) => i.LogonTime = v)
            .Field(WindowsTypes.FileTime, i => i.LastInputTime, (i, v) => i.LastInputTime = v)
            .Field(U32, i => (uint)(i.ProtocolData?.Length ?? 0), (_, _) => { })
            .Field(Unique(ConformantBytes), i => i.ProtocolData, (i, v) => i.ProtocolData = v)));

    public SessionState State { get; set; }

    public SessionLockState LockState { get; set; }

    /// <summary>The WinStation.</summary>
    public string Name { get; set; } = "";

    public string Domain { get; set; } = "";

    public string UserName { get; set; } = "";

    /// <summary>In UTC, as the other times; null when it does not apply.</summary>
    public DateTime? ConnectTime { get; set; }

    public DateTime? DisconnectTime { get; set; }

    public DateTime? LogonTime { get; set; }

    public DateTime? LastInputTime { get; set; }

    /// <summary>
    /// <c>PROTOCOLSTATUSEX</c>, which <see cref="ProtocolStatus.Decode"/> reads; null if there is none.
    /// </summary>
    public byte[]? ProtocolData { get; set; }
}

/// <summary>When a session was connected, disconnected and logged on, in UTC; null for what did not happen.</summary>
public sealed record SessionTimes(DateTime? ConnectTime, DateTime? DisconnectTime, DateTime? LogonTime);

/// <summary>How many sessions have a user, and how many of them are of a device.</summary>
public sealed record LoggedOnCount(uint UserSessions, uint DeviceSessions);

/// <summary>What <see cref="SessionCounter"/> counts (<c>TERMSRV_*</c>).</summary>
public enum SessionCounterId : uint
{
    TotalSessions = 1,
    DisconnectedSessions = 2,
    ReconnectedSessions = 3,
    CurrentActiveSessions = 4,
    CurrentDisconnectedSessions = 5,
    PendingSessions = 6,
    TotalLogons = 7,
    LocalLogons = 8,
    RemoteLogons = 9,
    Session0Logons = 10,
    CurrentTerminatingSessions = 11,
    CurrentLoggedOnSessions = 12,
}

/// <summary><c>TS_COUNTER</c>: a counter of the server.</summary>
public sealed record SessionCounter
{
    internal static readonly NdrType<SessionCounter> Ndr = Struct<SessionCounter>()
        .Field(
            Struct<SessionCounter>()
                .Field(U32, c => (uint)c.Id, (c, v) => c.Id = (SessionCounterId)v)
                .Field(Bool, c => c.IsValid, (c, v) => c.IsValid = v),
            c => c,
            (c, v) => (c.Id, c.IsValid) = (v.Id, v.IsValid))
        .Field(U32, c => c.Value, (c, v) => c.Value = v)
        .Field(I64, _ => 0L, (_, _) => { });

    public SessionCounterId Id { get; set; }

    /// <summary>Whether the server knows the counter, and so set <see cref="Value"/>.</summary>
    public bool IsValid { get; set; }

    public uint Value { get; set; }
}

/// <summary>
/// <c>EXECENVDATA</c> and <c>EXECENVDATAEX</c>: a session, on a server that may show those of others.
/// </summary>
public sealed record ExecutionEnvironment
{
    private static readonly NdrType<ExecutionEnvironment> Level1 = AtLevel1();

    private static readonly NdrType<ExecutionEnvironment> Level2 = AtLevel1()
        .Field(I32, e => e.SessionId, (e, v) => e.SessionId = v)
        .Field(TerminalServicesTypes.FixedText(33), e => e.HostName ?? "", (e, v) => e.HostName = v)
        .Field(TerminalServicesTypes.FixedText(33), e => e.UserName ?? "", (e, v) => e.UserName = v)
        .Field(TerminalServicesTypes.FixedText(33), e => e.Domain ?? "", (e, v) => e.Domain = v)
        .Field(TerminalServicesTypes.FixedText(33), e => e.FarmName ?? "", (e, v) => e.FarmName = v);

    internal static readonly NdrType<ExecutionEnvironment> Ndr =
        new LeveledType<ExecutionEnvironment>(e => e.Level, (e, v) => e.Level = v, (1, Level1), (2, Level2));

    /// <summary><c>max_is(256)</c>: room for 257 characters.</summary>
    private static readonly NdrType<string?> Text = Unique(TerminalServicesTypes.BoundedText(257));

    internal static readonly NdrType<ExecutionEnvironment> ExtendedNdr = new LeveledType<ExecutionEnvironment>(
        e => e.Level,
        (e, v) => e.Level = v,
        (1, Struct<ExecutionEnvironment>()
            .Field(I32, e => e.Id, (e, v) => e.Id = v)
            .Field(I32, e => (int)e.State, (e, v) => e.State = (SessionState)v)
            .Field(I32, e => e.SessionId, (e, v) => e.SessionId = v)
            .Field(Text, e => e.SessionName, (e, v) => e.SessionName = v)
            .Field(Text, e => e.HostName, (e, v) => e.HostName = v)
            .Field(Text, e => e.UserName, (e, v) => e.UserName = v)
            .Field(Text, e => e.Domain, (e, v) => e.Domain = v)
            .Field(Text, e => e.FarmName, (e, v) => e.FarmName = v)));

    /// <summary>
    /// The level of the structure. That of <c>RpcGetAllSessions</c> has the <see cref="Id"/>, the <see cref="State"/>
    /// and the <see cref="SessionName"/> at level 1, and everything at level 2; that of <c>RpcGetAllSessionsEx</c>
    /// has everything at level 1.
    /// </summary>
    public uint Level { get; set; } = 1;

    /// <summary>The ID of the session among those of all the servers.</summary>
    public int Id { get; set; }

    public SessionState State { get; set; }

    /// <summary>The ID of the session on its own server.</summary>
    public int SessionId { get; set; }

    /// <summary>The WinStation.</summary>
    public string? SessionName { get; set; }

    /// <summary>The server of the session; null or empty for this one.</summary>
    public string? HostName { get; set; }

    public string? UserName { get; set; }

    public string? Domain { get; set; }

    public string? FarmName { get; set; }

    private static NdrStruct<ExecutionEnvironment> AtLevel1() => Struct<ExecutionEnvironment>()
        .Field(I32, e => e.Id, (e, v) => e.Id = v)
        .Field(I32, e => (int)e.State, (e, v) => e.State = (SessionState)v)
        .Field(TerminalServicesTypes.FixedText(33), e => e.SessionName ?? "", (e, v) => e.SessionName = v);
}
