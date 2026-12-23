using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Interfaces.TerminalServices.TerminalServicesTypes;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>WINSTATIONINFOCLASS</c>: what a query asks for, or what a call sets.</summary>
/// <remarks>
/// Windows Server 2025 answers queries of few of them: <see cref="Configuration"/>, <see cref="Driver"/>,
/// <see cref="Client"/>, <see cref="Information"/>, <see cref="LoadIndicator"/>, <see cref="LockedState"/>,
/// <see cref="RemoteAddress"/>, <see cref="Type"/>, <see cref="InformationEx"/> and <see cref="ActivityId"/>. It has
/// nothing to say for <see cref="TransportParameters"/> and <see cref="Transport"/>, which it answers with no bytes.
/// The others fail: with 0x80070005 for <see cref="UserToken"/> and <see cref="ReconnectedFromId"/>, 0x80070078 for
/// <see cref="Modules"/>, <see cref="VirtualData"/> and 41, and 0x80070001 for the rest.
/// </remarks>
public enum WinStationClass : uint
{
    /// <summary><see cref="WinStationCreateInformation"/>.</summary>
    CreateData = 0,

    /// <summary><see cref="WinStationConfiguration"/>.</summary>
    Configuration = 1,

    /// <summary><see cref="TransportParameters"/>.</summary>
    TransportParameters = 2,

    /// <summary><see cref="DriverConfiguration"/>, behind a <c>VARDATA_WIRE</c>.</summary>
    Driver = 3,

    /// <summary><see cref="TransportConfiguration"/>.</summary>
    Transport = 4,
    Printer = 5,

    /// <summary><see cref="SessionClient"/>, behind a <c>VARDATA_WIRE</c>.</summary>
    Client = 6,
    Modules = 7,

    /// <summary><see cref="WinStationInformation"/>, behind a <c>VARDATA_WIRE</c>.</summary>
    Information = 8,

    /// <summary><see cref="TraceSettings"/>.</summary>
    Trace = 9,

    /// <summary>The type of the sound, as for <c>MessageBeep</c>.</summary>
    Beep = 10,
    EncryptionOff = 11,
    EncryptionPermanent = 12,

    /// <summary>Sends CTRL+ALT+DEL to the logon of the session.</summary>
    NtSecurity = 13,

    /// <summary><see cref="UserTokenHandle"/>.</summary>
    UserToken = 14,
    Unused1 = 15,

    /// <summary><see cref="VideoMode"/>.</summary>
    VideoData = 16,
    InitialProgram = 17,

    /// <summary><see cref="ConnectionDriver"/>.</summary>
    ConnectionDriver = 18,

    /// <summary><see cref="TraceSettings"/>, for the whole server.</summary>
    SystemTrace = 19,

    /// <summary>8 bytes whose content is not documented.</summary>
    VirtualData = 20,

    /// <summary><see cref="TerminalServices.ClientData"/>.</summary>
    ClientData = 21,
    SecureDesktopEnter = 22,
    SecureDesktopExit = 23,
    LoadBalanceSessionTarget = 24,

    /// <summary><see cref="TerminalServices.LoadIndicator"/>.</summary>
    LoadIndicator = 25,

    /// <summary><see cref="ShadowInformation"/>.</summary>
    ShadowInformation = 26,

    /// <summary><see cref="TerminalServices.ProductIds"/>.</summary>
    ProductIds = 27,
    LockedState = 28,

    /// <summary><see cref="WinStationRemoteAddress"/>.</summary>
    RemoteAddress = 29,
    IdleTime = 30,

    /// <summary><see cref="ReconnectType"/>.</summary>
    LastReconnectType = 31,
    DisallowAutoReconnect = 32,
    Unused2 = 33,
    Unused3 = 34,
    Unused4 = 35,
    Unused5 = 36,
    ReconnectedFromId = 37,
    EffectsPolicy = 38,

    /// <summary><see cref="SessionType"/>.</summary>
    Type = 39,

    /// <summary>
    /// <c>WINSTATIONINFORMATIONEX</c>, which the document names without giving its members. It has 1224 bytes on
    /// Windows Server 2025.
    /// </summary>
    InformationEx = 40,

    /// <summary>The ID that ties the events of a session together. Not in the document.</summary>
    ActivityId = 42,
}

/// <summary><c>RECONNECT_TYPE</c>: how a session was last reconnected.</summary>
public enum ReconnectType : uint
{
    Never,
    Manual,
    Automatic,
}

/// <summary>The events of <see cref="WinStationEvents"/> (<c>WEVENT_*</c>).</summary>
[Flags]
public enum SystemEvents : uint
{
    /// <summary>Ends the wait of the server handle.</summary>
    None = 0,
    Create = 0x1,
    Delete = 0x2,
    Rename = 0x4,
    Connect = 0x8,
    Disconnect = 0x10,
    Logon = 0x20,
    Logoff = 0x40,
    StateChange = 0x80,
    License = 0x100,
    All = 0x7FFF_FFFF,

    /// <summary>Ends all the waits of the server.</summary>
    Flush = 0x8000_0000,
}

/// <summary>What <see cref="WinStationClient.ShutdownAsync"/> does (<c>WSD_*</c>).</summary>
[Flags]
public enum ShutdownActions : uint
{
    /// <summary>Logs off all the sessions.</summary>
    Logoff = 1,
    Shutdown = 2,
    Reboot = 4,
    PowerOff = 8,
    FastReboot = 0x10,
}

/// <summary>
/// The request of <c>RpcWinStationConnect</c>. It is not a record, whose text would show the password.
/// </summary>
public sealed class ConnectWinStationRequest
{
    internal static readonly NdrParameters<ConnectWinStationRequest> Ndr = ParametersOf<ConnectWinStationRequest>()
        .With(ContextHandle.Ndr, r => r.Server, (r, v) => r.Server = v)
        .With(U32, r => r.ClientSessionId, (r, v) => r.ClientSessionId = v)
        .With(U32, r => r.ConnectSessionId, (r, v) => r.ConnectSessionId = v)
        .With(U32, r => r.TargetSessionId, (r, v) => r.TargetSessionId = v)
        .With(CountedText(1024), r => r.Password, (r, v) => r.Password = v)
        .With(Bool, r => r.Wait, (r, v) => r.Wait = v);

    public ContextHandle Server { get; set; }

    /// <summary>The same as <see cref="ConnectSessionId"/>.</summary>
    public uint ClientSessionId { get; set; } = WinStation.CurrentSession;

    /// <summary>
    /// The session to connect, which gets the client. The text of the protocol has it the other way round, and with the
    /// two exchanged Windows fails with 0x80071B9D.
    /// </summary>
    public uint ConnectSessionId { get; set; } = WinStation.CurrentSession;

    /// <summary>The session whose client goes over, and which is disconnected.</summary>
    public uint TargetSessionId { get; set; }

    /// <summary>The password of the user of <see cref="ConnectSessionId"/>.</summary>
    public string Password { get; set; } = "";

    public bool Wait { get; set; }
}

/// <summary>
/// The request of <c>RpcWinStationSendMessage</c>. The text has the lengths in bytes, but the IDL uses them to count
/// characters, and so does this. It is not a record, whose text would show the message.
/// </summary>
public sealed class SendMessageRequest
{
    internal static readonly NdrParameters<SendMessageRequest> Ndr = ParametersOf<SendMessageRequest>()
        .With(ContextHandle.Ndr, r => r.Server, (r, v) => r.Server = v)
        .With(U32, r => r.SessionId, (r, v) => r.SessionId = v)
        .With(CountedText(1024), r => r.Title, (r, v) => r.Title = v)
        .With(CountedText(1024), r => r.Message, (r, v) => r.Message = v)
        .With(U32, r => r.Style, (r, v) => r.Style = v)
        .With(U32, r => r.Timeout, (r, v) => r.Timeout = v)
        .With(Bool, r => r.DoNotWait, (r, v) => r.DoNotWait = v);

    public ContextHandle Server { get; set; }

    public uint SessionId { get; set; }

    public string Title { get; set; } = "";

    public string Message { get; set; } = "";

    /// <summary>The <c>MB_*</c> buttons and icon of <c>MessageBox</c>.</summary>
    public uint Style { get; set; }

    /// <summary>In seconds.</summary>
    public uint Timeout { get; set; }

    public bool DoNotWait { get; set; }
}

/// <summary>
/// The operations of the legacy interface <c>IcaApi</c> (MS-TSTS 3.7), on the named pipe <see cref="Pipe"/>. They
/// return a Boolean, and an NTSTATUS in front. The counts that go with an array are part of its type, and are
/// checked.
/// </summary>
/// <remarks>
/// A server answers false with the status 0 to an operation that it no longer has. On Windows Server 2025 these are
/// <see cref="ServerPing"/>, <see cref="ReadRegistry"/>, <see cref="UpdateSettings"/>,
/// <see cref="ReInitializeSecurity"/>, <see cref="GetLanAdapterName"/>, <see cref="Shadow"/> and
/// <see cref="ShadowStop"/>. <see cref="GetMachinePolicy"/> answers false too, and
/// <see cref="OldEnumerateProcesses"/> and <see cref="EnumerateProcesses"/> 0xC0000002.
/// </remarks>
public static class WinStation
{
    public const string Pipe = "Ctx_WinStation_API_service";

    /// <summary><c>LOGONID_CURRENT</c>: the session of the caller.</summary>
    public const uint CurrentSession = uint.MaxValue;

    /// <summary>The largest buffer and the largest count of processes that the interface allows.</summary>
    internal const uint MaxBuffer = 0x8000;

    private const uint MaxName = 256;

    private const uint MaxLongName = 1024;

    private const uint MaxCounters = 0x1000;

    public static readonly SyntaxId Interface = new("5ca4a760-ebb1-11cf-8611-00a0245420ed", 1, 0);

    /// <summary>The answer of the many operations that have nothing else to say.</summary>
    private static readonly NdrParameters<(uint Status, bool IsOk)> Result = Parameters(U32, Bool);

    public static readonly RpcOperation<ValueTuple, (uint Status, ContextHandle Server, bool IsOk)> OpenServer =
        new(Interface, 0, "RpcWinStationOpenServer", Parameters(), Parameters(U32, ContextHandle.Ndr, Bool));

    /// <summary>
    /// For servers without <see cref="CloseServerEx"/>, which also takes the handle back from the client.
    /// </summary>
    public static readonly RpcOperation<ContextHandle, (uint Status, bool IsOk)> CloseServer =
        new(Interface, 1, "RpcWinStationCloseServer", Parameters(ContextHandle.Ndr), Result);

    public static readonly RpcOperation<ContextHandle, (uint Status, bool IsOk)> ServerPing =
        new(Interface, 2, "RpcIcaServerPing", Parameters(ContextHandle.Ndr), Result);

    /// <summary>
    /// The buffers hold <see cref="WinStationSession"/> structures. At the end the answer is
    /// <c>STATUS_NO_MORE_ENTRIES</c> (0x8000001A) with a success.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Count, byte[]? Buffer, uint Index),
        (uint Status, uint Count, byte[]? Sessions, uint Index, bool IsOk)> Enumerate =
        new(
            Interface,
            3,
            "RpcWinStationEnumerate",
            Parameters(ContextHandle.Ndr, U32, CountedBytes(), U32),
            Parameters(U32, U32, CountedBytes(), U32, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, string OldName, string NewName), (uint Status, bool IsOk)> Rename =
        new(
            Interface,
            4,
            "RpcWinStationRename",
            Parameters(ContextHandle.Ndr, CountedText(MaxName), CountedText(MaxName)),
            Result);

    /// <summary>
    /// The buffer of the request has the size for the answer, and in it what the class wants to know first. The
    /// returned length is that of the data, which is larger than the buffer when it does not fit.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, uint Class, byte[]? Buffer),
        (uint Status, byte[]? Buffer, uint ReturnLength, bool IsOk)> QueryInformation =
        new(
            Interface,
            5,
            "RpcWinStationQueryInformation",
            Parameters(ContextHandle.Ndr, U32, U32, CountedBytes(MaxBuffer)),
            Parameters(U32, Unique(ConformantBytes), U32, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, uint Class, byte[]? Buffer),
        (uint Status, byte[]? Buffer, bool IsOk)> SetInformation =
        new(
            Interface,
            6,
            "RpcWinStationSetInformation",
            Parameters(ContextHandle.Ndr, U32, U32, CountedBytes(MaxBuffer)),
            Parameters(U32, Unique(ConformantBytes), Bool));

    public static readonly RpcOperation<
        SendMessageRequest, (uint Status, uint Response, bool IsOk)> SendMessage =
        new(Interface, 7, "RpcWinStationSendMessage", SendMessageRequest.Ndr, Parameters(U32, U32, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, string Name), (uint Status, uint SessionId, bool IsOk)> LogonIdFromWinStationName =
        new(
            Interface,
            8,
            "RpcLogonIdFromWinStationName",
            Parameters(ContextHandle.Ndr, CountedText(MaxName)),
            Parameters(U32, U32, Bool));

    /// <summary>
    /// The name of the request is room for that of the answer. The text has its size in bytes, but the IDL counts
    /// characters, and the smallest size of the text, 33, is that of a name in characters.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, ushort[] Room),
        (uint Status, ushort[] Name, bool IsOk)> WinStationNameFromLogonId =
        new(
            Interface,
            9,
            "RpcWinStationNameFromLogonId",
            Parameters(ContextHandle.Ndr, U32, Counted(Conformant(U16), a => a.Length, MaxName)),
            Parameters(U32, Conformant(U16), Bool));

    public static readonly RpcOperation<ConnectWinStationRequest, (uint Status, bool IsOk)> Connect =
        new(Interface, 10, "RpcWinStationConnect", ConnectWinStationRequest.Ndr, Result);

    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, bool Wait), (uint Status, bool IsOk)> Disconnect =
        new(Interface, 13, "RpcWinStationDisconnect", Parameters(ContextHandle.Ndr, U32, Bool), Result);

    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, bool Wait), (uint Status, bool IsOk)> Reset =
        new(Interface, 14, "RpcWinStationReset", Parameters(ContextHandle.Ndr, U32, Bool), Result);

    public static readonly RpcOperation<
        (ContextHandle Server, uint ClientSessionId, uint Flags), (uint Status, bool IsOk)> ShutdownSystem =
        new(Interface, 15, "RpcWinStationShutdownSystem", Parameters(ContextHandle.Ndr, U32, U32), Result);

    /// <summary>The answer comes when something happened, and there is no timeout.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Events), (uint Status, uint Events, bool IsOk)> WaitSystemEvent =
        new(
            Interface,
            16,
            "RpcWinStationWaitSystemEvent",
            Parameters(ContextHandle.Ndr, U32),
            Parameters(U32, U32, Bool));

    /// <summary>The text has the size of the server's name in bytes, but the IDL counts characters.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, string? TargetServer,
         uint TargetSessionId, byte HotKey, ushort Modifiers),
        (uint Status, bool IsOk)> Shadow =
        new(
            Interface,
            17,
            "RpcWinStationShadow",
            Parameters(ContextHandle.Ndr, U32, OptionalCountedText(MaxLongName), U32, U8, U16),
            Result);

    /// <summary>Breaks into the debugger of the server; for its developers.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, bool Kernel), (uint Status, bool IsOk)> BreakPoint =
        new(Interface, 29, "RpcWinStationBreakPoint", Parameters(ContextHandle.Ndr, U32, Bool), Result);

    /// <summary>Makes the server read its configuration from the registry again.</summary>
    public static readonly RpcOperation<ContextHandle, (uint Status, bool IsOk)> ReadRegistry =
        new(Interface, 30, "RpcWinStationReadRegistry", Parameters(ContextHandle.Ndr), Result);

    /// <summary>For Windows NT 4.0 clients. The structures in the buffer are not documented.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Length), (uint Status, byte[] Buffer, bool IsOk)> OldEnumerateProcesses =
        new(
            Interface,
            34,
            "OldRpcWinStationEnumerateProcesses",
            Parameters(ContextHandle.Ndr, Ranged(U32, 0, MaxBuffer)),
            Parameters(U32, ConformantBytes, Bool));

    /// <summary>As <see cref="OldEnumerateProcesses"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Length), (uint Status, byte[] Buffer, bool IsOk)> EnumerateProcesses =
        new(
            Interface,
            36,
            "RpcWinStationEnumerateProcesses",
            Parameters(ContextHandle.Ndr, Ranged(U32, 0, MaxBuffer)),
            Parameters(U32, ConformantBytes, Bool));

    public static readonly RpcOperation<
        (ContextHandle Server, uint ProcessId, uint ExitCode), (uint Status, bool IsOk)> TerminateProcess =
        new(Interface, 37, "RpcWinStationTerminateProcess", Parameters(ContextHandle.Ndr, U32, U32), Result);

    /// <summary>For servers before Windows Vista, and for level 0.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Level, uint Count),
        (uint Status, ServerProcess[]? Processes, bool IsOk)> GetAllProcessesLegacy =
        new(
            Interface,
            43,
            "RpcWinStationGetAllProcesses",
            Parameters(ContextHandle.Ndr, U32, Ranged(U32, 0, MaxBuffer)),
            Parameters(
                U32,
                Counted(Unique(Conformant(ServerProcess.LegacyNdr)), a => a?.Length, MaxBuffer, countFirst: true),
                Bool));

    /// <summary>
    /// The buffer of the request is room for the SID, null to ask for the size. The needed size goes both ways.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint ProcessId, DateTime? StartTime, byte[]? Room, uint NeededLength),
        (uint Status, byte[]? Sid, uint NeededLength, bool IsOk)> GetProcessSid =
        new(
            Interface,
            44,
            "RpcWinStationGetProcessSid",
            Parameters(ContextHandle.Ndr, U32, WindowsTypes.FileTime, CountedBytes(MaxLongName), U32),
            Parameters(U32, Unique(ConformantBytes), U32, Bool));

    /// <summary>The caller names the counters and the server fills them in.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, SessionCounter[] Counters),
        (uint Status, SessionCounter[] Counters, bool IsOk)> GetTermSrvCountersValue =
        new(
            Interface,
            45,
            "RpcWinStationGetTermSrvCountersValue",
            Parameters(
                ContextHandle.Ndr,
                Counted(Conformant(SessionCounter.Ndr), a => a.Length, MaxCounters, countFirst: true)),
            Parameters(U32, Conformant(SessionCounter.Ndr), Bool));

    /// <summary>Makes the server read the default security of its WinStations again.</summary>
    public static readonly RpcOperation<ContextHandle, (uint Status, bool IsOk)> ReInitializeSecurity =
        new(Interface, 46, "RpcWinStationReInitializeSecurity", Parameters(ContextHandle.Ndr), Result);

    /// <summary>
    /// The protocol is <c>tcp</c>, <c>netbios</c>, <c>ipx</c> or <c>spx</c>. The text has the size of its name in
    /// bytes, but the IDL counts characters.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, string Protocol, uint Adapter),
        (uint Status, ushort[]? Name, bool IsOk)> GetLanAdapterName =
        new(
            Interface,
            53,
            "RpcWinStationGetLanAdapterName",
            Parameters(
                ContextHandle.Ndr,
                Map(
                    Counted(Conformant(U16), a => a.Length, MaxCounters, countFirst: true),
                    WithNul,
                    units => WindowsTypes.Text(units)),
                Ranged(U32, 0, MaxLongName)),
            Parameters(
                U32, Counted(Unique(Conformant(U16)), a => a?.Length, uint.MaxValue, countFirst: true), Bool));

    /// <summary>
    /// The class is 0 for all the settings and 1 for those of the session directory; the parameter is 0.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Class, uint Parameter), (uint Status, bool IsOk)> UpdateSettings =
        new(Interface, 58, "RpcWinStationUpdateSettings", Parameters(ContextHandle.Ndr, U32, U32), Result);

    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId, bool Wait), (uint Status, bool IsOk)> ShadowStop =
        new(Interface, 59, "RpcWinStationShadowStop", Parameters(ContextHandle.Ndr, U32, Bool), Result);

    public static readonly RpcOperation<
        ContextHandle, (ContextHandle Server, uint Status, bool IsOk)> CloseServerEx =
        new(
            Interface,
            60,
            "RpcWinStationCloseServerEx",
            Parameters(ContextHandle.Ndr),
            Parameters(ContextHandle.Ndr, U32, Bool));

    /// <summary>False with the status 0 is a no; false with another status is a failure.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint SessionId), (uint Status, bool IsHelpAssistant)> IsHelpAssistantSession =
        new(Interface, 61, "RpcWinStationIsHelpAssistantSession", Parameters(ContextHandle.Ndr, U32), Result);

    /// <summary>
    /// For Windows XP and Windows Server 2003. It has no status, and the buffer is a <c>POLICY_TS_MACHINE</c>.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, byte[] Room), (byte[] Policy, bool IsOk)> GetMachinePolicy =
        new(
            Interface,
            62,
            "RpcWinStationGetMachinePolicy",
            Parameters(ContextHandle.Ndr, Counted(ConformantBytes, a => a.Length, MaxBuffer)),
            Parameters(ConformantBytes, Bool));

    /// <summary>
    /// Whether shadowing would show a session in itself. True with <c>STATUS_ACCESS_DENIED</c> is a yes, true with
    /// another status is a failure, and false is a no.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint ClientSessionId, uint TargetSessionId, string TargetServer),
        (uint Status, bool IsLoop)> CheckLoopBack =
        new(
            Interface,
            65,
            "RpcWinStationCheckLoopBack",
            Parameters(ContextHandle.Ndr, U32, U32, CountedText(MaxLongName)),
            Result);

    /// <summary>
    /// Makes the server connect to a client that waits at an address. For Windows Server 2003 and XP.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Server, uint Timeout, uint AddressType, byte[] Address),
        (uint Status, bool IsOk)> ConnectCallback =
        new(
            Interface,
            66,
            "RpcConnectCallback",
            Parameters(ContextHandle.Ndr, U32, U32, Counted(ConformantBytes, a => a.Length, 0x1000)),
            Result);

    public static readonly RpcOperation<
        (ContextHandle Server, uint Level, uint Count),
        (uint Status, uint Count, ServerProcess[]? Processes, bool IsOk)> GetAllProcesses =
        new(
            Interface,
            70,
            "RpcWinStationGetAllProcesses_NT6",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(U32, U32, Unique(Conformant(ServerProcess.Ndr)), Bool));

    /// <summary>Checks that a session directory server answers. The name has up to 64 characters.</summary>
    public static readonly RpcOperation<
        (ContextHandle Server, string Name), (uint Status, bool IsOk)> OpenSessionDirectory =
        new(
            Interface,
            75,
            "RpcWinStationOpenSessionDirectory",
            Parameters(ContextHandle.Ndr, BoundedText(65)),
            Result);
}
