using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>What happens to sessions (<c>WTS_NOTIFY_*</c>).</summary>
[Flags]
public enum SessionEvents : uint
{
    None = 0,
    Create = 0x1,
    Connect = 0x2,
    Disconnect = 0x4,
    Logon = 0x8,
    Logoff = 0x10,
    ShadowStart = 0x20,
    ShadowStop = 0x40,
    Terminate = 0x80,
    ConsoleConnect = 0x100,
    ConsoleDisconnect = 0x200,
    Lock = 0x400,
    Unlock = 0x800,

    /// <summary>The desktop is ready.</summary>
    DesktopReady = 0x1000,
    All = 0xFFFF_FFFF,
}

/// <summary><c>SESSION_CHANGE</c>: what happened to a session.</summary>
public sealed record SessionChange
{
    internal static readonly NdrType<SessionChange> Ndr = Struct<SessionChange>()
        .Field(I32, c => c.SessionId, (c, v) => c.SessionId = v)
        .Field(U32, c => (uint)c.Events, (c, v) => c.Events = (SessionEvents)v);

    public int SessionId { get; set; }

    public SessionEvents Events { get; set; }
}

/// <summary>
/// The operations of <c>TermSrvNotification</c> (MS-TSTS 3.3.4.2), on the named pipe
/// <see cref="LocalSessionManager.Pipe"/>.
/// </summary>
public static class SessionNotification
{
    /// <summary>
    /// <c>WAIT_TIMEOUT</c> as an HRESULT: what <see cref="WaitForSessionState"/> answers after its timeout.
    /// </summary>
    public const uint WaitTimeout = 0x8007_0102;

    public static readonly SyntaxId Interface = new("11899a43-2b68-4a76-92e3-a3d6ad8c26ce", 1, 0);

    /// <summary>
    /// The timeout is in milliseconds. The answer comes when the session is in the state, or after the timeout.
    /// </summary>
    public static readonly RpcOperation<(int SessionId, int State, uint Timeout), uint> WaitForSessionState =
        new(Interface, 0, "RpcWaitForSessionState", Parameters(I32, I32, U32), Parameters(U32));

    public static readonly RpcOperation<
        (int SessionId, uint Events), (ContextHandle Notification, uint Status)> RegisterAsyncNotification =
        new(
            Interface,
            1,
            "RpcRegisterAsyncNotification",
            Parameters(I32, U32),
            Parameters(ContextHandle.Ndr, U32));

    /// <summary>The answer comes when something happened.</summary>
    public static readonly RpcOperation<
        ContextHandle, (SessionChange[]? Changes, uint Status)> WaitAsyncNotification =
        new(
            Interface,
            2,
            "RpcWaitAsyncNotification",
            Parameters(ContextHandle.Ndr),
            Parameters(TerminalServicesTypes.CountedArray(SessionChange.Ndr), U32));

    public static readonly RpcOperation<
        ContextHandle, (ContextHandle Notification, uint Status)> UnRegisterAsyncNotification =
        new(
            Interface,
            3,
            "RpcUnRegisterAsyncNotification",
            Parameters(ContextHandle.Ndr),
            Parameters(ContextHandle.Ndr, U32));
}

/// <summary>
/// Waits for changes of the sessions of a server, on a connection bound to
/// <see cref="SessionNotification.Interface"/>.
/// </summary>
/// <remarks>
/// A wait is a call that the server answers late, and a server may run the calls of one connection one after the
/// other. Give the waits a connection of their own, and let only one wait run on it: another call would get its
/// answer after that wait. A wait that is canceled stops here at once, but may go on at the server, and its answer is
/// discarded. Close the connection to be sure that the server is done with it. Transports with a timeout for idle
/// connections need one longer than the wait.
/// </remarks>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class SessionNotificationClient(RpcClient rpc)
{
    /// <summary>All the sessions, for <see cref="RegisterAsync"/>.</summary>
    public const int AllSessions = -1;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// Waits until a session is in a state. The connection is busy meanwhile, and stays so for up to the timeout
    /// after a cancellation: see the remarks of the class.
    /// </summary>
    /// <remarks>
    /// Windows does not take a session with a locked desktop for an active or a disconnected one here, although an enumeration
    /// shows it so. As it locks a session that it disconnects, a wait for that often ends with the timeout:
    /// <see cref="RegisterAsync"/> tells of it always.
    /// </remarks>
    /// <param name="sessionId">
    /// The session, which is not a listener. That of the services never reaches
    /// <see cref="SessionState.Disconnected"/> here, although an enumeration shows it so.
    /// </param>
    /// <param name="state">
    /// The state, other than <see cref="SessionState.Idle"/> and <see cref="SessionState.Listen"/>.
    /// </param>
    /// <param name="timeout">
    /// The longest time that the server waits. It fails then with <see cref="SessionNotification.WaitTimeout"/>.
    /// </param>
    /// <param name="cancellationToken">Gives up on the answer.</param>
    public async Task WaitForSessionStateAsync(
        int sessionId, SessionState state, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        var request = (sessionId, (int)state, TerminalServicesTypes.ToMilliseconds(timeout));
        var status = await Rpc.CallAsync(SessionNotification.WaitForSessionState, request, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(SessionNotification.WaitForSessionState.Name, status);
    }

    /// <summary>Asks for the events of a session, or of <see cref="AllSessions"/>. This does not wait.</summary>
    public async Task<SessionEventRegistration> RegisterAsync(
        int sessionId = AllSessions,
        SessionEvents events = SessionEvents.All,
        CancellationToken cancellationToken = default)
    {
        var (handle, status) = await Rpc
            .CallAsync(SessionNotification.RegisterAsyncNotification, (sessionId, (uint)events), cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(SessionNotification.RegisterAsyncNotification.Name, status);
        return new SessionEventRegistration(Rpc, handle);
    }
}

/// <summary>
/// The events that <see cref="SessionNotificationClient.RegisterAsync"/> asked for. Dispose of it to end them.
/// </summary>
public sealed class SessionEventRegistration : IAsyncDisposable
{
    private readonly RpcClient _rpc;
    private readonly ContextHandle _handle;
    private bool _isClosed;

    internal SessionEventRegistration(RpcClient rpc, ContextHandle handle)
    {
        _rpc = rpc;
        _handle = handle;
    }

    /// <summary>
    /// Waits for the next events, for as long as it takes: only the token ends the wait, and the connection is then
    /// best closed. The connection is busy meanwhile: see the remarks of <see cref="SessionNotificationClient"/>.
    /// What belongs together may come in more than one answer: a session that is disconnected is locked too.
    /// </summary>
    public async Task<IReadOnlyList<SessionChange>> WaitAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isClosed, this);
        var (changes, status) = await _rpc
            .CallAsync(SessionNotification.WaitAsyncNotification, _handle, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(SessionNotification.WaitAsyncNotification.Name, status);
        return changes ?? [];
    }

    /// <summary>
    /// Ends the registration. After a wait that was canceled the server may not answer before that wait ends; this
    /// gives up after 10 seconds.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (!_isClosed)
        {
            _isClosed = true;
            await _rpc.CloseAsync(SessionNotification.UnRegisterAsyncNotification, _handle).ConfigureAwait(false);
        }
    }
}
