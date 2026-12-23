using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.TerminalServices.LocalSessionManager;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>A session with its user.</summary>
public sealed record SessionDetails(Session Session, SessionInformation Information);

/// <summary>
/// The sessions of a server, on a connection bound to <see cref="EnumerationInterface"/> and
/// <see cref="SessionInterface"/> (<see cref="LocalSessionManager"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class TerminalServicesClient(RpcClient rpc)
{
    /// <summary><c>ERROR_NO_TOKEN</c>: nobody is logged on to the session.</summary>
    private const uint NoToken = 0x8007_03F0;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// The sessions the caller may query. Windows Server 2025 leaves the listeners out:
    /// <see cref="RemoteConnectionClient.GetListenersAsync"/> has them.
    /// </summary>
    public async Task<IReadOnlyList<Session>> GetSessionsAsync(CancellationToken cancellationToken = default)
    {
        var enumeration = await OpenEnumerationAsync(cancellationToken).ConfigureAwait(false);
        await using (enumeration.ConfigureAwait(false))
        {
            return await enumeration.GetSessionsAsync(1, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Starts an enumeration, to give it filters and to read more about each session than
    /// <see cref="GetSessionsAsync"/>.
    /// </summary>
    public async Task<SessionEnumeration> OpenEnumerationAsync(CancellationToken cancellationToken = default)
    {
        var (handle, status) = await Rpc.CallAsync(OpenEnum, default, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(OpenEnum.Name, status);
        return new SessionEnumeration(Rpc, handle);
    }

    /// <summary>
    /// The IDs of the sessions that show the messages of services (<c>SF_SERVICES_SESSION_POPUP</c>, the only filter
    /// there is). Windows Server 2025 no longer has the method, and answers <c>E_NOTIMPL</c> (0x80004001).
    /// </summary>
    /// <param name="maximumCount">The most IDs to return, up to 65535.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<int>> GetSessionIdsAsync(
        int maximumCount = (int)MaxSessionIds, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maximumCount);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maximumCount, (int)MaxSessionIds);
        var (ids, status) = await Rpc
            .CallAsync(GetSessionIds, ((ushort)0, (uint)maximumCount), cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetSessionIds.Name, status);
        return ids ?? [];
    }

    /// <summary>
    /// The sessions of the server and of the virtual machines that it hosts, with their users in one call
    /// (<c>RpcGetAllSessions</c> at level 2). The names are cut after 32 characters.
    /// </summary>
    public async Task<IReadOnlyList<ExecutionEnvironment>> GetAllSessionsAsync(
        CancellationToken cancellationToken = default)
    {
        var (level, environments, status) = await Rpc.CallAsync(GetAllSessions, 2u, cancellationToken)
            .ConfigureAwait(false);
        if (TerminalServicesTypes.IsFailure(status) && level == 1)
        {
            // A server that does not have the level fails, and says which one it has.
            (_, environments, status) = await Rpc.CallAsync(GetAllSessions, 1u, cancellationToken)
                .ConfigureAwait(false);
        }

        TerminalServicesTypes.ThrowIfFailed(GetAllSessions.Name, status);
        return environments ?? [];
    }

    /// <summary>As <see cref="GetAllSessionsAsync"/>, with names of up to 256 characters.</summary>
    public async Task<IReadOnlyList<ExecutionEnvironment>> GetAllSessionsExAsync(
        CancellationToken cancellationToken = default)
    {
        var (environments, status) = await Rpc.CallAsync(GetAllSessionsEx, 1u, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetAllSessionsEx.Name, status);
        return environments ?? [];
    }

    /// <summary>
    /// The sessions with a user (not the listeners and the services session), with their information. Those that end
    /// in the meantime are left out.
    /// </summary>
    public async Task<IReadOnlyList<SessionDetails>> GetUserSessionsAsync(CancellationToken cancellationToken = default)
    {
        var details = new List<SessionDetails>();
        foreach (var session in await GetSessionsAsync(cancellationToken).ConfigureAwait(false))
        {
            if (session.State == SessionState.Listen)
            {
                continue;
            }

            SessionInformation information;
            try
            {
                information = await GetSessionInformationAsync(session.Id, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcException e) when (e.Error == RpcError.Status)
            {
                // It may have ended since it was listed.
                var sessions = await GetSessionsAsync(cancellationToken).ConfigureAwait(false);
                if (sessions.Any(s => s.Id == session.Id))
                {
                    throw;
                }

                continue;
            }

            if (!string.IsNullOrEmpty(information.UserName))
            {
                details.Add(new SessionDetails(session, information));
            }
        }

        return details;
    }

    /// <summary>The user and the times of a session.</summary>
    public async Task<SessionInformation> GetSessionInformationAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var (information, status) = await Rpc.CallAsync(GetSessionInformation, sessionId, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetSessionInformation.Name, status);
        return information;
    }

    public async Task<SessionType> GetSessionTypeAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        var (type, status) = await Rpc.CallAsync(GetSessionType, sessionId, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetSessionType.Name, status);
        return (SessionType)type;
    }

    /// <summary>The user, the times, the lock and the protocol counters of a session.</summary>
    public async Task<ExtendedSessionInformation> GetExtendedSessionInformationAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var (information, status) = await Rpc.CallAsync(GetSessionInformationEx, (sessionId, 1u), cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetSessionInformationEx.Name, status);
        return information;
    }

    /// <summary>The user of a session; empty if there is none.</summary>
    public Task<(string UserName, string Domain)> GetUserNameAsync(
        int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var (user, domain, status) = await Rpc.CallAsync(GetUserName, session, cancellationToken)
                    .ConfigureAwait(false);
                if (status == NoToken)
                {
                    return ("", "");
                }

                TerminalServicesTypes.ThrowIfFailed(GetUserName.Name, status);
                return (user ?? "", domain ?? "");
            },
            cancellationToken);

    /// <summary>The WinStation of a session, such as <c>RDP-Tcp#3</c>.</summary>
    public Task<string> GetTerminalNameAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var (name, status) = await Rpc.CallAsync(GetTerminalName, session, cancellationToken)
                    .ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(GetTerminalName.Name, status);
                return name ?? "";
            },
            cancellationToken);

    public Task<SessionTimes> GetTimesAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var times = await Rpc.CallAsync(GetTimes, session, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(GetTimes.Name, times.Status);
                return new SessionTimes(times.Connect, times.Disconnect, times.Logon);
            },
            cancellationToken);

    /// <summary>
    /// The ID that ties the events of a session together, since Windows 11 version 22H2.
    /// </summary>
    public Task<Guid> GetActivityIdAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var (id, status) = await Rpc.CallAsync(GetActivityId, session, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(GetActivityId.Name, status);
                return id;
            },
            cancellationToken);

    /// <summary>The counters of the server: those given, or all of them.</summary>
    public async Task<IReadOnlyList<SessionCounter>> GetCountersAsync(
        IEnumerable<SessionCounterId>? ids = null, CancellationToken cancellationToken = default)
    {
        SessionCounter[] request =
            [.. (ids ?? Enum.GetValues<SessionCounterId>()).Select(id => new SessionCounter { Id = id })];
        var (counters, status) = await Rpc.CallAsync(GetSessionCounters, request, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetSessionCounters.Name, status);
        return counters.Length == request.Length
            ? counters
            : throw new WireFormatException($"{counters.Length} counters for a request of {request.Length}");
    }

    /// <summary>How many sessions have a user.</summary>
    public async Task<LoggedOnCount> GetLoggedOnCountAsync(CancellationToken cancellationToken = default)
    {
        var (users, devices, status) = await Rpc.CallAsync(GetLoggedOnCount, default, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetLoggedOnCount.Name, status);
        return new LoggedOnCount(users, devices);
    }

    public Task<SessionState> GetStateAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var (state, status) = await Rpc.CallAsync(GetState, session, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(GetState.Name, status);
                return (SessionState)state;
            },
            cancellationToken);

    /// <summary>
    /// Whether the desktop of a session is locked. The server answers no for a session that it fails to query, too.
    /// </summary>
    public Task<bool> IsDesktopLockedAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session => await Rpc.CallAsync(IsSessionDesktopLocked, session, cancellationToken)
                .ConfigureAwait(false) == 0,
            cancellationToken);

    /// <summary>Logs off a session. The server does it after it answered.</summary>
    public Task LogoffAsync(int sessionId, CancellationToken cancellationToken = default) =>
        ActAsync(Logoff, sessionId, cancellationToken);

    /// <summary>Disconnects the client of a session, which goes on.</summary>
    public Task DisconnectAsync(int sessionId, CancellationToken cancellationToken = default) =>
        ActAsync(Disconnect, sessionId, cancellationToken);

    /// <summary>Connects the client of a session to another session.</summary>
    /// <param name="sessionId">The session to connect, which becomes active.</param>
    /// <param name="targetSessionId">
    /// The session whose client goes over to it, and which is disconnected. Without a client the call fails with
    /// 0x80071B9D.
    /// </param>
    /// <param name="password">
    /// The password of the user of <paramref name="sessionId"/>; empty when that is the caller too. Windows does not
    /// check it for an administrator who connects two sessions of the same user.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the client may have gone over.</param>
    /// <exception cref="InvalidOperationException">
    /// There is a password and the connection does not have <see cref="Pdu.AuthLevel.PacketPrivacy"/>; nothing is sent.
    /// </exception>
    public Task ConnectAsync(
        int sessionId, int targetSessionId, string password = "", CancellationToken cancellationToken = default)
    {
        TerminalServicesTypes.CheckPassword(Rpc, password);
        return WithSessionAsync(
            sessionId,
            async session =>
            {
                var request = new ConnectSessionRequest
                {
                    Session = session,
                    TargetSessionId = targetSessionId,
                    Password = password,
                };
                var status = await Rpc.CallAsync(Connect, request, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(Connect.Name, status);
                return true;
            },
            cancellationToken);
    }

    /// <summary>Shows a message box in a session.</summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="title">The title.</param>
    /// <param name="message">The text.</param>
    /// <param name="style">The <c>MB_*</c> buttons and icon of <c>MessageBox</c>.</param>
    /// <param name="timeout">How long the box stays; for ever if it is zero. In seconds, rounded up.</param>
    /// <param name="wait">Whether to wait for the user's answer, or for the timeout.</param>
    /// <param name="cancellationToken">Cancels the call; the box stays.</param>
    /// <returns>
    /// The button (<c>IDOK</c>, ...), <c>IDTIMEOUT</c> (32000), or <c>IDASYNC</c> (32001) without
    /// <paramref name="wait"/>.
    /// </returns>
    public Task<uint> ShowMessageBoxAsync(
        int sessionId,
        string title,
        string message,
        uint style = 0,
        TimeSpan timeout = default,
        bool wait = false,
        CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var (response, status) = await Rpc.CallAsync(
                    ShowMessageBox,
                    (session, title, message, style, checked((uint)Math.Ceiling(timeout.TotalSeconds)), !wait),
                    cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(ShowMessageBox.Name, status);
                return response;
            },
            cancellationToken);

    private Task ActAsync(
        RpcOperation<ContextHandle, uint> operation, int sessionId, CancellationToken cancellationToken) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var status = await Rpc.CallAsync(operation, session, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(operation.Name, status);
                return true;
            },
            cancellationToken);

    /// <summary>Runs <paramref name="action"/> with a handle to the session.</summary>
    private async Task<T> WithSessionAsync<T>(
        int sessionId, Func<ContextHandle, Task<T>> action, CancellationToken cancellationToken)
    {
        var (session, status) = await Rpc.CallAsync(OpenSession, sessionId, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(OpenSession.Name, status);
        try
        {
            return await action(session).ConfigureAwait(false);
        }
        finally
        {
            await Rpc.CloseAsync(CloseSession, session).ConfigureAwait(false);
        }
    }
}
