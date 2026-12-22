using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.TerminalServices.LocalSessionManager;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>A session with its user.</summary>
public sealed record SessionDetails(Session Session, SessionInformation Information);

/// <summary>
/// The sessions of a server, on a connection bound to <see cref="EnumerationInterface"/> and <see cref="SessionInterface"/>
/// (<see cref="LocalSessionManager"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class TerminalServicesClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The sessions the caller may query, listeners included.</summary>
    public async Task<IReadOnlyList<Session>> GetSessionsAsync(CancellationToken cancellationToken = default)
    {
        var (handle, status) = await Rpc.CallAsync(OpenEnum, default, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(OpenEnum.Name, status);
        try
        {
            var result = await Rpc.CallAsync(GetEnumResult, (handle, 1u), cancellationToken).ConfigureAwait(false);
            RpcException.ThrowIfFailed(GetEnumResult.Name, result.Status);
            return result.Sessions ?? [];
        }
        finally
        {
            await Rpc.CloseAsync(CloseEnum, handle).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// The sessions with a user (not the listeners and the services session), with their information. Those that end in the
    /// meantime are left out.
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
        RpcException.ThrowIfFailed(GetSessionInformation.Name, status);
        return information;
    }

    public async Task<SessionType> GetSessionTypeAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        var (type, status) = await Rpc.CallAsync(GetSessionType, sessionId, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(GetSessionType.Name, status);
        return (SessionType)type;
    }

    public Task<SessionState> GetStateAsync(int sessionId, CancellationToken cancellationToken = default) =>
        WithSessionAsync(
            sessionId,
            async session =>
            {
                var (state, status) = await Rpc.CallAsync(GetState, session, cancellationToken).ConfigureAwait(false);
                RpcException.ThrowIfFailed(GetState.Name, status);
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

    /// <summary>Shows a message box in a session.</summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="title">The title.</param>
    /// <param name="message">The text.</param>
    /// <param name="style">The <c>MB_*</c> buttons and icon of <c>MessageBox</c>.</param>
    /// <param name="timeout">How long the box stays; for ever if it is zero. In seconds, rounded up.</param>
    /// <param name="wait">Whether to wait for the user's answer, or for the timeout.</param>
    /// <param name="cancellationToken">Cancels the call; the box stays.</param>
    /// <returns>
    /// The button (<c>IDOK</c>, ...), <c>IDTIMEOUT</c> (32000), or <c>IDASYNC</c> (32001) without <paramref name="wait"/>.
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
                RpcException.ThrowIfFailed(ShowMessageBox.Name, status);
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
                RpcException.ThrowIfFailed(operation.Name, status);
                return true;
            },
            cancellationToken);

    /// <summary>Runs <paramref name="action"/> with a handle to the session.</summary>
    private async Task<T> WithSessionAsync<T>(
        int sessionId, Func<ContextHandle, Task<T>> action, CancellationToken cancellationToken)
    {
        var (session, status) = await Rpc.CallAsync(OpenSession, sessionId, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(OpenSession.Name, status);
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
