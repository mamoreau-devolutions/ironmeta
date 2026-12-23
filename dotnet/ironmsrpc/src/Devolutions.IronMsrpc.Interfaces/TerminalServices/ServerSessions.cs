using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>Connects to a named pipe of the server, with the interfaces to bind there.</summary>
public delegate Task<RpcClient> PipeConnector(
    string pipe, IReadOnlyList<SyntaxId> interfaces, CancellationToken cancellationToken);

/// <summary>A process of a session.</summary>
/// <param name="Information">Its name, its ID and what it uses.</param>
/// <param name="OwnerSid">Its owner; null if the server does not say.</param>
/// <param name="Owner">The name of its owner, <c>DOMAIN\name</c>; null if the server does not know it.</param>
public sealed record SessionProcess(ProcessInformation Information, RpcSid? OwnerSid, string? Owner);

/// <summary>A session with all that the server let the caller read of it. What it did not is null.</summary>
public sealed record ServerSession
{
    public required int Id { get; init; }

    /// <summary>The name of its WinStation, such as <c>RDP-Tcp#0</c>; empty for one that is disconnected.</summary>
    public required string Name { get; init; }

    public required SessionState State { get; init; }

    /// <summary>Null if nobody is logged on.</summary>
    public string? UserName { get; init; }

    /// <summary>The domain or computer of the user.</summary>
    public string? Domain { get; init; }

    public bool? IsDesktopLocked { get; init; }

    /// <summary>In UTC, as the other times.</summary>
    public DateTime? ConnectTime { get; init; }

    public DateTime? DisconnectTime { get; init; }

    public DateTime? LogonTime { get; init; }

    /// <summary><c>null</c> too for a disconnected session: Windows Server 2025 does not say then.</summary>
    public DateTime? LastInputTime { get; init; }

    /// <summary>What the remote client says of itself, among it the name of its computer.</summary>
    public SessionClient? Client { get; init; }

    /// <summary>The address that the client connects from. Windows Server 2025 gives no port (0).</summary>
    public IPEndPoint? RemoteAddress { get; init; }

    public IReadOnlyList<SessionProcess>? Processes { get; init; }
}

/// <summary>Something that the server did not let the caller read.</summary>
/// <param name="SessionId">The session; null for something of all of them.</param>
/// <param name="Operation">What was read.</param>
/// <param name="Error">Why it was not.</param>
public sealed record SessionFailure(int? SessionId, string Operation, Exception Error);

/// <summary>The sessions of a server in one call, from the interfaces that each know a part.</summary>
/// <param name="Sessions">The sessions, without the listeners.</param>
/// <param name="Failures">
/// What could not be read: an account that is not an administrator sees less, and the pipes may be closed to it.
/// </param>
public sealed record ServerSessions(IReadOnlyList<ServerSession> Sessions, IReadOnlyList<SessionFailure> Failures)
{
    private const uint ClosedSession = 0x8007_1B6E;
    private const uint FileNotFound = 0x8007_0002;
    /// <summary>HRESULT_FROM_WIN32(ERROR_NOT_CONNECTED).</summary>
    private const uint NotConnected = 0x8007_08CA;

    /// <summary><c>nca_s_fault_invalid_tag</c>: the server cannot write the address that it does not have.</summary>
    private const uint InvalidTag = 0x1C00_0006;

    /// <summary>
    /// Reads the sessions, their times and their clients, and their processes with the names of the owners. Only a
    /// server that does not list its sessions is an error: all else is in <see cref="Failures"/>.
    /// </summary>
    /// <param name="connect">
    /// Connects to a pipe of the server, with <see cref="AuthLevel.PacketPrivacy"/>. It is called for each pipe, up to
    /// four times, one after the other, and the connections are closed at the end.
    /// </param>
    /// <param name="includeProcesses">Whether to read the processes too.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public static async Task<ServerSessions> ReadAsync(
        PipeConnector connect, bool includeProcesses = true, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connect);
        var failures = new List<SessionFailure>();
        var sessions = await ReadSessionsAsync(connect, failures, cancellationToken).ConfigureAwait(false);
        await TryAsync(failures, null, "connections", async () =>
        {
            var rpc = await connect(
                RemoteConnectionManager.Pipe, [RemoteConnectionManager.Interface], cancellationToken)
                .ConfigureAwait(false);
            await using (rpc.ConfigureAwait(false))
            {
                var client = new RemoteConnectionClient(rpc);
                for (var i = 0; i < sessions.Count; i++)
                {
                    sessions[i] = await AddConnectionAsync(client, sessions[i], failures, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            return true;
        }).ConfigureAwait(false);

        if (includeProcesses)
        {
            var processes = await TryAsync(
                failures, null, "processes", () => ReadProcessesAsync(connect, failures, cancellationToken))
                .ConfigureAwait(false);
            if (processes is not null)
            {
                sessions = [.. sessions.Select(s => s with { Processes = [.. processes[s.Id]] })];
            }
        }

        return new ServerSessions(sessions, failures);
    }

    private static async Task<List<ServerSession>> ReadSessionsAsync(
        PipeConnector connect, List<SessionFailure> failures, CancellationToken cancellationToken)
    {
        var rpc = await connect(
            LocalSessionManager.Pipe,
            [LocalSessionManager.EnumerationInterface, LocalSessionManager.SessionInterface],
            cancellationToken).ConfigureAwait(false);
        await using (rpc.ConfigureAwait(false))
        {
            var client = new TerminalServicesClient(rpc);
            var sessions = new List<ServerSession>();
            foreach (var session in await client.GetSessionsAsync(cancellationToken).ConfigureAwait(false))
            {
                if (session.State == SessionState.Listen)
                {
                    continue;
                }

                var information = await TryAsync(
                    failures,
                    session.Id,
                    "information",
                    () => client.GetSessionInformationAsync(session.Id, cancellationToken)).ConfigureAwait(false);
                if (information is null
                    && failures[^1].Error is RpcException { Status: ClosedSession or FileNotFound })
                {
                    // It ended since it was listed.
                    failures.RemoveAt(failures.Count - 1);
                    continue;
                }

                sessions.Add(new ServerSession
                {
                    Id = session.Id,
                    Name = session.Name,
                    State = session.State,
                    UserName = NullIfEmpty(information?.UserName),
                    Domain = NullIfEmpty(information?.Domain),
                    IsDesktopLocked = information?.IsDesktopLocked,
                    ConnectTime = information?.ConnectTime,
                    DisconnectTime = information?.DisconnectTime,
                    LogonTime = information?.LogonTime,
                });
            }

            return sessions;
        }
    }

    private static async Task<ServerSession> AddConnectionAsync(
        RemoteConnectionClient client,
        ServerSession session,
        List<SessionFailure> failures,
        CancellationToken cancellationToken)
    {
        if (session.UserName is not null)
        {
            // Windows has none for the services, or while nobody is logged on.
            var time = await TryAsync(failures, session.Id, "last input", async () =>
            {
                try
                {
                    return await client.GetLastInputTimeAsync(session.Id, cancellationToken).ConfigureAwait(false);
                }
                catch (RpcException e) when (e is { Error: RpcError.Status, Status: NotConnected })
                {
                    return null;
                }
            }).ConfigureAwait(false);
            session = session with { LastInputTime = time };
        }

        if (session.State is not (SessionState.Active or SessionState.Connected or SessionState.ConnectQuery
            or SessionState.Shadow))
        {
            // A session keeps nothing of a client that left. One with a client may have no user yet.
            return session;
        }

        var details = await TryAsync(
            failures,
            session.Id,
            "client",
            () => client.GetSessionClientAsync(session.Id, cancellationToken)).ConfigureAwait(false);
        var address = await TryAsync(failures, session.Id, "address", async () =>
        {
            try
            {
                return await client.GetRemoteAddressAsync(session.Id, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcException e) when (e is { Error: RpcError.Fault, Status: InvalidTag })
            {
                // The console has no remote client.
                return null;
            }
        }).ConfigureAwait(false);
        return session with { Client = details, RemoteAddress = address };
    }

    private static async Task<ILookup<int, SessionProcess>> ReadProcessesAsync(
        PipeConnector connect, List<SessionFailure> failures, CancellationToken cancellationToken)
    {
        IReadOnlyList<ServerProcess> processes;
        var rpc = await connect(WinStation.Pipe, [WinStation.Interface], cancellationToken).ConfigureAwait(false);
        await using (rpc.ConfigureAwait(false))
        {
            processes = await new WinStationClient(rpc).GetProcessesAsync(cancellationToken).ConfigureAwait(false);
        }

        var known = processes.Where(p => p.Information is not null)
            .Select(p => (Information: p.Information!, Sid: WindowsTypes.ParseSid(p.UserSid)))
            .ToList();
        var sids = known.Select(p => p.Sid).OfType<RpcSid>().Distinct().ToList();
        var names = sids.Count == 0
            ? null
            : await TryAsync(failures, null, "owners", () => ReadNamesAsync(connect, sids, cancellationToken))
                .ConfigureAwait(false);
        return known.ToLookup(
            p => p.Information.SessionId,
            p => new SessionProcess(p.Information, p.Sid, p.Sid is null ? null : names?.GetValueOrDefault(p.Sid)));
    }

    private static async Task<Dictionary<RpcSid, string>> ReadNamesAsync(
        PipeConnector connect, List<RpcSid> sids, CancellationToken cancellationToken)
    {
        var rpc = await connect(
            LocalSecurityAuthority.Pipe, [LocalSecurityAuthority.Interface], cancellationToken).ConfigureAwait(false);
        await using (rpc.ConfigureAwait(false))
        {
            var client = new LsaClient(rpc);
            var policy = await client.OpenPolicyAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            await using (policy.ConfigureAwait(false))
            {
                var names = await client.LookupSidsAsync(policy, sids, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                return sids.Zip(names).Where(n => n.Second.IsMapped)
                    .ToDictionary(n => n.First, n => n.Second.DisplayName);
            }
        }
    }

    /// <summary>The result, or its default after a failure, which is added to the list.</summary>
    private static async Task<T?> TryAsync<T>(
        List<SessionFailure> failures, int? sessionId, string operation, Func<Task<T>> read)
    {
        try
        {
            return await read().ConfigureAwait(false);
        }
        catch (Exception e) when (e is not (OperationCanceledException or OutOfMemoryException))
        {
            failures.Add(new SessionFailure(sessionId, operation, e));
            return default;
        }
    }

    private static string? NullIfEmpty(string? text) => string.IsNullOrEmpty(text) ? null : text;
}
