using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// The terminal services of a Windows server. Each test has one kind of method, since servers do not have them all.
/// They only read, but for <see cref="ActsOnItsOwnSession"/>.
/// </summary>
public class TerminalServicesLiveTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    [SkippableFact]
    public async Task EnumeratesWithFilters()
    {
        await using var rpc = await ConnectSessionsAsync();
        var client = new TerminalServicesClient(rpc);
        await using var enumeration = await client.OpenEnumerationAsync();
        Assert.All(await enumeration.GetSessionsAsync(1), s => Assert.Equal(1u, s.Level));
        Assert.Equal(2u, (await enumeration.GetSessionsAsync(2)).Single(s => s.Id == 0).Level);
        foreach (var session in await enumeration.GetSessionsExAsync(3))
        {
            Assert.Equal(3u, session.Level);
            if (session.ProtocolData is { Length: > 0 })
            {
                _ = ProtocolStatus.Decode(session.ProtocolData);
            }
        }

        await using var filter = await client.OpenEnumerationAsync();
        await filter.FilterBySessionTypeAsync(SessionTypeIds.Services);
        await enumeration.AddFilterAsync(filter);
        Assert.Equal(0, Assert.Single(await enumeration.GetSessionsAsync()).Id);

        await using var active = await client.OpenEnumerationAsync();
        await active.FilterByStateAsync(SessionState.Active);
        Assert.All(await active.GetSessionsAsync(), s => Assert.Equal(SessionState.Active, s.State));
        await using var others = await client.OpenEnumerationAsync();
        await others.FilterByStateAsync(SessionState.Active, invert: true);
        Assert.DoesNotContain(await others.GetSessionsAsync(), s => s.State == SessionState.Active);

        await using var mine = await client.OpenEnumerationAsync();
        await mine.FilterByCallersNameAsync();
        Assert.DoesNotContain(await mine.GetSessionsAsync(), s => s.Id == 0);
    }

    [SkippableFact]
    public async Task ReadsAllSessions()
    {
        await using var rpc = await ConnectSessionsAsync();
        var client = new TerminalServicesClient(rpc);
        var sessions = (await client.GetSessionsAsync()).Select(s => s.Id).ToHashSet();
        Assert.Contains(await client.GetAllSessionsAsync(), e => e.SessionId == 0 || e.Id == 0);
        Assert.Contains(await client.GetAllSessionsExAsync(), e => sessions.Contains(e.SessionId));
        await WorksOrFailsAsync(() => client.GetSessionIdsAsync(), 0x8000_4001);
    }

    [SkippableFact]
    public async Task ReadsSessionDetails()
    {
        await using var rpc = await ConnectSessionsAsync();
        var client = new TerminalServicesClient(rpc);
        foreach (var session in (await client.GetSessionsAsync()).Where(s => s.State != SessionState.Listen))
        {
            var information = await client.GetSessionInformationAsync(session.Id);
            Assert.Equal(session.Name, await client.GetTerminalNameAsync(session.Id), ignoreCase: true);
            var (user, domain) = await client.GetUserNameAsync(session.Id);
            Assert.Equal(information.UserName ?? "", user);
            if (user.Length > 0)
            {
                Assert.Equal(information.Domain, domain);
            }

            Assert.Equal(information.LogonTime, (await client.GetTimesAsync(session.Id)).LogonTime);
            var extended = await client.GetExtendedSessionInformationAsync(session.Id);
            Assert.Equal(session.State, extended.State);
            Assert.Equal(information.LogonTime, extended.LogonTime);
            if (extended.ProtocolData is { Length: > 0 })
            {
                _ = ProtocolStatus.Decode(extended.ProtocolData);
            }
        }
    }

    [SkippableFact]
    public async Task ReadsCounters()
    {
        await using var rpc = await ConnectSessionsAsync();
        var client = new TerminalServicesClient(rpc);
        Assert.Contains(await client.GetCountersAsync(), c => c.IsValid);
        var count = await client.GetLoggedOnCountAsync();
        Assert.InRange(count.UserSessions, 0u, 10_000u);
    }

    /// <summary>Since Windows 11 version 22H2 and Windows Server 2025.</summary>
    [SkippableFact]
    public async Task ReadsActivityIds()
    {
        await using var rpc = await ConnectSessionsAsync();
        try
        {
            _ = await new TerminalServicesClient(rpc).GetActivityIdAsync(0);
        }
        catch (RpcException e) when (e.Error == RpcError.Fault)
        {
            Skip.If(true, "the server does not have the method");
        }
    }

    /// <summary>A state that the session of the services never reaches, and a registration without an event.</summary>
    [SkippableFact]
    public async Task WaitsForSessions()
    {
        await using var rpc = await ConnectNotificationsAsync();
        var client = new SessionNotificationClient(rpc);
        var timeout = TimeSpan.FromSeconds(1);
        var error = await Assert.ThrowsAsync<RpcException>(
            () => client.WaitForSessionStateAsync(0, SessionState.Disconnected, timeout).WaitAsync(Limit));
        Assert.Equal(SessionNotification.WaitTimeout, error.Status);
        var registration = await client.RegisterAsync(events: SessionEvents.Create);
        await registration.DisposeAsync();
    }

    [SkippableFact]
    public async Task ReadsConnections()
    {
        // A disconnected session has none: ERROR_NOT_CONNECTED.
        var ids = await ReadUserSessionsAsync(isActive: true);
        await using var rpc = await ConnectManagerAsync();
        var client = new RemoteConnectionClient(rpc);
        foreach (var id in ids)
        {
            _ = await client.GetConfigurationAsync(id);
            _ = await client.GetProtocolStatusAsync(id);
            Assert.NotNull((await client.GetProtocolStatusAsync(id, extended: true)).ExtendedCounters);
            _ = await client.GetProtocolLastInputTimeAsync(id);
        }
    }

    [SkippableFact]
    public async Task ReadsDriversOfConnections()
    {
        var ids = await ReadUserSessionsAsync(isActive: true);
        await using var rpc = await ConnectManagerAsync();
        var client = new RemoteConnectionClient(rpc);
        foreach (var id in ids)
        {
            var driver = await client.QuerySessionDataAsync(id, SessionDataType.DriverConfiguration);
            Assert.NotEmpty(DriverConfiguration.Decode(driver).Name);
        }
    }

    [SkippableFact]
    public async Task ReadsListeners()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            RemoteConnectionManager.Pipe,
            RemoteConnectionManager.Interface,
            AuthLevel.PacketPrivacy,
            others: RemoteConnectionListener.Interface);
        var listeners = await new RemoteConnectionClient(rpc).GetListenersAsync();
        Assert.NotEmpty(listeners);
        foreach (var listener in listeners)
        {
            Assert.Equal(listener.IsListening, await new ListenerClient(rpc).IsListeningAsync(listener.Name));
        }
    }

    [SkippableFact]
    public async Task ReadsWinStations()
    {
        await using var rpc = await ConnectWinStationsAsync();
        var client = new WinStationClient(rpc);
        await WorksOrFailsAsync(() => client.PingAsync(), 0);
        var sessions = await client.GetSessionsAsync();
        Assert.Contains(sessions, s => s.Id == 0);
        foreach (var session in sessions.Where(s => s.Name.Length > 0))
        {
            Assert.Equal(session.Name, await client.GetSessionNameAsync(session.Id), ignoreCase: true);
            Assert.Equal(session.Id, await client.GetSessionIdAsync(session.Name));
        }

        Assert.False(await client.IsHelpAssistantSessionAsync(0));
    }

    [SkippableFact]
    public async Task ReadsWinStationInformation()
    {
        var ids = await ReadUserSessionsAsync();
        await using var rpc = await ConnectWinStationsAsync();
        var client = new WinStationClient(rpc);
        foreach (var id in ids)
        {
            var information = await client.GetInformationAsync(id);
            Assert.Equal(id, information.SessionId);
            Assert.NotEmpty(information.UserName);
            Assert.NotNull(information.CurrentTime);
            _ = await client.GetSessionClientAsync(id);
            _ = await client.GetConfigurationAsync(id);
            _ = await client.IsLockedAsync(id);
        }
    }

    /// <summary>The smaller classes, on a session with a client. All of them run before the test fails.</summary>
    [SkippableFact]
    public async Task ReadsWinStationClasses()
    {
        var ids = await ReadUserSessionsAsync(isActive: true);
        await using var rpc = await ConnectWinStationsAsync();
        var client = new WinStationClient(rpc);
        var id = ids[0];
        (string Name, Func<Task> Call)[] calls =
        [
            ("transport parameters", () => client.GetTransportParametersAsync(id)),
            ("driver", () => client.GetDriverAsync(id)),
            ("transport", () => client.GetTransportAsync(id)),
            ("load", () => client.GetLoadIndicatorAsync()),
            ("locked", () => client.IsLockedAsync(id)),
            ("type", () => client.GetSessionTypeAsync(id)),
            ("activity", () => client.GetActivityIdAsync(id)),

            // ERROR_INVALID_PARAMETER is for a session without a remote client.
            ("address", () => WorksOrFailsAsync(() => client.GetRemoteAddressAsync(id), 0x8007_0057)),

            // Windows Server 2025 does not have these.
            ("create", () => WorksOrFailsAsync(() => client.GetCreateInformationAsync(id), 0x8007_0001)),
            ("video", () => WorksOrFailsAsync(() => client.GetVideoModeAsync(id), 0x8007_0001)),
            ("connection driver", () => WorksOrFailsAsync(() => client.GetConnectionDriverAsync(id), 0x8007_0001)),
            ("shadow", () => WorksOrFailsAsync(() => client.GetShadowInformationAsync(id), 0x8007_0001)),
            ("product", () => WorksOrFailsAsync(() => client.GetProductIdsAsync(id), 0x8007_0001)),
            ("idle time", () => WorksOrFailsAsync(() => client.GetIdleTimeAsync(id), 0x8007_0001)),
            ("reconnect type", () => WorksOrFailsAsync(() => client.GetLastReconnectTypeAsync(id), 0x8007_0001)),
            ("automatic", () => WorksOrFailsAsync(() => client.GetDisallowAutoReconnectAsync(id), 0x8007_0001)),
            ("load balancing", () => WorksOrFailsAsync(() => client.GetLoadBalanceTargetAsync(id), 0x8007_0001)),
            ("reconnected from", () => WorksOrFailsAsync(() => client.GetReconnectedFromIdAsync(id), 0x8007_0005)),
            ("effects", () => WorksOrFailsAsync(() => client.GetEffectsPolicyAsync(id), 0x8007_0001)),
        ];
        var failures = new List<string>();
        foreach (var (name, call) in calls)
        {
            try
            {
                await call();
            }
            catch (Exception e) when (e is RpcException or IronMeta.Core.WireFormatException)
            {
                failures.Add($"{name}: {e.Message}");
            }
        }

        Assert.Empty(failures);
    }

    [SkippableFact]
    public async Task ReadsProcessSids()
    {
        await using var rpc = await ConnectWinStationsAsync();
        var client = new WinStationClient(rpc);
        var process = (await client.GetProcessesAsync()).First(
            p => "lsass.exe".Equals(p.Information?.ImageName, StringComparison.OrdinalIgnoreCase));
        var sid = await client.GetProcessSidAsync(process.Information!.ProcessId, process.Information.StartTime!.Value);
        Assert.Equal(process.UserSid, sid);
    }

    [SkippableFact]
    public async Task ReadsLegacyProcesses()
    {
        await using var rpc = await ConnectWinStationsAsync();
        Assert.Contains(
            await new WinStationClient(rpc).GetProcessesLegacyAsync(),
            p => "lsass.exe".Equals(p.Information?.ImageName, StringComparison.OrdinalIgnoreCase));
    }

    [SkippableFact]
    public async Task ReadsWinStationCounters()
    {
        await using var rpc = await ConnectWinStationsAsync();
        Assert.Contains(await new WinStationClient(rpc).GetCountersAsync(), c => c.IsValid);
    }

    /// <summary>All of it at once, over the four pipes.</summary>
    [SkippableFact]
    public async Task ReadsServerSessions()
    {
        var (sessions, failures) = await ServerSessions.ReadAsync((pipe, interfaces, _) => LiveServer.ConnectPipeAsync(
            pipe, interfaces[0], AuthLevel.PacketPrivacy, others: [.. interfaces.Skip(1)]));
        Assert.Empty(failures.Select(f => $"{f.SessionId} {f.Operation}: {f.Error.Message}"));
        var services = Assert.Single(sessions, s => s.Id == 0);
        Assert.Null(services.UserName);
        var system = services.Processes!.First(p => p.Information.ImageName == "lsass.exe");
        Assert.Equal("S-1-5-18", system.OwnerSid?.ToString());
        Assert.NotNull(system.Owner);
        foreach (var session in sessions.Where(s => s.UserName is not null))
        {
            Assert.NotNull(session.LogonTime);
            var user = $@"\{session.UserName}";
            Assert.Contains(
                session.Processes!, p => p.Owner?.EndsWith(user, StringComparison.OrdinalIgnoreCase) == true);
            Assert.Equal(session.State == SessionState.Active, session.Client is not null);
        }
    }

    /// <summary>
    /// Shows messages in a session, disconnects it and logs it off. The session is an RDP session that was opened for
    /// this test: <c>IRONMSRPC_TEST_SESSION_CLIENT</c> has the name of its client computer, exactly, and no other
    /// session may have that name. Without the variable, nothing is done.
    /// </summary>
    [SkippableFact]
    public async Task ActsOnItsOwnSession()
    {
        var computer = LiveServer.Require("IRONMSRPC_TEST_SESSION_CLIENT");
        await using var rpc = await ConnectSessionsAsync();
        await using var manager = await ConnectManagerAsync();
        var client = new TerminalServicesClient(rpc);
        var id = await FindSessionAsync(client, manager, computer);
        Assert.Equal(SessionState.Active, await client.GetStateAsync(id));
        var logonTime = (await client.GetTimesAsync(id)).LogonTime;
        Assert.NotNull(logonTime);

        var timeout = TimeSpan.FromSeconds(2);
        Assert.Equal(32001u, await client.ShowMessageBoxAsync(id, "ironmsrpc", "Without waiting", timeout: timeout));
        var answer = client.ShowMessageBoxAsync(id, "ironmsrpc", "With a timeout", timeout: timeout, wait: true);
        Assert.Equal(32000u, await answer.WaitAsync(Limit));

        // Each wait keeps its connection busy.
        await using var waiting = await ConnectNotificationsAsync();
        await using var listening = await ConnectNotificationsAsync();
        await using var registration = await new SessionNotificationClient(listening).RegisterAsync(id);
        var disconnected = new SessionNotificationClient(waiting)
            .WaitForSessionStateAsync(id, SessionState.Disconnected, TimeSpan.FromSeconds(10));
        Assert.Equal(id, await FindSessionAsync(client, manager, computer));
        await client.DisconnectAsync(id);

        // Windows locks the session at once, and the wait misses it if that comes first.
        var missed = await Record.ExceptionAsync(() => disconnected.WaitAsync(Limit));
        Assert.True(missed is null or RpcException { Status: SessionNotification.WaitTimeout }, missed?.ToString());
        SessionEvents events;
        do
        {
            var changes = await registration.WaitAsync().WaitAsync(Limit);
            Assert.All(changes, c => Assert.Equal(id, c.SessionId));
            events = changes.Aggregate(SessionEvents.None, (all, c) => all | c.Events);
        }
        while (!events.HasFlag(SessionEvents.Disconnect));

        Assert.Equal(SessionState.Disconnected, await client.GetStateAsync(id));

        // The ID could be that of another session by now. A disconnected one has no client name any more.
        Assert.Equal(logonTime, (await client.GetTimesAsync(id)).LogonTime);
        await client.LogoffAsync(id);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        while (true)
        {
            try
            {
                _ = await client.GetStateAsync(id, limit.Token);
            }
            catch (RpcException e) when (e.Status == 0x8007_0002)
            {
                break;
            }

            await Task.Delay(500, limit.Token);
        }
    }

    /// <summary>The one connected session whose client computer has the name.</summary>
    private static async Task<int> FindSessionAsync(TerminalServicesClient client, RpcClient manager, string computer)
    {
        var found = new List<int>();
        foreach (var session in await client.GetUserSessionsAsync())
        {
            try
            {
                var details = await new RemoteConnectionClient(manager).GetSessionClientAsync(session.Session.Id);
                if (details.ComputerName == computer)
                {
                    found.Add(session.Session.Id);
                }
            }
            catch (RpcException e) when (e.Error == RpcError.Status)
            {
                // Without a client, or gone: not the one.
            }
        }

        return Assert.Single(found);
    }

    /// <summary>For what newer servers dropped: the call works, or fails with this status.</summary>
    private static async Task WorksOrFailsAsync(Func<Task> call, uint status)
    {
        try
        {
            await call();
        }
        catch (RpcException e) when (e.Error == RpcError.Status && e.Status == status)
        {
            // The server does not have it.
        }
    }

    private static Task<RpcClient> ConnectNotificationsAsync() => LiveServer.ConnectPipeAsync(
        LocalSessionManager.Pipe, SessionNotification.Interface, AuthLevel.PacketPrivacy);

    private static Task<RpcClient> ConnectSessionsAsync() => LiveServer.ConnectPipeAsync(
        LocalSessionManager.Pipe,
        LocalSessionManager.EnumerationInterface,
        AuthLevel.PacketPrivacy,
        others: LocalSessionManager.SessionInterface);

    private static Task<RpcClient> ConnectManagerAsync() => LiveServer.ConnectPipeAsync(
        RemoteConnectionManager.Pipe, RemoteConnectionManager.Interface, AuthLevel.PacketPrivacy);

    private static Task<RpcClient> ConnectWinStationsAsync() =>
        LiveServer.ConnectPipeAsync(WinStation.Pipe, WinStation.Interface, AuthLevel.PacketPrivacy);

    /// <summary>The sessions with a user, those with a client first.</summary>
    private static async Task<int[]> ReadUserSessionsAsync(bool isActive = false)
    {
        await using var rpc = await ConnectSessionsAsync();
        var sessions = (await new TerminalServicesClient(rpc).GetUserSessionsAsync())
            .Where(s => !isActive || s.Session.State == SessionState.Active).ToList();
        Skip.If(sessions.Count == 0, "no user has such a session on the server");
        return [.. sessions.OrderBy(s => s.Session.State != SessionState.Active).Select(s => s.Session.Id)];
    }
}
