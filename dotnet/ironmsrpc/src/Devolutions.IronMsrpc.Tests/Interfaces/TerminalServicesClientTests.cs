using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>The clients of the terminal services, with <see cref="TerminalServicesServer"/>.</summary>
public class TerminalServicesClientTests
{
    private readonly TerminalServicesServer _server = new();

    [Fact]
    public async Task EnumeratesSessions()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.SessionService, _server.EnumerationService);
        var client = new TerminalServicesClient(rpc);
        Assert.Equal([0, 1, 2], (await client.GetSessionsAsync()).Select(s => s.Id));
        Assert.Equal([1, 2], (await client.GetUserSessionsAsync()).Select(s => s.Session.Id));
        await FailsAsync(TerminalServicesServer.NotImplemented, () => client.GetSessionIdsAsync());

        await using (var enumeration = await client.OpenEnumerationAsync())
        await using (var filter = await client.OpenEnumerationAsync())
        {
            // This one changes nothing, as on Windows.
            await enumeration.FilterByStateAsync(SessionState.Listen);
            Assert.Equal([0, 1, 2], (await enumeration.GetSessionsAsync()).Select(s => s.Id));
            await enumeration.FilterBySessionTypeAsync(SessionTypeIds.RegularDesktop);
            var session = (await enumeration.GetSessionsAsync()).First();
            Assert.Equal((2u, true, 1), (session.Level, session.IsFullDesktop, session.Id));

            // The type is not in the answer, even though the filter knows it.
            Assert.Equal(Guid.Empty, session.TypeId);
            Assert.Equal(2u, (await enumeration.GetSessionsAsync(3))[0].Level);
            await filter.FilterByCallersNameAsync();
            await enumeration.AddFilterAsync(filter);
            session = Assert.Single(await enumeration.GetSessionsExAsync());
            Assert.Equal((3u, "Console"), (session.Level, session.Name));
            Assert.Equal(1000u, ProtocolStatus.Decode(session.ProtocolData).Output.Bytes);
            Assert.Equal(2, _server.OpenHandles);
        }

        Assert.Equal(0, _server.OpenHandles);

        var environments = await client.GetAllSessionsAsync();
        Assert.Equal((2u, "bob", "EXAMPLE"), (environments[2].Level, environments[2].UserName, environments[2].Domain));
        environments = await client.GetAllSessionsExAsync();
        Assert.Equal([null, "alice", "bob", null], environments.Select(e => e.UserName));
    }

    [Fact]
    public async Task TakesTheLevelOfAnOldServer()
    {
        var server = new TerminalServicesServer { IsOld = true };
        await using var rpc = await TestServer.ConnectAsync(server.EnumerationService);
        var client = new TerminalServicesClient(rpc);
        Assert.Equal([0, 1], await client.GetSessionIdsAsync(2));
        var environments = await client.GetAllSessionsAsync();
        Assert.Equal((1u, "Console"), (environments[1].Level, environments[1].SessionName));
    }

    [Fact]
    public async Task ReadsSessions()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.SessionService, _server.EnumerationService);
        var client = new TerminalServicesClient(rpc);
        Assert.Equal(("alice", "EXAMPLE"), await client.GetUserNameAsync(1));
        Assert.Equal(("", ""), await client.GetUserNameAsync(0));
        Assert.Equal("Console", await client.GetTerminalNameAsync(1));
        Assert.Equal(SessionState.Listen, await client.GetStateAsync(65536));
        Assert.Equal(SessionType.Services, await client.GetSessionTypeAsync(0));
        Assert.False(await client.IsDesktopLockedAsync(1));
        Assert.True(await client.IsDesktopLockedAsync(2));
        Assert.Equal("alice", (await client.GetSessionInformationAsync(1)).UserName);
        Assert.Equal(
            new SessionTimes(TerminalServicesServer.Now.AddHours(-2), null, TerminalServicesServer.Now.AddHours(-1)),
            await client.GetTimesAsync(1));
        Assert.Equal(TerminalServicesServer.Activity, await client.GetActivityIdAsync(1));
        Assert.Equal(new LoggedOnCount(2, 0), await client.GetLoggedOnCountAsync());

        var information = await client.GetExtendedSessionInformationAsync(2);
        Assert.Equal(("bob", SessionLockState.Locked), (information.UserName, information.LockState));
        Assert.Equal(TerminalServicesServer.Now, information.LastInputTime);
        Assert.Equal([7, 8], ProtocolStatus.Decode(information.ProtocolData).ExtendedCounters!);

        var counters = await client.GetCountersAsync();
        Assert.Equal(12, counters.Count);
        Assert.Equal((true, 4u), (counters[0].IsValid, counters[0].Value));
        Assert.False(counters[^1].IsValid);
        Assert.Equal(2u, Assert.Single(await client.GetCountersAsync([SessionCounterId.CurrentActiveSessions])).Value);
        Assert.Equal(0, _server.OpenHandles);

        await FailsAsync(TerminalServicesServer.NotFound, () => client.GetUserNameAsync(9));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetExtendedSessionInformationAsync(9));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetSessionTypeAsync(9));
    }

    [Fact]
    public async Task ActsOnSessions()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.SessionService, _server.EnumerationService);
        var client = new TerminalServicesClient(rpc);
        Assert.Equal(1u, await client.ShowMessageBoxAsync(1, "Title", "Text", wait: true));
        Assert.Equal(32001u, await client.ShowMessageBoxAsync(1, "Title", "More"));
        Assert.Equal(
            32000u, await client.ShowMessageBoxAsync(1, "Title", "Last", timeout: TimeSpan.FromSeconds(1), wait: true));
        Assert.Equal(["Title: Text", "Title: More", "Title: Last"], _server.Session(1).Log);
        await client.DisconnectAsync(1);
        Assert.Equal(SessionState.Disconnected, _server.Session(1).State);

        // Without a password, no protection is needed. A success is not always 0: this one is 1, and a log-off
        // 0x10000000.
        await FailsAsync(TerminalServicesServer.NoClient, () => client.ConnectAsync(2, 1));
        await client.ConnectAsync(1, 2);
        Assert.Equal(SessionState.Active, _server.Session(1).State);
        Assert.Equal(SessionState.Disconnected, _server.Session(2).State);
        await client.LogoffAsync(1);
        Assert.DoesNotContain(_server.Sessions, s => s.Id == 1);
        await FailsAsync(TerminalServicesServer.NotFound, () => client.LogoffAsync(1));
        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>A password only goes out encrypted, and no error shows it.</summary>
    [Fact]
    public async Task ProtectsPasswords()
    {
        const string Password = "bob's";
        await using (var rpc = await TestServer.ConnectAsync(_server.SessionService, _server.WinStationService))
        {
            var sessions = new TerminalServicesClient(rpc);
            var stations = new WinStationClient(rpc);
            var configuration = new WinStationConfiguration { User = new UserConfiguration { Password = Password } };
            Func<Task>[] calls =
            [
                () => sessions.ConnectAsync(2, 1, Password),
                () => stations.ConnectAsync(2, 1, Password),
                () => stations.SetConfigurationAsync(2, configuration),
            ];
            foreach (var call in calls)
            {
                var error = await Assert.ThrowsAsync<InvalidOperationException>(call);
                Assert.DoesNotContain(Password, error.ToString(), StringComparison.Ordinal);
            }

            Assert.Equal("", _server.Session(2).Configuration.User.Password);
            Assert.Equal(SessionState.Active, _server.Session(1).State);
        }

        var options = new RpcServerOptions
        {
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Accounts = [EchoService.Alice],
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(LocalSessionManager.SessionInterface, WinStation.Interface);
        await using var secure = await TestServer.ConnectAsync(
            new RpcServer([_server.SessionService, _server.WinStationService], options),
            TestServer.Authenticated(config));
        var client = new TerminalServicesClient(secure);
        await client.ConnectAsync(2, 1, Password);
        var failure = await FailsAsync(
            TerminalServicesServer.HAccessDenied, () => client.ConnectAsync(2, 1, "wrong password"));
        Assert.DoesNotContain("wrong password", failure.ToString(), StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentException>(() => client.ConnectAsync(2, 1, "a\0b"));

        var winStations = new WinStationClient(secure);
        await winStations.ConnectAsync(1, 2, "alice's");
        Assert.Equal(SessionState.Active, _server.Session(1).State);
        failure = await FailsAsync(
            TerminalServicesServer.HAccessDenied, () => winStations.ConnectAsync(2, 1, "wrong password"));
        Assert.DoesNotContain("wrong password", failure.ToString(), StringComparison.Ordinal);
        await winStations.SetConfigurationAsync(
            2, new WinStationConfiguration { User = new UserConfiguration { Password = Password } });
        Assert.Equal(Password, _server.Session(2).Configuration.User.Password);
    }

    [Fact]
    public async Task WaitsForStates()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.NotificationService);
        var client = new SessionNotificationClient(rpc);
        var wait = client.WaitForSessionStateAsync(1, SessionState.Disconnected, EchoService.Limit);
        await Task.Delay(50);
        Assert.False(wait.IsCompleted);
        _server.Session(1).State = SessionState.Disconnected;
        await wait.WaitAsync(EchoService.Limit);
        await FailsAsync(
            SessionNotification.WaitTimeout,
            () => client.WaitForSessionStateAsync(2, SessionState.Disconnected, TimeSpan.FromMilliseconds(20)));
    }

    [Fact]
    public async Task WaitsForChanges()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.NotificationService);
        var client = new SessionNotificationClient(rpc);
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.RegisterAsync(9));
        await using (var registration = await client.RegisterAsync(events: SessionEvents.Logon | SessionEvents.Logoff))
        {
            var wait = registration.WaitAsync();
            _server.Changes.Writer.TryWrite(new SessionChange { SessionId = 1, Events = SessionEvents.Lock });
            await Task.Delay(50);
            Assert.False(wait.IsCompleted);
            var change = new SessionChange { SessionId = 3, Events = SessionEvents.Logon };
            _server.Changes.Writer.TryWrite(change);
            Assert.Equal([change], await wait.WaitAsync(EchoService.Limit));

            // The wait that nobody wants any more ends here at once.
            using var source = new CancellationTokenSource(50);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => registration.WaitAsync(source.Token).WaitAsync(EchoService.Limit));

            // It goes on at the server, whose next answer is for it, and the connection is of use again after it.
            _server.Changes.Writer.TryWrite(change);
        }

        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>As Windows does: the disconnection, and then the lock.</summary>
    [Fact]
    public async Task HearsOfDisconnections()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.NotificationService);
        await using var acting = await TestServer.ConnectAsync(_server.SessionService);
        await using var registration = await new SessionNotificationClient(rpc).RegisterAsync(2);
        var wait = registration.WaitAsync();
        await new TerminalServicesClient(acting).DisconnectAsync(2);
        Assert.Equal(
            [new SessionChange { SessionId = 2, Events = SessionEvents.Disconnect }],
            await wait.WaitAsync(EchoService.Limit));
        Assert.Equal(
            [new SessionChange { SessionId = 2, Events = SessionEvents.Lock }],
            await registration.WaitAsync().WaitAsync(EchoService.Limit));
    }

    [Fact]
    public async Task ReadsConnections()
    {
        _server.Session(2).Configuration = new WinStationConfiguration
        {
            Comment = "a comment",
            User = new UserConfiguration { UserName = "bob" },
        };
        await using var rpc = await TestServer.ConnectAsync(_server.ConnectionService);
        var client = new RemoteConnectionClient(rpc);
        Assert.Equal("LAPTOP", (await client.GetSessionClientAsync(2)).ComputerName);
        Assert.Equal(TerminalServicesServer.Now, await client.GetLastInputTimeAsync(2));
        Assert.Equal(_server.Session(2).RemoteAddress, await client.GetRemoteAddressAsync(2));
        Assert.Equal(_server.Session(2).Configuration, await client.GetConfigurationAsync(2));
        Assert.Null((await client.GetProtocolStatusAsync(2)).ExtendedCounters);
        Assert.Equal([7, 8], (await client.GetProtocolStatusAsync(2, extended: true)).ExtendedCounters!);
        var (status, time) = await client.GetProtocolLastInputTimeAsync(2);
        Assert.Equal((20u, TerminalServicesServer.Now), (status.Input.Bytes, time));
        Assert.Equal(
            [("RDP-Tcp", true), ("Other", false)],
            (await client.GetListenersAsync()).Select(l => (l.Name, l.IsListening)));
        var driver = await client.QuerySessionDataAsync(2, SessionDataType.DriverConfiguration);
        Assert.Equal("RDP 8.0", DriverConfiguration.Decode(driver).Name);
        Assert.Equal(2, (await client.QuerySessionDataAsync(2, SessionDataType.DeviceId)).Length);

        await FailsAsync(TerminalServicesServer.NoCertificates, () => client.GetUserCertificatesAsync(2));
        await FailsAsync(
            TerminalServicesServer.HInvalidParameter, () => client.QuerySessionDataAsync(2, SessionDataType.License));
        await FailsAsync(
            TerminalServicesServer.NotImplemented, () => client.QuerySessionDataAsync(2, SessionDataType.Module));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetConfigurationAsync(9));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetProtocolLastInputTimeAsync(9));
    }

    /// <summary>What the document has, and Windows Server 2025 does not.</summary>
    [Fact]
    public async Task ReadsConnectionsOfOldServers()
    {
        var server = new TerminalServicesServer { IsOld = true };
        await using var rpc = await TestServer.ConnectAsync(server.ConnectionService);
        var client = new RemoteConnectionClient(rpc);
        var (count, certificates) = await client.GetUserCertificatesAsync(2);
        Assert.Equal(1u, count);
        Assert.Equal([0x30, 0], certificates);
        Assert.Equal([1, 2], await client.QuerySessionDataAsync(2, SessionDataType.VirtualChannel, [1, 2]));
    }

    [Fact]
    public async Task ControlsListeners()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.ListenerService);
        var client = new ListenerClient(rpc);
        Assert.True(await client.IsListeningAsync("RDP-Tcp"));
        await client.StopAsync("RDP-Tcp");
        Assert.False(await client.IsListeningAsync("RDP-Tcp"));
        await client.StartAsync("RDP-Tcp");
        Assert.True(_server.Listeners["RDP-Tcp"]);
        await FailsAsync(TerminalServicesServer.UnknownListener, () => client.StopAsync("None"));
        Assert.Equal(0, _server.OpenHandles);
    }

    [Fact]
    public async Task ReadsAddressesAndShadows()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.VirtualIpService, _server.EnvironmentService);
        var addresses = new VirtualIpClient(rpc);
        var address = await addresses.GetSessionIPAsync(1);
        Assert.Equal((1u, IPAddress.Parse("192.0.2.50")), (address.SessionId, address.Address));
        Assert.Equal([2, 0, 0, 0, 0, 1], address.PhysicalAddress);
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => addresses.GetSessionIPAsync(9));

        var client = new SessionEnvironmentClient(rpc);
        var invitation = await client.ShadowAsync(1, ShadowControl.TakeControl);
        Assert.Equal(new ShadowInvitation(ShadowResponse.Allow, "<E C=\"11\"/>"), invitation);
        Assert.DoesNotContain("<E", invitation.ToString(), StringComparison.Ordinal);
        Assert.Equal(new ShadowInvitation(ShadowResponse.Decline, ""), await client.ShadowAsync(2));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.ShadowAsync(9));
    }

    [Fact]
    public async Task ReadsWinStations()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.WinStationService);
        var client = new WinStationClient(rpc);
        var sessions = await client.GetSessionsAsync();
        Assert.Equal(["Services", "Console", "RDP-Tcp#0", "RDP-Tcp"], sessions.Select(s => s.Name));
        Assert.Equal(65536, sessions[^1].Id);
        Assert.Equal(2, await client.GetSessionIdAsync("RDP-Tcp#0"));
        Assert.Equal("RDP-Tcp#0", await client.GetSessionNameAsync(2));
        Assert.True(await client.IsHelpAssistantSessionAsync(2));
        Assert.False(await client.IsHelpAssistantSessionAsync(1));
        Assert.True(await client.IsLoopBackAsync(1, 2, "loop"));
        Assert.False(await client.IsLoopBackAsync(1, 2, "other"));
        Assert.Equal(4u, Assert.Single(await client.GetCountersAsync([SessionCounterId.TotalSessions])).Value);

        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetSessionIdAsync("None"));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetSessionNameAsync(9));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.IsHelpAssistantSessionAsync(9));
        await FailsAsync(0xC00A_002B, () => client.IsLoopBackAsync(1, 2, "error"));
        Assert.Equal(0, _server.OpenHandles);
    }

    [Fact]
    public async Task ReadsWinStationInformation()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.WinStationService);
        var client = new WinStationClient(rpc);
        Assert.Equal(new WinStationConfiguration(), await client.GetConfigurationAsync(2));
        var none = new TransportParameters { Class = TransportClass.None };
        Assert.Equal(none, await client.GetTransportParametersAsync(2));
        var transport = await client.GetTransportAsync(2);
        Assert.Equal((2u, "", none), (transport.Flags, transport.Name, transport.Parameters));
        Assert.Equal("RDP 8.0", (await client.GetDriverAsync(2)).Name);
        Assert.Equal("LAPTOP", (await client.GetSessionClientAsync(2)).ComputerName);
        var information = await client.GetInformationAsync(2);
        Assert.Equal(("bob", SessionState.Active), (information.UserName, information.State));
        Assert.Equal((TerminalServicesServer.Now, 1000u), (information.CurrentTime, information.Status.Output.Bytes));
        Assert.Equal(9u, (await client.GetLoadIndicatorAsync()).RemainingSessions);
        Assert.Equal(_server.Session(2).RemoteAddress, await client.GetRemoteAddressAsync(2));
        Assert.True(await client.IsLockedAsync(2));
        Assert.Equal(SessionType.Listener, await client.GetSessionTypeAsync(65536));
        Assert.Equal(TerminalServicesServer.Activity, await client.GetActivityIdAsync(2));
        Assert.Equal(
            1224, (await client.QueryInformationAsync(2, WinStationClass.InformationEx, new byte[1224])).Length);

        await FailsAsync(
            TerminalServicesServer.WrongSize, () => client.QueryInformationAsync(2, WinStationClass.InformationEx, []));
        await FailsAsync(TerminalServicesServer.InvalidFunction, () => client.GetCreateInformationAsync(2));
        await FailsAsync(TerminalServicesServer.HAccessDenied, () => client.GetUserTokenAsync(2, 4, 5));
        await FailsAsync(TerminalServicesServer.HInvalidParameter, () => client.GetRemoteAddressAsync(1));
        await FailsAsync(
            TerminalServicesServer.NotSupported, () => client.QueryInformationAsync(2, WinStationClass.Modules, []));
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.GetInformationAsync(9));
        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>The classes that Windows Server 2025 no longer answers.</summary>
    [Fact]
    public async Task ReadsWinStationInformationOfOldServers()
    {
        var server = new TerminalServicesServer { IsOld = true };
        await using var rpc = await TestServer.ConnectAsync(server.WinStationService);
        var client = new WinStationClient(rpc);
        Assert.Equal(new WinStationCreateInformation(true, 5), await client.GetCreateInformationAsync(2));
        Assert.Equal(server.Session(2).Transport, await client.GetTransportParametersAsync(2));
        Assert.Equal(3389u, (await client.GetTransportAsync(2)).Port);
        Assert.Equal(new UserTokenHandle(4, 5, 0x1234), await client.GetUserTokenAsync(2, 4, 5));
        Assert.Equal(new VideoMode(1920, 1080, 8), await client.GetVideoModeAsync(2));
        Assert.Equal("none", (await client.GetConnectionDriverAsync(2)).Name);
        Assert.Equal(ShadowState.Shadowed, (await client.GetShadowInformationAsync(2)).State);
        Assert.Equal("12345", (await client.GetProductIdsAsync(2)).ProductId);
        Assert.Null(await client.GetRemoteAddressAsync(1));
        Assert.Equal(TimeSpan.FromMinutes(3), await client.GetIdleTimeAsync(2));
        Assert.Equal(ReconnectType.Automatic, await client.GetLastReconnectTypeAsync(2));
        Assert.False(await client.GetDisallowAutoReconnectAsync(2));
        Assert.Null(await client.GetLoadBalanceTargetAsync(2));
        Assert.Equal(7, await client.GetReconnectedFromIdAsync(2));
        Assert.Equal(3u, await client.GetEffectsPolicyAsync(2));

        // A class without a type here, and the buffer that the server wants.
        Assert.Equal(
            [1, 2, 3, 4, 5, 6, 7, 8], await client.QueryInformationAsync(2, WinStationClass.VirtualData, new byte[20]));
        Assert.Equal(5000, (await client.QueryInformationAsync(2, WinStationClass.InformationEx, [])).Length);

        await FailsAsync(
            TerminalServicesServer.InvalidClass, () => client.QueryInformationAsync(2, WinStationClass.Printer, []));
        await FailsAsync(
            TerminalServicesServer.InvalidClass, () => client.GetTransportParametersAsync(2, TransportClass.Async));
        Assert.Equal(0, server.OpenHandles);
    }

    [Fact]
    public async Task SetsWinStationInformation()
    {
        var server = new TerminalServicesServer { IsOld = true };
        await using var rpc = await TestServer.ConnectAsync(server.WinStationService);
        var client = new WinStationClient(rpc);
        var configuration = new WinStationConfiguration { Comment = "new" };
        await client.SetConfigurationAsync(2, configuration);
        Assert.Equal(configuration, server.Session(2).Configuration);
        var transport = new TransportParameters
        {
            Class = TransportClass.Network,
            Network = new NetworkTransport(1, "x", 0),
        };
        await client.SetTransportParametersAsync(2, transport);
        Assert.Equal(transport, await client.GetTransportParametersAsync(2));
        await client.SetLockedAsync(2, false);
        Assert.False(server.Session(2).IsLocked);
        await client.SetDisallowAutoReconnectAsync(2, true);
        Assert.True(await client.GetDisallowAutoReconnectAsync(2));
        await client.SetTraceAsync(2, new TraceSettings { FileName = "a.log" });
        await client.SetTraceAsync(2, new TraceSettings { FileName = "b.log" }, system: true);
        await client.BeepAsync(2, 0x30);
        await client.SendSecureAttentionAsync(2);
        await client.SendClientDataAsync(2, new ClientData { Name = "CLIP", Data = [1] });
        Assert.Equal(["Trace a.log", "SystemTrace b.log", "beep 48", "attention", "data CLIP"], server.Session(2).Log);
        await FailsAsync(
            TerminalServicesServer.InvalidClass, () => client.SetInformationAsync(2, WinStationClass.Printer, []));
        await FailsAsync(TerminalServicesServer.InvalidClass, () => client.BeepAsync(9));
    }

    [Fact]
    public async Task ActsOnWinStations()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.WinStationService);
        var client = new WinStationClient(rpc);
        await client.RenameAsync("RDP-Tcp#0", "RDP-Tcp#5");
        Assert.Equal("RDP-Tcp#5", _server.Session(2).Name);
        Assert.Equal(1u, await client.SendMessageAsync(2, "Title", "Text", wait: true));
        Assert.Equal(32001u, await client.SendMessageAsync(2, "Title", "More"));
        Assert.Equal(
            32000u, await client.SendMessageAsync(2, "Title", "Last", timeout: TimeSpan.FromSeconds(1), wait: true));
        Assert.Equal(["Title: Text", "Title: More", "Title: Last"], _server.Session(2).Log);
        await client.DisconnectAsync(2);
        Assert.Equal(SessionState.Disconnected, _server.Session(2).State);
        await FailsAsync(TerminalServicesServer.NoClient, () => client.ConnectAsync(1, 2));
        await client.ConnectAsync(2, 1);
        Assert.Equal(
            (SessionState.Disconnected, SessionState.Active), (_server.Session(1).State, _server.Session(2).State));
        await client.DisconnectAsync(2);
        Assert.Equal(SessionState.Disconnected, _server.Session(2).State);
        await client.ResetAsync(2);
        await FailsAsync(TerminalServicesServer.NoSuchSession, () => client.ResetAsync(2));
        await client.ShutdownAsync(ShutdownActions.Reboot);
        await client.BreakPointAsync(-2, kernel: true);
        await client.ConnectCallbackAsync(IPEndPoint.Parse("192.0.2.7:3389"));
        await client.OpenSessionDirectoryAsync("BROKER");
        Assert.Equal(
            [
                "shutdown Reboot", "break -2 True", "callback 2 0D3DC00002070000000000000000", "directory BROKER",
            ],
            _server.Log);
        await Assert.ThrowsAsync<ArgumentException>(() => client.ConnectCallbackAsync(IPEndPoint.Parse("[::1]:3389")));
        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>The methods that Windows dropped: false, without a reason.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ActsOnOldServers(bool isOld)
    {
        var server = new TerminalServicesServer { IsOld = isOld };
        await using var rpc = await TestServer.ConnectAsync(server.WinStationService);
        var client = new WinStationClient(rpc);
        Func<Task>[] calls =
        [
            () => client.PingAsync(),
            () => client.ShadowAsync(1, 2, "SERVER"),
            () => client.StopShadowAsync(2),
            () => client.ReadRegistryAsync(),
            () => client.ReInitializeSecurityAsync(),
            () => client.UpdateSettingsAsync(sessionDirectory: true),
            async () => Assert.Equal("All adapters", await client.GetLanAdapterNameAsync()),
            async () => Assert.Equal(5728, (await client.GetMachinePolicyAsync()).Length),
        ];
        foreach (var call in calls)
        {
            if (isOld)
            {
                await call();
            }
            else
            {
                Assert.EndsWith("is not supported by the server", (await FailsAsync(0, call)).Message);
            }
        }

        Assert.Equal(isOld ? ["shadow from 1 SERVER 106 2", "shadow stop"] : [], server.Session(2).Log);
        Assert.Equal(isOld ? ["registry", "security", "settings 1"] : [], server.Log);
        if (isOld)
        {
            Assert.Equal(100, (await client.EnumerateProcessesAsync(100)).Length);
            await FailsAsync(
                TerminalServicesServer.InvalidParameter, () => client.GetLanAdapterNameAsync(0, "ipx"));
        }

        Assert.Equal(0, server.OpenHandles);
    }

    [Fact]
    public async Task ReadsProcesses()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.WinStationService);
        var client = new WinStationClient(rpc);
        Assert.Equal([null, "notepad.exe"], (await client.GetProcessesAsync()).Select(p => p.Information!.ImageName));
        Assert.Equal(
            [null, "notepad.exe"], (await client.GetProcessesLegacyAsync()).Select(p => p.Information!.ImageName));
        Assert.Equal(TerminalServicesServer.Sid, await client.GetProcessSidAsync(1234, TerminalServicesServer.Now));
        await FailsAsync(TerminalServicesServer.OldProcessList, () => client.EnumerateProcessesAsync(100));
        await FailsAsync(TerminalServicesServer.OldProcessList, () => client.EnumerateProcessesAsync(100, old: true));

        // Another process has the ID now.
        await FailsAsync(
            TerminalServicesServer.AccessDenied,
            () => client.GetProcessSidAsync(1234, TerminalServicesServer.Now.AddSeconds(1)));
        await client.TerminateProcessAsync(1234);
        await FailsAsync(TerminalServicesServer.InvalidParameter, () => client.TerminateProcessAsync(1234));
        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>A SID that is longer than those of Windows today.</summary>
    [Fact]
    public async Task ReadsLongSids()
    {
        byte[] sid = [1, 30, .. new byte[6 + (4 * 30)]];
        _server.Processes[1].UserSid = sid;
        await using var rpc = await TestServer.ConnectAsync(_server.WinStationService);
        Assert.Equal(sid, await new WinStationClient(rpc).GetProcessSidAsync(1234, TerminalServicesServer.Now));
    }

    [Fact]
    public async Task WaitsForSystemEvents()
    {
        await using var rpc = await TestServer.ConnectAsync(_server.WinStationService);
        var client = new WinStationClient(rpc);
        await using (var events = await client.OpenEventsAsync())
        {
            var wait = events.WaitAsync();
            await Task.Delay(50);
            Assert.False(wait.IsCompleted);
            _server.Changes.Writer.TryWrite(new SessionChange { SessionId = 1, Events = SessionEvents.Logon });
            Assert.Equal(SystemEvents.Logon, await wait.WaitAsync(EchoService.Limit));
            await events.ClearAsync();
            using var source = new CancellationTokenSource(50);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => events.WaitAsync(cancellationToken: source.Token).WaitAsync(EchoService.Limit));
            _server.Changes.Writer.TryWrite(new SessionChange { SessionId = 1, Events = SessionEvents.Logoff });
        }

        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>What a server says about its own answers is not believed.</summary>
    [Fact]
    public async Task RefusesWrongAnswers()
    {
        await MalformedAsync(
            WinStation.Enumerate,
            (0u, 1u, new byte[76], 0u, true),
            c => c.GetSessionsAsync());
        await MalformedAsync(
            WinStation.Enumerate,
            (0u, uint.MaxValue, new byte[76], 1u, true),
            c => c.GetSessionsAsync());
        await MalformedAsync(
            WinStation.GetAllProcesses, (0, 5, [new ServerProcess()], true), c => c.GetProcessesAsync());
        await MalformedAsync(WinStation.GetTermSrvCountersValue, (0, [], true), c => c.GetCountersAsync());
        await MalformedAsync(
            WinStation.GetProcessSid, (0, [1, 9, 0, 0, 0, 0, 0, 5], 8, true),
            c => c.GetProcessSidAsync(1, TerminalServicesServer.Now));
        await MalformedAsync(
            WinStation.GetProcessSid, (0, null, 0, true), c => c.GetProcessSidAsync(1, TerminalServicesServer.Now));
        await MalformedAsync(WinStation.QueryInformation, (0, null, 0, true), c => c.GetInformationAsync(1));
        await MalformedAsync(WinStation.QueryInformation, (0, null, 0, true), c => c.IsLockedAsync(1));
        await MalformedAsync(WinStation.QueryInformation, (0, [], 0, true), c => c.GetDisallowAutoReconnectAsync(1));

        // It asks for a larger buffer each time, which has a limit, or for one that is not larger, which ends it at
        // once.
        var length = 0u;
        var service = OpenServer().Serve(
            WinStation.QueryInformation,
            (_, r) =>
            {
                length = (uint)r.Buffer!.Length + 0x2000;
                byte[]? buffer = r.Buffer;
                return (TerminalServicesServer.BufferTooSmall, buffer, length, false);
            });
        await using (var rpc = await TestServer.ConnectAsync(service))
        {
            await FailsAsync(
                TerminalServicesServer.BufferTooSmall,
                () => new WinStationClient(rpc).QueryInformationAsync(1, WinStationClass.Modules, new byte[1]));
            Assert.Equal(0x8001u, length);
        }

        service = OpenServer().Serve(
            WinStation.QueryInformation, (_, r) => (TerminalServicesServer.BufferTooSmall, r.Buffer, 1u, false));
        await using (var rpc = await TestServer.ConnectAsync(service))
        {
            await FailsAsync(
                TerminalServicesServer.BufferTooSmall,
                () => new WinStationClient(rpc).QueryInformationAsync(1, WinStationClass.Modules, new byte[1]));
        }
    }

    private static RpcService OpenServer() => new RpcService(WinStation.Interface)
        .Serve(WinStation.OpenServer, (_, _) => (0u, new ContextHandle(0, Guid.NewGuid()), true))
        .Serve(WinStation.CloseServerEx, (_, _) => (default, 0u, true));

    private static async Task MalformedAsync<TRequest, TResponse>(
        RpcOperation<TRequest, TResponse> operation, TResponse response, Func<WinStationClient, Task> call)
    {
        await using var rpc = await TestServer.ConnectAsync(OpenServer().Serve(operation, (_, _) => response));
        await Assert.ThrowsAnyAsync<WireFormatException>(
            () => call(new WinStationClient(rpc)).WaitAsync(EchoService.Limit));
    }

    private static async Task<RpcException> FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
        return error;
    }
}
