using System.Reflection;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>A proxy that lets clients read the terminal services of a server, and not act on them.</summary>
public class TerminalServicesProxyTests
{
    private readonly TerminalServicesServer _server = new();

    /// <summary>With the proxy that authenticates the client, and with the one that relays.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyReads(bool terminates)
    {
        await using var rpc = await ConnectAsync(terminates);
        var sessions = new TerminalServicesClient(rpc);
        var stations = new WinStationClient(rpc);
        var listeners = new ListenerClient(rpc);
        Assert.Equal([1, 2], (await sessions.GetUserSessionsAsync()).Select(s => s.Session.Id));
        Assert.Equal(("bob", "EXAMPLE"), await sessions.GetUserNameAsync(2));
        Assert.Equal("LAPTOP", (await new RemoteConnectionClient(rpc).GetSessionClientAsync(2)).ComputerName);
        Assert.Equal("bob", (await stations.GetInformationAsync(2)).UserName);
        Assert.Equal(2, (await stations.GetProcessesAsync()).Count);
        Assert.True(await listeners.IsListeningAsync("RDP-Tcp"));
        await using (await new SessionNotificationClient(rpc).RegisterAsync())
        {
        }

        Func<Task>[] calls =
        [
            () => sessions.LogoffAsync(2),
            () => sessions.DisconnectAsync(2),
            () => sessions.ConnectAsync(1, 2),
            () => sessions.ShowMessageBoxAsync(2, "Title", "Text"),
            () => listeners.StopAsync("RDP-Tcp"),
            () => listeners.StartAsync("Other"),
            () => new SessionEnvironmentClient(rpc).ShadowAsync(2),
            () => stations.ResetAsync(2),
            () => stations.DisconnectAsync(2),
            () => stations.ConnectAsync(1, 2),
            () => stations.ShadowAsync(1, 2),
            () => stations.ShutdownAsync(ShutdownActions.Reboot),
            () => stations.TerminateProcessAsync(1234),
            () => stations.SetLockedAsync(2, false),
        ];
        foreach (var call in calls)
        {
            await DeniedAsync(call);
        }

        // All the others too, and one that the protocol does not describe.
        foreach (var operations in TerminalServicesOperations.All)
        {
            foreach (var opnum in operations.Acting.Append((ushort)200))
            {
                await DeniedAsync(() => rpc.CallAsync(operations.Interface, opnum, new byte[64]));
            }
        }

        // The server saw none of it, and has all its handles back.
        Assert.Equal(
            [SessionState.Disconnected, SessionState.Active, SessionState.Active, SessionState.Listen],
            _server.Sessions.Select(s => s.State));
        Assert.All(_server.Sessions, s => Assert.Empty(s.Log));
        Assert.True(_server.Session(2).IsLocked);
        Assert.Equal([true, false], _server.Listeners.Values);
        Assert.Equal(2, _server.Processes.Count);
        Assert.Empty(_server.Log);
        Assert.Equal(0, _server.OpenHandles);
    }

    /// <summary>Each operation that is described here is either one that reads or one that acts.</summary>
    [Fact]
    public void SortsEveryOperation()
    {
        Type[] interfaces =
        [
            typeof(LocalSessionManager), typeof(SessionNotification), typeof(RemoteConnectionManager),
            typeof(RemoteConnectionListener), typeof(VirtualIp), typeof(SessionEnvironment), typeof(WinStation),
        ];
        var described = interfaces
            .SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.Static))
            .Where(f => f.FieldType.IsGenericType
                && f.FieldType.GetGenericTypeDefinition() == typeof(RpcOperation<,>))
            .Select(f => f.GetValue(null)!)
            .Select(o => (
                (SyntaxId)o.GetType().GetProperty("Interface")!.GetValue(o)!,
                (ushort)o.GetType().GetProperty("Opnum")!.GetValue(o)!))
            .Order(Comparer<(SyntaxId, ushort)>.Create(Compare))
            .ToList();
        var sorted = TerminalServicesOperations.All
            .SelectMany(i => i.Reading.Concat(i.Acting).Select(o => (i.Interface, o)))
            .Order(Comparer<(SyntaxId, ushort)>.Create(Compare))
            .ToList();
        Assert.NotEmpty(described);
        Assert.Equal(described, sorted);

        static int Compare((SyntaxId Interface, ushort Opnum) a, (SyntaxId Interface, ushort Opnum) b) =>
            (a.Interface.Uuid, a.Opnum).CompareTo((b.Interface.Uuid, b.Opnum));
    }

    /// <summary>The rules of the proxy: what reads, and nothing else.</summary>
    private static RpcFilter ReadOnlyFilter()
    {
        var policy = new RpcPolicy();
        foreach (var operations in TerminalServicesOperations.All)
        {
            policy.AllowOperations(operations.Interface, operations.Reading);
        }

        return policy.CreateFilter();
    }

    private static async Task DeniedAsync(Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
    }

    private async Task<RpcClient> ConnectAsync(bool terminates)
    {
        var server = new RpcServer(
        [
            _server.SessionService, _server.EnumerationService, _server.NotificationService,
            _server.ConnectionService, _server.ListenerService, _server.VirtualIpService, _server.EnvironmentService,
            _server.WinStationService,
        ]);
        var (client, proxy) = DuplexStream.Create();
        SyntaxId[] interfaces = [.. TerminalServicesOperations.All.Select(o => o.Interface)];
        if (terminates)
        {
            var options = new RpcServerOptions
            {
                Accounts = [ProxyFixture.Bob],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            };
            Run(RpcProxy.TerminateAsync(
                new StreamTransport(proxy),
                (_, bound, _) => TestServer.ConnectAsync(
                    server, new Devolutions.IronMsrpc.Connector.Binder(new BindConfig([.. bound]) { Ndr64 = false })),
                options,
                ReadOnlyFilter()));
        }
        else
        {
            var (toServer, accepted) = DuplexStream.Create();
            Run(server.ServeAsync(new StreamTransport(accepted)));
            Run(RpcProxy.RelayAsync(
                new StreamTransport(proxy), new StreamTransport(toServer), new Relay(ReadOnlyFilter())));
        }

        var level = terminates ? AuthLevel.PacketPrivacy : AuthLevel.None;
        return await RpcClient
            .BindAsync(new StreamTransport(client), ProxyFixture.BinderFor(ProxyFixture.Bob, level, interfaces))
            .WaitAsync(EchoService.Limit);

        // They end with the connection, however it ends.
        static void Run(Task task) => task.ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }
}
