using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using FakeService = Devolutions.IronMsrpc.Tests.Interfaces.ServiceManagerServer.FakeService;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>Restarting services with those that depend on them, and waiting for them.</summary>
public class ServiceTransitionTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task RestartsWithTheDependents(NdrSyntax syntax)
    {
        // c depends on a through b. d does not run, and e has nothing to do with them.
        var server = new ServiceManagerServer(
            new("a"), new("b", "a"), new("c", "b"), new FakeService("d", "a").Set(ServiceState.Stopped), new("e"));
        await using var test = await ConnectAsync(server, syntax);
        await test.Manager.RestartServiceAsync("A", Limit);
        Assert.Equal(["stop c", "stop b", "stop a", "start a", "start b", "start c"], server.Log);
        Assert.Equal(
            ["a", "b", "c", "e"],
            server.Services.Values.Where(s => s.Status.State == ServiceState.Running).Select(s => s.Name));
        Assert.Single(server.Handles);
    }

    [Theory]
    [InlineData(ServiceState.Stopped)]
    [InlineData(ServiceState.StopPending)]
    [InlineData(ServiceState.StartPending)]
    public async Task RestartsFromAnotherState(ServiceState state)
    {
        var service = new FakeService("a").Change(
            state, state == ServiceState.StartPending ? ServiceState.Running : ServiceState.Stopped);
        var server = new ServiceManagerServer(service);
        await using var test = await ConnectAsync(server);
        await test.Manager.RestartServiceAsync("a", Limit);
        Assert.Equal(state == ServiceState.StartPending ? ["stop a", "start a"] : ["start a"], server.Log);
        Assert.Equal(ServiceState.Running, service.Status.State);
    }

    [Fact]
    public async Task OthersActMeanwhile()
    {
        // It stops on its own before it is told to, and somebody starts it again.
        var a = new FakeService("a")
        {
            Stopping = s => s.Set(ServiceState.Stopped),
            Starting = s => s.Change(ServiceState.StartPending, ServiceState.Running),
        };

        // It takes no control at first.
        var b = new FakeService("b", "a") { BusyControls = 2 };
        var server = new ServiceManagerServer(a, b);
        await using var test = await ConnectAsync(server);
        await test.Manager.RestartServiceAsync("a", Limit);
        Assert.Equal(["stop b", "start b"], server.Log);
        Assert.Equal((ServiceState.Running, ServiceState.Running), (a.Status.State, b.Status.State));
    }

    [Fact]
    public async Task AServiceThatStopsAgain()
    {
        var server = new ServiceManagerServer(new("a") { FailsToRun = true }, new("b", "a"));
        await using var test = await ConnectAsync(server);
        var error = await Assert.ThrowsAsync<ServiceStoppedException>(
            () => test.Manager.RestartServiceAsync("a", Limit));
        Assert.Equal((RpcError.Status, 42u, "a"), (error.Error, error.Status, error.ServiceName));
        Assert.Equal(1066u, error.ServiceStatus.Win32ExitCode);
        Assert.Contains("42", error.Message, StringComparison.Ordinal);
        Assert.Equal(["stop b", "stop a", "start a"], server.Log);
        Assert.Single(server.Handles);
    }

    /// <summary>What had stopped runs again, and the error is that of the service that did not stop.</summary>
    [Fact]
    public async Task ARefusalStartsTheOthersAgain()
    {
        var server = new ServiceManagerServer(
            new("a"), new("b", "a") { CannotBeStopped = true }, new("c", "a"), new("d", "a"));
        await using var test = await ConnectAsync(server);
        var error = await Assert.ThrowsAsync<RpcException>(() => test.Manager.RestartServiceAsync("a", Limit));
        Assert.Equal(ServiceError.AccessDenied, error.Status);
        Assert.Equal(["stop d", "stop c", "start c", "start d"], server.Log);
        Assert.All(server.Services.Values, s => Assert.Equal(ServiceState.Running, s.Status.State));
        Assert.Single(server.Handles);
    }

    /// <summary>A service that runs and takes no stop never will: the time limit is not waited for.</summary>
    [Fact]
    public async Task AServiceThatNeverTakesAStop()
    {
        var server = new ServiceManagerServer(new("a"), new("b", "a") { TakesNoStop = true }, new("c", "a"));
        await using var test = await ConnectAsync(server);
        foreach (var call in (Func<Task>[])[
            () => test.Manager.StopServiceAsync("a", Limit), () => test.Manager.RestartServiceAsync("a", Limit)])
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => call().WaitAsync(TimeSpan.FromSeconds(20)));
            Assert.Equal((RpcError.Status, ServiceError.CannotAcceptControl), (error.Error, error.Status));
            Assert.All(server.Services.Values, s => Assert.Equal(ServiceState.Running, s.Status.State));
        }

        Assert.Equal(["stop c", "start c", "stop c", "start c"], server.Log);
        Assert.Single(server.Handles);
    }

    [Fact]
    public async Task NothingStopsWithoutTheRights()
    {
        var server = new ServiceManagerServer(new("a"), new("b", "a") { CannotBeOpened = true }, new("c", "a"));
        await using var test = await ConnectAsync(server);
        var error = await Assert.ThrowsAsync<RpcException>(() => test.Manager.StopServiceAsync("a", Limit));
        Assert.Equal(ServiceError.AccessDenied, error.Status);
        Assert.Empty(server.Log);
        Assert.Single(server.Handles);
    }

    /// <summary>The service that hangs does stop later: it runs again too, after the others.</summary>
    [Fact]
    public async Task ATimeLimit()
    {
        var stuck = new FakeService("b", "a") { IsStuck = true };
        var other = new FakeService("c", "a") { Starting = _ => stuck.IsStuck = false };
        var server = new ServiceManagerServer(new("a"), stuck, other);
        var clock = new ManualClock();
        await using var test = await ConnectAsync(server, clock: clock);
        var restarting = test.Manager.RestartServiceAsync("a", TimeSpan.FromSeconds(2));

        // Its time limit, then that of the recovery, and the pause.
        await clock.AdvancePausesUntilAsync(restarting, 2);
        var error = await Assert.ThrowsAsync<TimeoutException>(() => restarting);
        Assert.Contains("the service b to stop, which is StopPending", error.Message, StringComparison.Ordinal);
        Assert.Equal(["stop c", "stop b", "start c", "start b"], server.Log);
        Assert.All(server.Services.Values, s => Assert.Equal(ServiceState.Running, s.Status.State));
        Assert.Single(server.Handles);
    }

    [Fact]
    public async Task ACancellationStartsTheOthersAgain()
    {
        // The other one has stopped by then.
        var clock = new ManualClock();
        using var canceled = new CancellationTokenSource(TimeSpan.FromSeconds(10), clock);
        var stuck = new FakeService("a") { IsStuck = true };
        var other = new FakeService("b", "a");
        var server = new ServiceManagerServer(stuck, other);
        await using var test = await ConnectAsync(server, clock: clock);
        canceled.Token.Register(() => stuck.IsStuck = false);
        var restarting = test.Manager.RestartServiceAsync("a", Limit, canceled.Token);

        // The time limit, the cancellation, then the limit of the recovery, and the pause.
        await clock.AdvancePausesUntilAsync(restarting, 3);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => restarting);
        Assert.Equal(["stop b", "stop a", "start a", "start b"], server.Log);
    }

    [Fact]
    public async Task StopsWithTheDependents()
    {
        var server = new ServiceManagerServer(new("a"), new("b", "a"), new("c", "b"));
        await using var test = await ConnectAsync(server);
        Assert.Equal(["b", "c"], await test.Manager.StopServiceAsync("a", Limit));
        Assert.Equal(["stop c", "stop b", "stop a"], server.Log);
        Assert.Empty(await test.Manager.StopServiceAsync("a", Limit));
        Assert.Equal(3, server.Log.Count);
        var error = await Assert.ThrowsAsync<RpcException>(() => test.Manager.StopServiceAsync("x", Limit));
        Assert.Equal(ServiceError.ServiceDoesNotExist, error.Status);
    }

    [Fact]
    public async Task WaitsForAState()
    {
        var a = new FakeService("a").Set(ServiceState.Stopped);
        var server = new ServiceManagerServer(a);
        await using var test = await ConnectAsync(server);
        await using (var service = await test.Manager.OpenServiceAsync(
            "a", ServiceAccess.QueryStatus | ServiceAccess.Start | ServiceAccess.Stop))
        {
            await service.StartAsync();
            Assert.Equal(
                ServiceState.Running, (await service.WaitForStateAsync(ServiceState.Running, Limit)).State);
            await service.ControlAsync(ServiceControlCode.Stop);
            await service.WaitForStateAsync(ServiceState.Stopped, Limit);

            // One that starts and stops has failed.
            a.FailsToRun = true;
            await service.StartAsync();
            await Assert.ThrowsAsync<ServiceStoppedException>(
                () => service.WaitForStateAsync(ServiceState.Running, Limit));
        }
    }

    /// <summary>One that never starts is only late.</summary>
    [Fact]
    public async Task WaitsNoLongerThanTheLimit()
    {
        var server = new ServiceManagerServer(new FakeService("a").Set(ServiceState.Stopped));
        var clock = new ManualClock();
        await using var test = await ConnectAsync(server, clock: clock);
        await using var service = await test.Manager.OpenServiceAsync("a", ServiceAccess.QueryStatus);
        var waiting = service.WaitForStateAsync(ServiceState.Running, TimeSpan.FromMilliseconds(300));
        await clock.AdvancePausesUntilAsync(waiting, 2);
        var late = await Assert.ThrowsAsync<TimeoutException>(() => waiting);
        Assert.Contains("the service a to be Running, which is Stopped", late.Message, StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromMilliseconds(300), clock.GetElapsedTime(0));
    }

    /// <summary>The wait hint is a pace, between limits, and not a time limit.</summary>
    [Fact]
    public void PausesBetweenPolls()
    {
        var pace = default(ServiceTransition.Pace);
        Assert.Equal(
            [50, 100, 200, 400, 800, 1000, 1000],
            Enumerable.Range(0, 7).Select(_ => pace.Next(new()).TotalMilliseconds));
        Assert.Equal(300, pace.Next(new() { CheckPoint = 1, WaitHint = 3000 }).TotalMilliseconds);
        Assert.Equal(1000, pace.Next(new() { CheckPoint = 2, WaitHint = uint.MaxValue }).TotalMilliseconds);
        Assert.Equal(50, pace.Next(new() { CheckPoint = 3, WaitHint = 1 }).TotalMilliseconds);
    }

    private static async Task<Connection> ConnectAsync(
        ServiceManagerServer server, NdrSyntax syntax = NdrSyntax.Ndr64, TimeProvider? clock = null)
    {
        var config = new BindConfig(ServiceControl.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        var rpc = await TestServer.ConnectAsync(new RpcServer([server.Rpc]), new Binder(config));
        var client = new ServiceControlClient(rpc) { Clock = clock ?? TimeProvider.System };
        return new Connection(rpc, await client.OpenManagerAsync());
    }

    private sealed record Connection(RpcClient Rpc, ServiceManager Manager) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            await Manager.DisposeAsync();
            await Rpc.DisposeAsync();
        }
    }
}
