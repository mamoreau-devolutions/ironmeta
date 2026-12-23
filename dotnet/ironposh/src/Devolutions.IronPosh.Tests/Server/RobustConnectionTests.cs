using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Devolutions.IronMeta.Core;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Connections that are lost after the server got a request, and before the client has the answer.</summary>
public partial class RobustConnectionTests
{
    private const string Rsp = "windows/shell/", Create = "transfer/Create<", Delete = "transfer/Delete<";

    /// <summary>How often each command ran.</summary>
    private readonly ConcurrentDictionary<string, int> _runs = new();
    private int _shells;

    [GeneratedRegex("OperationID[^>]*mustUnderstand=\"true\"")]
    private static partial Regex Repeated();

    private TestShellServer Server(Func<ConnectedStream, ConnectedStream> onConnect, bool isRobust = true) =>
        new(() =>
        {
            Interlocked.Increment(ref _shells);
            return new SimulatedPowerShell(RunAsync);
        })
        {
            OnConnect = onConnect,
            RobustConnections = isRobust,
        };

    private async Task RunAsync(ServerPipeline pipeline, CancellationToken cancellationToken)
    {
        _runs.AddOrUpdate(pipeline.Text, 1, (_, n) => n + 1);
        if (pipeline.Text != "count")
        {
            await Exercise.RunAsync(pipeline, cancellationToken);
            return;
        }

        // Some lines alone, some together, and one of many fragments.
        for (var i = 0; i < 60; i++)
        {
            await pipeline.WriteAsync(i);
            if (i % 5 == 0)
            {
                await Task.Delay(20, cancellationToken);
            }
        }

        await pipeline.WriteAsync(new string('x', 300_000));
    }

    private static Task<RunspacePool> OpenAsync(TestShellServer server, int connections, bool isRobust = true) =>
        RunspacePool.OpenAsync(new WinRmShellTransport(server.Options(connections) with { RobustConnections = isRobust }));

    /// <summary>Chooses requests with an action, from the first or a later one on.</summary>
    /// <param name="action">The end of the action.</param>
    /// <param name="every">Chooses the first of so many; 0 for only the very first.</param>
    private static Func<string, bool> Of(string action, int every = 0)
    {
        var count = -1;
        return request => request.Contains(action, StringComparison.Ordinal) && !Repeated().IsMatch(request)
            && Interlocked.Increment(ref count) is var n && (every == 0 ? n == 0 : n % every == 0);
    }

    [Theory]
    [InlineData("Receive", false, 1)]
    [InlineData("Receive", false, 4)]
    [InlineData("Receive", true, 1)]
    [InlineData("Receive", true, 4)]
    [InlineData("Command", false, 4)]
    [InlineData("Command", true, 1)]
    [InlineData("Send", false, 1)]
    [InlineData("Send", true, 4)]
    public async Task Everything_comes_once(string action, bool isAnswered, int connections)
    {
        // The first requests of a session tell the client that the server keeps its answers.
        var isOpen = false;
        var cuts = 0;
        var choose = Of($"{Rsp}{action}<", 2);
        await using var server = Server(TestShellServer.CutDuring(
            r => Volatile.Read(ref isOpen) && choose(r) && Interlocked.Increment(ref cuts) > 0, isAnswered));
        await using var pool = await OpenAsync(server, connections);
        Volatile.Write(ref isOpen, true);
        for (var i = 1; i <= 2; i++)
        {
            var output = (await pool.InvokeAsync(Exercise.Command("count"))).Output;
            Assert.Equal(Enumerable.Range(0, 60).Cast<int?>(), output.Take(60).Select(o => o.AsInt32()));
            Assert.Equal(300_000, Assert.Single(output.Skip(60)).AsString()!.Length);
            Assert.Equal(210, (await pool.InvokeAsync(Exercise.Command("sum"), Enumerable.Range(1, 20).Cast<object?>())).Output[0].AsInt32());
            Assert.Equal((i, i), (_runs["count"], _runs["sum"]));
        }

        Assert.NotEqual(0, cuts);
        Assert.Empty(server.Failures);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Both_sides_must_want_it(bool isRobustServer, bool isRobustClient)
    {
        var isOpen = false;
        var choose = Of($"{Rsp}Receive<");
        await using var server = Server(TestShellServer.CutDuring(r => Volatile.Read(ref isOpen) && choose(r)), isRobustServer);
        await using var pool = await OpenAsync(server, 1, isRobustClient);
        Volatile.Write(ref isOpen, true);
        await Assert.ThrowsAsync<RunspacePoolException>(() => pool.InvokeAsync(Exercise.Command("count")));
        Assert.Equal(1, _runs["count"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Session_is_not_created_twice(bool isAnswered)
    {
        await using var server = Server(TestShellServer.CutDuring(Of(Create), isAnswered));
        var error = await Assert.ThrowsAsync<RunspacePoolException>(() => OpenAsync(server, 4));
        Assert.Contains("the connection was lost while the server created the session", error.Message, StringComparison.Ordinal);
        Assert.InRange(_shells, 0, 1);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(1, true)]
    [InlineData(4, false)]
    [InlineData(4, true)]
    public async Task Pipeline_is_not_stopped_twice(int connections, bool isReceived)
    {
        var stops = 0;
        bool IsStop(string request) => request.Contains(WinRm.Shell.StopCode, StringComparison.Ordinal);
        await using var server = Server(connected => connected with
        {
            Stream = new CutStream(
                isReceived ? connected.Stream : new LosingStream(connected.Stream, r => IsStop(r) && Volatile.Read(ref stops) == 1),
                r => IsStop(r) && Interlocked.Increment(ref stops) == 1,
                isAnswered: false),
        });
        await using var pool = await OpenAsync(server, connections);
        await using var running = await pool.StartAsync(Exercise.Command("sleep"));
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync());
        try
        {
            await running.StopAsync();
            Assert.True(isReceived);
        }
        catch (WinRmRequestLostException e)
        {
            Assert.Contains("which may still run", e.Message, StringComparison.Ordinal);
        }

        if (!isReceived)
        {
            // Nobody stopped it again but us.
            Assert.False(running.Completion.IsCompleted);
            Assert.Equal(1, stops);
            await running.StopAsync();
        }

        await Assert.ThrowsAsync<PipelineStoppedException>(async () => await records.MoveNextAsync());
        Assert.Equal(isReceived ? 1 : 2, stops);
        Assert.Equal("text", (await pool.InvokeAsync(Exercise.Command("echo", "text"))).Output[0].AsString());
    }

    [Fact]
    public async Task Session_is_not_closed_twice()
    {
        var closes = 0;
        await using var server = Server(TestShellServer.CutDuring(
            r => r.Contains(Delete, StringComparison.Ordinal) && Interlocked.Increment(ref closes) > 0));
        var pool = await OpenAsync(server, 4);
        var error = await Assert.ThrowsAsync<IOException>(() => pool.CloseAsync());
        Assert.Contains("the connection was lost while the server closed the session", error.Message, StringComparison.Ordinal);
        await pool.DisposeAsync();
        Assert.Equal(1, closes);
    }

    /// <summary>WinRM closes connections that are idle for two minutes: they are not used when that is near.</summary>
    [Fact]
    public async Task Connections_that_are_idle_for_long_are_replaced()
    {
        var clock = new Clock();
        await using var server = Server(connected => connected);
        var options = server.Options(1);
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(options with { Connection = options.Connection with { TimeProvider = clock } }));
        await pool.InvokeAsync(Exercise.Command("echo", 1));
        Assert.Equal(1, server.ConnectionCount);
        clock.Advance(TimeSpan.FromSeconds(99));
        await pool.InvokeAsync(Exercise.Command("echo", 1));
        Assert.Equal(1, server.ConnectionCount);
        clock.Advance(TimeSpan.FromSeconds(101));
        await pool.InvokeAsync(Exercise.Command("echo", 1));
        Assert.Equal(2, server.ConnectionCount);
    }

    private sealed class Clock : TimeProvider
    {
        private long _ahead;

        public override long GetTimestamp() => base.GetTimestamp() + Volatile.Read(ref _ahead);

        public void Advance(TimeSpan time) => Interlocked.Add(ref _ahead, (long)(time.TotalSeconds * TimestampFrequency));
    }
}
