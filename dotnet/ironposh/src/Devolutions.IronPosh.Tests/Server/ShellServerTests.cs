using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>The client against the server, over WinRM in memory.</summary>
public class ShellServerTests
{
    private static Task<RunspacePool> OpenAsync(TestShellServer server, int connections, RunspacePoolOptions? options = null) =>
        RunspacePool.OpenAsync(new WinRmShellTransport(server.Options(connections)), options);

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    public async Task Everything_passes(int connections)
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var host = new Exercise.Host();
        await using var pool = await OpenAsync(server, connections, new() { Host = host, MaxRunspaces = 3 });

        await Exercise.CheckAsync(pool, host);

        Assert.InRange(server.ConnectionCount, 1, connections);
        Assert.Equal(1, ((WinRmShellService)server.Service).ShellCount);
        await pool.CloseAsync();
        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
        Assert.Empty(server.Failures);
    }

    [Theory]
    [InlineData(WinRmAuthentication.Ntlm)]
    [InlineData(WinRmAuthentication.Negotiate)]
    public async Task Messages_are_encrypted_without_TLS(WinRmAuthentication authentication)
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options(3, authentication)));
        Assert.Equal(5, (await pool.InvokeAsync(Exercise.Command("echo", 5))).Output[0].AsInt32());
    }

    [Fact]
    public async Task Input_does_not_wait_for_polls_on_a_single_connection()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var pool = await OpenAsync(server, 1);
        var watch = Stopwatch.StartNew();
        Assert.Equal(5050, (await pool.InvokeAsync(Exercise.Command("sum"), Enumerable.Range(1, 100).Cast<object?>())).Output[0].AsInt32());

        // Each of the 100 would wait for up to a second.
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(20));
    }

    [Fact]
    public async Task Idle_connections_are_replaced()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));

        // With one connection, nothing waits for output between the pipelines.
        var options = server.Options(1);
        var connector = new WatchedConnector(server);
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(options with { Connection = options.Connection with { Connector = connector } }));
        Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());

        // A request that crosses the end of its connection is lost, as with any HTTP client: the server may have run it, or
        // taken the output away that it asks for.
        Assert.True(await connector.EndIdleAsync(() =>
        {
            server.Cut();
            return Task.CompletedTask;
        }));
        Assert.Equal(2, (await pool.InvokeAsync(Exercise.Command("echo", 2))).Output[0].AsInt32());
        Assert.Equal(2, server.ConnectionCount);
    }

    [Fact]
    public async Task Loss_of_a_connection_in_use_ends_the_session()
    {
        // The server may have answered already: asking again would skip that output, and nobody would know.
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var pool = await OpenAsync(server, 4, new() { MaxRunspaces = 2 });
        await using var running = await pool.StartAsync(Exercise.Command("sleep"));
        await Task.Delay(200);
        server.Cut();
        await Assert.ThrowsAsync<RunspacePoolException>(async () => await running.ReadAllAsync().ToListAsync());
        await pool.Closed.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Server_that_breaks_down_ends_the_session()
    {
        var shell = new SimulatedPowerShell(Exercise.RunAsync);
        await using var server = new TestShellServer(() => shell);
        await using var pool = await OpenAsync(server, 4);
        await using var running = await pool.StartAsync(Exercise.Command("sleep"));
        shell.Abort("out of order");
        await Assert.ThrowsAsync<RunspacePoolException>(async () => await running.ReadAllAsync().ToListAsync());
        await pool.Closed.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Clients_are_refused()
    {
        await using var server = new TestShellServer(new WinRmShellService((_, _) => ValueTask.FromResult<IPsrpTransport?>(null)));
        var denied = await Assert.ThrowsAsync<WinRmFaultException>(() => OpenAsync(server, 1));
        Assert.Equal(5u, denied.Fault.WsManCode);

        var wrong = server.Options();
        wrong = wrong with { Connection = wrong.Connection with { Credential = new NetworkCredential("alice", "wrong") } };
        var refused = await Assert.ThrowsAsync<WinRmException>(() => RunspacePool.OpenAsync(new WinRmShellTransport(wrong)));
        Assert.Equal(WinRmError.AuthenticationFailed, refused.Error);
    }

    /// <summary>Applications try HTTPS after HTTP, or not, depending on what went wrong.</summary>
    [Fact]
    public async Task Failures_to_connect_say_what_happened()
    {
        static WinRmShellTransport Transport(Func<CancellationToken, Task<Stream>> connect) => new(new()
        {
            Connection = new()
            {
                ServerName = "server.test",
                Authentication = WinRmAuthentication.Basic,
                AllowCleartextPassword = true,
                Credential = new NetworkCredential("alice", "password"),
                ConnectTimeout = TimeSpan.FromSeconds(1),
                Connector = new Connector(connect),
            },
        });

        var refused = await Assert.ThrowsAsync<SocketException>(() => RunspacePool.OpenAsync(
            Transport(_ => throw new SocketException((int)SocketError.ConnectionRefused))));
        Assert.Equal(SocketError.ConnectionRefused, refused.SocketErrorCode);

        var late = await Assert.ThrowsAsync<TimeoutException>(() => RunspacePool.OpenAsync(Transport(async cancellationToken =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return Stream.Null;
        })));
        Assert.Contains("server.test", late.Message, StringComparison.Ordinal);

        var closed = await Assert.ThrowsAsync<RunspacePoolException>(() => RunspacePool.OpenAsync(
            Transport(_ => Task.FromResult(Stream.Null))));
        Assert.IsAssignableFrom<IOException>(closed.InnerException);
    }

    private sealed class Connector(Func<CancellationToken, Task<Stream>> connect) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            new(await connect(cancellationToken));
    }

    [Fact]
    public async Task Quota_that_is_free_again_soon_is_no_error()
    {
        var service = new WinRmShellService(() => new SimulatedPowerShell(Exercise.RunAsync), new() { MaxShells = 1 });
        await using var server = new TestShellServer(service);
        var first = await OpenAsync(server, 1);
        var opening = OpenAsync(server, 1);
        await Task.Delay(500);
        Assert.False(opening.IsCompleted);
        await first.DisposeAsync();
        await using var second = await opening;
        Assert.Equal(1, (await second.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());

        // One that stays full is one.
        var quota = await Assert.ThrowsAsync<WinRmFaultException>(() => OpenAsync(server, 1));
        Assert.Equal("w:QuotaLimit", quota.Fault.Subcode);
        Assert.Equal(1, service.ShellCount);
    }

    [Fact]
    public async Task Shells_end_when_idle()
    {
        var service = new WinRmShellService(
            () => new SimulatedPowerShell(Exercise.RunAsync), new() { MaxShells = 1, IdleTimeout = TimeSpan.FromMilliseconds(500) });
        await using var server = new TestShellServer(service);
        var pool = await OpenAsync(server, 1);
        for (var i = 0; service.ShellCount > 0 && i < 100; i++)
        {
            await Task.Delay(100);
        }

        Assert.Equal(0, service.ShellCount);
        await Assert.ThrowsAnyAsync<PowerShellException>(() => pool.InvokeAsync(Exercise.Command("echo", 1)));
        await pool.DisposeAsync();
        await using var next = await OpenAsync(server, 1);
    }

    [Fact]
    public async Task Numbers_in_messages_may_differ_from_those_in_requests()
    {
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        await using var server = new TestShellServer(() => shell);
        await using var client = new WinRmShellTransport(server.Options());
        Guid pool = Guid.NewGuid(), pipeline = Guid.NewGuid(), otherPool = Guid.NewGuid(), otherPipeline = Guid.NewGuid();
        var fragmenter = new Fragmenter(10_000);
        ReadOnlyMemory<byte> Block(PsrpMessageType type, Guid id, PsValue value) =>
            fragmenter.Fragment(PsrpMessage.Create(PsrpDestination.Server, type, otherPool, id, value)).Single();

        await client.OpenAsync(
            pool, Block(PsrpMessageType.InitRunspacePool, Guid.Empty, new InitRunspacePool(1, 1, PsHostInfo.OfRunspacePool).ToValue()), default);
        await client.CreatePipelineAsync(
            pipeline, Block(PsrpMessageType.CreatePipeline, otherPipeline, new CreatePipeline([[new PsCommand("nothing")]]).ToValue()), default);
        var defragmenters = new Dictionary<Guid, Defragmenter> { [Guid.Empty] = new(), [pipeline] = new() };
        while (true)
        {
            var block = (await client.ReceiveAsync(default).AsTask().WaitAsync(TimeSpan.FromSeconds(10)))!.Value;
            foreach (var message in defragmenters[block.PipelineId].Add(block.Data))
            {
                Assert.Equal((otherPool, block.PipelineId == pipeline ? otherPipeline : Guid.Empty), (message.PoolId, message.PipelineId));
                if (message.Type == PsrpMessageType.PipelineState)
                {
                    // Nothing of the pipeline comes after its end, neither a failure. The session has a connection of its own,
                    // and what it says may be late.
                    using var enough = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                    {
                        while (await client.ReceiveAsync(enough.Token) is { Failure: null } late && late.PipelineId == Guid.Empty)
                        {
                        }
                    });
                    return;
                }
            }
        }
    }

    [Fact]
    public async Task Shells_belong_to_their_user()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var pool = await OpenAsync(server, 1);
        var options = server.Options(1).Connection with { Credential = new NetworkCredential("bob", TestShellServer.Password) };
        await using var other = new WinRmTransport(options);
        var request = new Devolutions.IronWmi.WsMan.Request(
            "http://schemas.microsoft.com/powershell/Microsoft.PowerShell", Devolutions.IronWmi.WsMan.Actions.Delete)
        {
            Selectors = [("ShellId", pool.Id.ToString())],
        };
        var answer = await other.SendAsync(request.Envelope(new(other.Endpoint), WinRmTransport.NewMessageId()));
        var fault = Assert.Throws<Devolutions.IronWmi.WsMan.WsManFaultException>(() => Devolutions.IronWmi.WsMan.Response.Body(answer));
        Assert.Contains("no shell", fault.Fault.Reason);
        Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());
    }

    /// <summary>The result is there: that the server does not answer any more must not hold it up for a minute.</summary>
    [Fact]
    public async Task Result_does_not_wait_for_a_lost_connection()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            OnConnect = TestShellServer.LoseFirstEnd(),
        };
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options()));
        for (var i = 0; i < 3; i++)
        {
            var result = await pool.InvokeAsync(Exercise.Command("echo", i)).WaitAsync(TimeSpan.FromSeconds(20));
            Assert.Equal(i, result.Output[0].AsInt32());
        }
    }
}
