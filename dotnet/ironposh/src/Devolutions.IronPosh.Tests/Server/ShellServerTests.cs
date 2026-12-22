using System.ComponentModel;
using System.Diagnostics;
using System.Net;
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

    [SkippableTheory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task Real_PowerShell_behind_the_server(int connections)
    {
        ShellRequest? request = null;
        var service = new WinRmShellService((r, _) =>
        {
            request = r;
            return ValueTask.FromResult<IPsrpTransport?>(LocalPowerShell.Start(new() { Executables = [LocalPowerShellOptions.PowerShell] }));
        });
        await using var server = new TestShellServer(service);
        RunspacePool pool;
        try
        {
            pool = await RunspacePool.OpenAsync(new WinRmShellTransport(
                server.Options(connections) with { ConfigurationName = "PowerShell.7", Name = "a <name>", NoProfile = true }));
        }
        catch (WinRmFaultException) when (server.Failures.IsEmpty && !HasPowerShell())
        {
            Skip.If(true, "there is no pwsh");
            throw;
        }

        await using (pool)
        {
            Assert.Equal(("PowerShell.7", "a <name>", true, "alice"), (request!.ConfigurationName, request.Name, request.NoProfile, request.Client.Name));
            var result = await pool.InvokeAsync(PsPipeline.Script("param($s) $s.Length; 1..3; Write-Warning 'w'").AddParameter("s", PsSecureString.From("12345")));
            Assert.Equal([5, 1, 2, 3], result.EnsureNoErrors().Output.Select(v => v.AsInt32()));
            Assert.Equal("w", result.Warnings[0].Message);
            var large = PsPipeline.Script("param($s) $s.Length; $s").AddParameter("s", new string('é', 600_000));
            Assert.Equal(600_000, (await pool.InvokeAsync(large)).Output[0].AsInt32());
            await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("throw 'x'"));
            using var cancellation = new CancellationTokenSource(1000);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => pool.InvokeAsync("Start-Sleep 100", cancellationToken: cancellation.Token));
            Assert.Equal(1, (await pool.InvokeAsync("1")).Output[0].AsInt32());

            // Its end ends the session.
            await Assert.ThrowsAnyAsync<PowerShellException>(() => pool.InvokeAsync("[Environment]::Exit(1)"));
            await pool.Closed.WaitAsync(TimeSpan.FromSeconds(10));
        }

        Assert.Equal(0, service.ShellCount);
    }

    private static bool HasPowerShell()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("pwsh", ["-v"]) { RedirectStandardOutput = true });
            return true;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }

    [Fact]
    public async Task Idle_connections_are_replaced()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));

        // With one connection, nothing waits for output between the pipelines.
        await using var pool = await OpenAsync(server, 1);
        Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());
        server.Cut();

        // A request that crosses the end of its connection is lost, as with any HTTP client.
        await Task.Delay(500);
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

    [Fact]
    public async Task Shells_are_limited_and_end_when_idle()
    {
        var service = new WinRmShellService(
            () => new SimulatedPowerShell(Exercise.RunAsync), new() { MaxShells = 1, IdleTimeout = TimeSpan.FromMilliseconds(500) });
        await using var server = new TestShellServer(service);
        var pool = await OpenAsync(server, 1);
        var quota = await Assert.ThrowsAsync<WinRmFaultException>(() => OpenAsync(server, 1));
        Assert.Equal("w:QuotaLimit", quota.Fault.Subcode);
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
                    // Nothing comes after the end, neither a failure.
                    using var enough = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await client.ReceiveAsync(enough.Token));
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
}
