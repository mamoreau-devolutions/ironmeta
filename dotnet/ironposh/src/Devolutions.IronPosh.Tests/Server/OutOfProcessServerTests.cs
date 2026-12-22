using System.Diagnostics;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Sessions over a stream, as over an SSH channel.</summary>
public class OutOfProcessServerTests
{
    private static async Task<(RunspacePool Pool, Task Serving)> OpenAsync(IPsrpTransport shell, RunspacePoolOptions options)
    {
        var (client, server) = DuplexStream.Pair();
        var serving = ServeAsync();
        return (await RunspacePool.OpenAsync(new OutOfProcessTransport(client), options), serving);

        async Task ServeAsync()
        {
            await using (server)
            {
                await OutOfProcessServer.RunAsync(server, shell);
            }
        }
    }

    [Fact]
    public async Task Everything_passes_without_a_stream()
    {
        var host = new Exercise.Host();
        await using var pool = await RunspacePool.OpenAsync(
            new SimulatedPowerShell(Exercise.RunAsync), new() { Host = host, MaxRunspaces = 3 });
        await Exercise.CheckAsync(pool, host);
    }

    [Fact]
    public async Task Everything_passes_over_a_stream()
    {
        var host = new Exercise.Host();
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var (pool, serving) = await OpenAsync(shell, new() { Host = host, MaxRunspaces = 3 });
        await using (pool)
        {
            await Exercise.CheckAsync(pool, host);
            await using var running = await pool.StartAsync(Exercise.Command("sleep"));
            await pool.CloseAsync();
        }

        await serving.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(5)]
    public async Task Session_may_be_on_a_server(int connections)
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var shell = new WinRmShellTransport(server.Options(connections));
        var host = new Exercise.Host();
        var watch = Stopwatch.StartNew();
        var (pool, serving) = await OpenAsync(shell, new() { Host = host, MaxRunspaces = 3 });
        await using (pool)
        {
            // The transport is told that the session has something to say.
            Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(10));
            Assert.False(shell.ExpectsSessionData);
            await Exercise.CheckAsync(pool, host);
            Assert.False(shell.ExpectsSessionData);
            await pool.CloseAsync();
        }

        await serving.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task End_of_the_shell_ends_the_session()
    {
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var (pool, serving) = await OpenAsync(shell, new());
        await using (pool)
        {
            shell.Abort("out of order");
            Assert.Equal("out of order", (await Assert.ThrowsAsync<IOException>(() => serving)).Message);
        }
    }

    [Fact]
    public async Task Client_that_goes_away_ends_the_session()
    {
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var (client, server) = DuplexStream.Pair();
        var serving = OutOfProcessServer.RunAsync(server, shell);
        await client.DisposeAsync();
        await Assert.ThrowsAsync<EndOfStreamException>(() => serving.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Theory]
    [InlineData("hello")]
    [InlineData("<DataAck PSGuid='00000000-0000-0000-0000-000000000000' />")]
    [InlineData("<Data Stream='Default' PSGuid='00000000-0000-0000-0000-000000000000'>AAAA</Data>")]
    public async Task Nonsense_ends_the_session(string line)
    {
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var (client, server) = DuplexStream.Pair();
        var serving = OutOfProcessServer.RunAsync(server, shell);
        await client.WriteAsync(System.Text.Encoding.UTF8.GetBytes(line + "\n"));
        await client.FlushAsync();
        await Assert.ThrowsAsync<PsrpException>(() => serving.WaitAsync(TimeSpan.FromSeconds(10)));
    }
}
