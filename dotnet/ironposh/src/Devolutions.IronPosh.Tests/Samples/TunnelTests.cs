using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Samples;

/// <summary>Sessions through a gateway, with a WebSocket and a token for each connection.</summary>
public class TunnelTests
{
    private static WinRmShellTransport Through(Tunnel tunnel, TestShellServer server, int connections)
    {
        var options = server.Options(connections, WinRmAuthentication.Ntlm);
        return new(options with { Connection = options.Connection with { Connector = tunnel.Connector } });
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task Everything_passes(int connections)
    {
        // A connection that the server closes for being idle takes another token, which a slow computer is enough for.
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync)) { IdleTimeout = null };
        await using var tunnel = new Tunnel { Target = ("127.0.0.1", server.Listen()), MaxTokens = connections };
        var host = new Exercise.Host();
        await using (var pool = await RunspacePool.OpenAsync(Through(tunnel, server, connections), new() { Host = host, MaxRunspaces = 3 }))
        {
            await Exercise.CheckAsync(pool, host);
        }

        Assert.Equal(tunnel.Tokens.Given, tunnel.Tokens.Used);
        Assert.InRange(tunnel.Tokens.Used, 1, connections);
    }

    /// <summary>The application is asked for a token more, and not for one that was used.</summary>
    [Fact]
    public async Task Idle_connections_are_replaced()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            IdleTimeout = TimeSpan.FromMilliseconds(100),
        };
        await using var tunnel = new Tunnel { Target = ("127.0.0.1", server.Listen()) };
        await using var pool = await RunspacePool.OpenAsync(Through(tunnel, server, 4), new() { MaxRunspaces = 3 });
        while (tunnel.Tokens.Given <= 4)
        {
            var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => pool.InvokeAsync(Exercise.Command("nap", 20))));
            Assert.All(results, r => Assert.Equal("awake", r.Output[0].AsString()));
            await Task.Delay(500);
        }

        Assert.Equal(tunnel.Tokens.Given, tunnel.Tokens.Used);
    }

    [Fact]
    public async Task Loss_of_the_tunnel_ends_the_session()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var tunnel = new Tunnel { Target = ("127.0.0.1", server.Listen()), MaxTokens = 1 };
        await using var pool = await RunspacePool.OpenAsync(Through(tunnel, server, 1));
        await using var running = await pool.StartAsync(Exercise.Command("sleep"));
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync());
        tunnel.Cut();
        await Assert.ThrowsAsync<RunspacePoolException>(async () => await records.MoveNextAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.False(pool.IsOpen);
    }
}
