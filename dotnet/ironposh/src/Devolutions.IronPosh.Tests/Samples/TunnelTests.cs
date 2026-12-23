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

    /// <summary>The application is asked for another token, and not for one that was used.</summary>
    [Fact]
    public async Task Idle_connections_are_replaced()
    {
        // Again only when the machine lost the end of a connection: the client cannot know of it then.
        for (var i = 1; !await IdleConnectionsAreReplacedAsync(); i++)
        {
            Assert.InRange(i, 1, 4);
        }
    }

    /// <returns>False when the client did not learn that its connection was closed.</returns>
    private static async Task<bool> IdleConnectionsAreReplacedAsync()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync)) { IdleTimeout = null };
        await using var tunnel = new Tunnel { Target = ("127.0.0.1", server.Listen()) };
        var options = server.Options(1, WinRmAuthentication.Ntlm);
        var connector = new WatchedConnector(tunnel.Connector);
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(options with { Connection = options.Connection with { Connector = connector } }));
        for (var i = 1; i <= 3; i++)
        {
            Assert.Equal(i, (await pool.InvokeAsync(Exercise.Command("echo", i))).Output[0].AsInt32());
            Assert.Equal((i, i), tunnel.Tokens);
            if (!await connector.EndIdleAsync(tunnel.CutAllAsync))
            {
                return false;
            }
        }

        return true;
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
