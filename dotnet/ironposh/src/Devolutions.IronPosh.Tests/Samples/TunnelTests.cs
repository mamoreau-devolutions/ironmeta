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
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var tunnel = new Tunnel { Target = ("127.0.0.1", server.Listen()), MaxTokens = connections };
        var host = new Exercise.Host();
        await using (var pool = await RunspacePool.OpenAsync(Through(tunnel, server, connections), new() { Host = host, MaxRunspaces = 3 }))
        {
            await Exercise.CheckAsync(pool, host);
        }

        Assert.Equal(tunnel.Tokens.Given, tunnel.Tokens.Used);
        Assert.InRange(tunnel.Tokens.Used, 1, connections);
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
