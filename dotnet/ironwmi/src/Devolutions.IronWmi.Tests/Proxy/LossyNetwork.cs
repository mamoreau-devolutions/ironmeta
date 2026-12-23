using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Tests.Server;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>The network before a server: it loses the answer, and the connection, as many times as it is told.</summary>
internal sealed class LossyNetwork(Func<CancellationToken, ValueTask<Stream>> open) : IStreamConnector
{
    private int _losses;
    private int _connections;

    public static LossyNetwork Before(TestServer server) =>
        new(async token => (await server.ConnectAsync("127.0.0.1", server.Port, token)).Stream);

    /// <summary>Opens a connection to the server.</summary>
    public Func<CancellationToken, ValueTask<Stream>> Open { get; set; } = open;

    public int Losses
    {
        get => _losses;
        set => _losses = value;
    }

    /// <summary>How many connections fail before one opens.</summary>
    public int Failures { get; set; }

    public int Connections => _connections;

    public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        if (Failures > 0)
        {
            Failures--;
            throw new IOException("no network");
        }

        Interlocked.Increment(ref _connections);
        var stream = await Open(cancellationToken);
        var (near, far) = Duplex.Create();
        _ = RelayAsync(stream, far);
        return new ConnectedStream(near);
    }

    private async Task RelayAsync(Stream server, Stream client)
    {
        var isAuthenticated = false;
        try
        {
            await Task.WhenAny(UpAsync(), DownAsync());
        }
        finally
        {
            await server.DisposeAsync();
            await client.DisposeAsync();
        }

        async Task UpAsync()
        {
            var buffer = new byte[65536];
            while (await client.ReadAsync(buffer) is > 0 and var count)
            {
                await server.WriteAsync(buffer.AsMemory(0, count));
                await server.FlushAsync();

                // Not the answers of the authentication.
                isAuthenticated |= count > 2000;
            }
        }

        async Task DownAsync()
        {
            var buffer = new byte[65536];
            while (await server.ReadAsync(buffer) is > 0 and var count)
            {
                if (isAuthenticated && Losses > 0)
                {
                    Losses--;
                    return;
                }

                await client.WriteAsync(buffer.AsMemory(0, count));
                await client.FlushAsync();
            }
        }
    }
}
