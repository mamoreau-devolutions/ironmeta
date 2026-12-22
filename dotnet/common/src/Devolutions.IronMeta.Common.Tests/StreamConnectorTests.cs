using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public class StreamConnectorTests
{
    [Fact]
    public async Task TcpConnectsAndExchangesData()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var accepting = listener.AcceptTcpClientAsync();
        var connected = await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", port);
        await using var stream = connected.Stream;
        using var server = await accepting;

        Assert.False(connected.IsTlsTerminated);
        await stream.WriteAsync(new byte[] { 1, 2, 3 });
        var received = new byte[3];
        await server.GetStream().ReadExactlyAsync(received);
        Assert.Equal([1, 2, 3], received);
    }

    [Fact]
    public async Task ACancelledConnectionThrows()
    {
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", 9, cancelled.Token));
    }
}
