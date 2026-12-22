using System.Net;
using System.Net.Sockets;

namespace Devolutions.IronSql.Tests.Server;

/// <summary>The two ends of a connection.</summary>
internal static class StreamPair
{
    public static async Task<(Stream Server, Stream Client)> CreateAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        var server = await listener.AcceptTcpClientAsync();
        return (server.GetStream(), client.GetStream());
    }
}
