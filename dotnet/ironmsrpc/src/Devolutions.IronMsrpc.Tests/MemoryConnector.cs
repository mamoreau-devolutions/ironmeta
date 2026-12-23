using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests;

/// <summary>
/// Connections in memory to one server, whatever the host and the port, each served on a task of its own. The tests that are
/// not about TCP use it: the loopback interface of a loaded machine may stand still for seconds, or lose a connection.
/// </summary>
/// <param name="serve">Serves a connection, which it then owns; it is closed if this throws.</param>
internal sealed class MemoryConnector(Func<Stream, Task> serve) : IStreamConnector
{
    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        var (client, server) = DuplexStream.Create();
        _ = Task.Run(() => ServeAsync(server), CancellationToken.None);
        return new(new ConnectedStream(client));
    }

    /// <summary>To <paramref name="server"/> over plain RPC, as on a TCP port.</summary>
    public static MemoryConnector To(RpcServer server) => new(stream => server.ServeAsync(new StreamTransport(stream)));

    /// <summary>To the <c>ncacn_http</c> endpoint of <paramref name="server"/>.</summary>
    public static MemoryConnector ToHttp(RpcServer server)
    {
        var channels = new HttpChannels();
        return new(async stream =>
        {
            if (await channels.OfferAsync(stream) is { } transport)
            {
                await server.ServeAsync(transport);
            }
        });
    }

    /// <summary>To an RPC proxy that is also the server.</summary>
    public static MemoryConnector ToHttpProxy(RpcServer server, HttpProxyChannels channels) => new(async stream =>
    {
        if (await channels.OfferAsync(stream) is { } connection)
        {
            await server.ServeAsync(connection.Transport);
        }
    });

    private async Task ServeAsync(Stream stream)
    {
        try
        {
            // It may keep the stream: a channel of RPC over HTTP goes on after it was handed over.
            await serve(stream);
        }
        catch (Exception)
        {
            await stream.DisposeAsync();
        }
    }
}
