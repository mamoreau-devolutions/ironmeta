using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql.Proxy;

/// <summary>Moves the bytes that a <see cref="Relay"/> says to.</summary>
internal static class RelayDriver
{
    private const int BufferSize = 16 * 1024;

    /// <summary>Relays until either side closes, or the filter disconnects.</summary>
    public static async Task RunAsync(Stream client, Stream server, Relay relay, CancellationToken cancellationToken)
    {
        var fromClient = new byte[BufferSize];
        var fromServer = new byte[BufferSize];
        var clientRead = client.ReadAsync(fromClient, cancellationToken).AsTask();
        var serverRead = server.ReadAsync(fromServer, cancellationToken).AsTask();
        while (!relay.IsOpaque)
        {
            var read = await Task.WhenAny(clientRead, serverRead).ConfigureAwait(false);
            var length = await read.ConfigureAwait(false);
            if (length == 0)
            {
                return;
            }

            var outputs = read == clientRead
                ? relay.FromClient(fromClient.AsSpan(0, length))
                : relay.FromServer(fromServer.AsSpan(0, length));
            foreach (var output in outputs)
            {
                switch (output.Action)
                {
                    case RelayAction.ToServer:
                        await server.WriteAsync(output.Data, cancellationToken).ConfigureAwait(false);
                        break;
                    case RelayAction.ToClient:
                        await client.WriteAsync(output.Data, cancellationToken).ConfigureAwait(false);
                        break;
                    case RelayAction.Close:
                        await client.FlushAsync(cancellationToken).ConfigureAwait(false);
                        await server.FlushAsync(cancellationToken).ConfigureAwait(false);
                        return;
                }
            }

            await client.FlushAsync(cancellationToken).ConfigureAwait(false);
            await server.FlushAsync(cancellationToken).ConfigureAwait(false);
            if (read == clientRead)
            {
                clientRead = client.ReadAsync(fromClient, cancellationToken).AsTask();
            }
            else
            {
                serverRead = server.ReadAsync(fromServer, cancellationToken).AsTask();
            }
        }

        var sending = CopyAsync(clientRead, client, fromClient, server, cancellationToken);
        var receiving = CopyAsync(serverRead, server, fromServer, client, cancellationToken);
        var ended = await Task.WhenAny(sending, receiving).ConfigureAwait(false);
        try
        {
            await ended.ConfigureAwait(false);
        }
        catch (IOException)
        {
            // A side that ends its TLS then resets its connection: nothing tells it from an end.
        }
    }

    /// <summary>Copies what <paramref name="reading"/> gets, then the rest.</summary>
    private static async Task CopyAsync(
        Task<int> reading,
        Stream source,
        byte[] buffer,
        Stream destination,
        CancellationToken cancellationToken)
    {
        while (await reading.ConfigureAwait(false) is var length and > 0)
        {
            await destination.WriteAsync(buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            reading = source.ReadAsync(buffer, cancellationToken).AsTask();
        }
    }
}
