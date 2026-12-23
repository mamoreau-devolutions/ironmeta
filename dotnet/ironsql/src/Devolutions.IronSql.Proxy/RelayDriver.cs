using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql.Proxy;

/// <summary>Moves the bytes that a <see cref="Relay"/> says to.</summary>
internal static class RelayDriver
{
    private const int BufferSize = 16 * 1024;

    /// <summary>Relays until either side closes, or the filter disconnects.</summary>
    public static async Task RunAsync(Stream client, Stream server, Relay relay, CancellationToken cancellationToken)
    {
        try
        {
            await RelayAsync(client, server, relay, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // What was written last still gets there, also when the other side failed.
            await Task.WhenAll(
                LastWrites.CloseAsync(client, cancellationToken),
                LastWrites.CloseAsync(server, cancellationToken)).ConfigureAwait(false);
        }
    }

    private static async Task RelayAsync(Stream client, Stream server, Relay relay, CancellationToken cancellationToken)
    {
        var fromClient = new byte[BufferSize];
        var fromServer = new byte[BufferSize];
        var clientRead = client.ReadAsync(fromClient, cancellationToken).AsTask();
        var serverRead = server.ReadAsync(fromServer, cancellationToken).AsTask();

        // A server that takes no more may have said why: that is still to be read.
        IOException? refused = null;

        // A client that takes no more may have left after a request, which is still to be read. Its own end comes then.
        var hasClientLeft = false;
        while (!relay.IsOpaque)
        {
            var read = refused is null ? await Task.WhenAny(clientRead, serverRead).ConfigureAwait(false) : serverRead;
            int length;
            try
            {
                length = await read.ConfigureAwait(false);
            }
            catch (IOException) when (refused is not null)
            {
                length = 0;
            }

            if (length == 0 && refused is not null)
            {
                throw new IOException(refused.Message, refused);
            }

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
                        refused ??= await SendAsync(server, output.Data, cancellationToken).ConfigureAwait(false);
                        break;
                    case RelayAction.ToClient:
                        hasClientLeft = hasClientLeft ||
                            await SendAsync(client, output.Data, cancellationToken).ConfigureAwait(false) is not null;
                        break;
                    case RelayAction.Close:
                        return;
                }
            }

            if (read == clientRead)
            {
                clientRead = client.ReadAsync(fromClient, cancellationToken).AsTask();
            }
            else
            {
                serverRead = server.ReadAsync(fromServer, cancellationToken).AsTask();
            }
        }

        var sending = SendRequestsAsync(clientRead, client, fromClient, server, cancellationToken);
        var receiving = SendResponsesAsync(serverRead, server, fromServer, client, cancellationToken);
        var ended = await Task.WhenAny(sending, receiving).ConfigureAwait(false);
        await ended.ConfigureAwait(false);
        if (ended == sending && await sending.ConfigureAwait(false))
        {
            // The server still has its last word.
            await receiving.ConfigureAwait(false);
        }
    }

    /// <summary>Copies the requests. Returns whether the server knows that nothing more comes, or takes no more.</summary>
    /// <param name="reading">The first read.</param>
    private static async Task<bool> SendRequestsAsync(
        Task<int> reading,
        Stream client,
        byte[] buffer,
        Stream server,
        CancellationToken cancellationToken)
    {
        while (await EndOrLengthAsync(reading).ConfigureAwait(false) is var length and > 0)
        {
            if (await SendAsync(server, buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false) is not null)
            {
                return true;
            }

            reading = client.ReadAsync(buffer, cancellationToken).AsTask();
        }

        return await LastWrites.EndWritingAsync(server, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Copies the responses until the server ends them, even when the client takes no more: the server may be waiting for that
    /// to read the last request.
    /// </summary>
    /// <param name="reading">The first read.</param>
    private static async Task SendResponsesAsync(
        Task<int> reading,
        Stream server,
        byte[] buffer,
        Stream client,
        CancellationToken cancellationToken)
    {
        var hasClientLeft = false;
        while (await EndOrLengthAsync(reading).ConfigureAwait(false) is var length and > 0)
        {
            hasClientLeft = hasClientLeft ||
                await SendAsync(client, buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false) is not null;
            reading = server.ReadAsync(buffer, cancellationToken).AsTask();
        }
    }

    /// <summary>A side that ends its TLS then resets its connection: nothing tells it from an end.</summary>
    private static async Task<int> EndOrLengthAsync(Task<int> reading)
    {
        try
        {
            return await reading.ConfigureAwait(false);
        }
        catch (IOException)
        {
            return 0;
        }
    }

    /// <summary>Returns why the other side takes no more; null when it does.</summary>
    private static async Task<IOException?> SendAsync(
        Stream destination,
        ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken)
    {
        try
        {
            await destination.WriteAsync(data, cancellationToken).ConfigureAwait(false);
            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch (IOException e)
        {
            return e;
        }
    }
}
