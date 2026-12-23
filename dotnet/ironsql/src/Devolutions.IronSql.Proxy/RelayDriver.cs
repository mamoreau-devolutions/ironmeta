using System.Net.Security;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql.Proxy;

/// <summary>Moves the bytes that a <see cref="Relay"/> says to.</summary>
internal sealed class RelayDriver
{
    private const int BufferSize = 16 * 1024;

    private readonly Stream _client;
    private readonly Stream _server;
    private readonly CancellationToken _cancellationToken;

    /// <summary>What reads each side: one read, or all of them once the messages are not followed.</summary>
    private Task? _readingClient;
    private Task? _readingServer;

    /// <summary>What a side still sends is only read so that it can leave.</summary>
    private volatile bool _isEnding;

    private RelayDriver(Stream client, Stream server, CancellationToken cancellationToken)
    {
        _client = client;
        _server = server;
        _cancellationToken = cancellationToken;
    }

    /// <summary>Relays until either side closes, or the filter disconnects.</summary>
    public static async Task RunAsync(Stream client, Stream server, Relay relay, CancellationToken cancellationToken)
    {
        var driver = new RelayDriver(client, server, cancellationToken);
        try
        {
            await driver.RelayAsync(relay).ConfigureAwait(false);
        }
        finally
        {
            // What was written last still gets there, also when the other side failed.
            driver._isEnding = true;
            await Task.WhenAll(
                LastWrites.CloseAsync(client, driver._readingClient, null, cancellationToken),
                LastWrites.CloseAsync(server, driver._readingServer, null, cancellationToken)).ConfigureAwait(false);
        }
    }

    private async Task RelayAsync(Relay relay)
    {
        var fromClient = new byte[BufferSize];
        var fromServer = new byte[BufferSize];
        var clientRead = _client.ReadAsync(fromClient, _cancellationToken).AsTask();
        var serverRead = _server.ReadAsync(fromServer, _cancellationToken).AsTask();
        _readingClient = clientRead;
        _readingServer = serverRead;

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
                        refused ??= await SendAsync(_server, output.Data).ConfigureAwait(false);
                        break;
                    case RelayAction.ToClient:
                        hasClientLeft = hasClientLeft ||
                            await SendAsync(_client, output.Data).ConfigureAwait(false) is not null;
                        break;
                    case RelayAction.Close:
                        return;
                }
            }

            if (read == clientRead)
            {
                clientRead = _client.ReadAsync(fromClient, _cancellationToken).AsTask();
                _readingClient = clientRead;
            }
            else
            {
                serverRead = _server.ReadAsync(fromServer, _cancellationToken).AsTask();
                _readingServer = serverRead;
            }
        }

        var sending = SendRequestsAsync(clientRead, fromClient);
        var receiving = SendResponsesAsync(serverRead, fromServer);
        _readingClient = sending;
        _readingServer = receiving;
        var ended = await Task.WhenAny(sending, receiving).ConfigureAwait(false);
        await ended.ConfigureAwait(false);
        if (ended == sending && await sending.ConfigureAwait(false))
        {
            // The server still has its last word.
            await receiving.ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Copies the requests. Returns whether the server still answers: it takes no more, or knows that nothing more comes. TLS
    /// may not decrypt any more once it told that, so it does so only at the end, as for a client whose messages are followed.
    /// </summary>
    /// <param name="reading">The first read.</param>
    /// <param name="buffer">What the reads fill.</param>
    private async Task<bool> SendRequestsAsync(Task<int> reading, byte[] buffer)
    {
        while (await EndOrLengthAsync(reading).ConfigureAwait(false) is var length and > 0)
        {
            if (await SendAsync(_server, buffer.AsMemory(0, length)).ConfigureAwait(false) is not null)
            {
                return true;
            }

            reading = _client.ReadAsync(buffer, _cancellationToken).AsTask();
        }

        return !_isEnding && _server is not SslStream
            && await LastWrites.EndWritingAsync(_server, _cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Copies the responses until the server ends them, even when the client takes no more: the server may be waiting for that
    /// to read the last request.
    /// </summary>
    /// <param name="reading">The first read.</param>
    /// <param name="buffer">What the reads fill.</param>
    private async Task SendResponsesAsync(Task<int> reading, byte[] buffer)
    {
        var hasClientLeft = false;
        while (await EndOrLengthAsync(reading).ConfigureAwait(false) is var length and > 0)
        {
            hasClientLeft = hasClientLeft ||
                await SendAsync(_client, buffer.AsMemory(0, length)).ConfigureAwait(false) is not null;
            reading = _server.ReadAsync(buffer, _cancellationToken).AsTask();
        }
    }

    /// <summary>A side that ends its TLS then resets its connection: nothing tells it from an end.</summary>
    private async Task<int> EndOrLengthAsync(Task<int> reading)
    {
        try
        {
            var length = await reading.ConfigureAwait(false);
            return _isEnding ? 0 : length;
        }
        catch (IOException)
        {
            return 0;
        }
    }

    /// <summary>Returns why the other side takes no more; null when it does.</summary>
    private async Task<IOException?> SendAsync(Stream destination, ReadOnlyMemory<byte> data)
    {
        try
        {
            await destination.WriteAsync(data, _cancellationToken).ConfigureAwait(false);
            await destination.FlushAsync(_cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch (IOException e)
        {
            return e;
        }
    }
}
