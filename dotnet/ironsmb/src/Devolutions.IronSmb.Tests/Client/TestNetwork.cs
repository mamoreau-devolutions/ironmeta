using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// Connects to the servers of the tests in this process without a network, whose hiccups would look like failures of
/// the library, and to the others over TCP.
/// </summary>
internal sealed class TestNetwork : IStreamConnector
{
    private static readonly ConcurrentDictionary<IPEndPoint, Action<Stream>> s_listeners = new();

    private TestNetwork()
    {
    }

    public static TestNetwork Instance { get; } = new();

    /// <summary>Has the connections to an address, which its caller holds, served by
    /// <paramref name="accept"/>.</summary>
    public static void Listen(IPEndPoint address, Action<Stream> accept) =>
        Assert.True(s_listeners.TryAdd(address, accept));

    public static void Close(IPEndPoint address) => s_listeners.TryRemove(address, out _);

    public ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        var endpoint = host == "localhost" ? new IPEndPoint(IPAddress.Loopback, port)
            : IPAddress.TryParse(host, out var address) ? new IPEndPoint(address, port)
            : null;
        if (endpoint is null || !s_listeners.TryGetValue(endpoint, out var accept))
        {
            if (endpoint is not null && IPAddress.IsLoopback(endpoint.Address)
                && !endpoint.Address.Equals(IPAddress.Loopback))
            {
                // No server of the tests has another address, and Windows takes seconds to say so.
                throw new SocketException((int)SocketError.ConnectionRefused);
            }

            return SmbTcpConnector.Instance.ConnectAsync(host, port, cancellationToken);
        }

        var (client, server) = DuplexStream.CreatePair(address: endpoint);
        accept(server);
        return new ValueTask<ConnectedStream>(new ConnectedStream(client));
    }

    public async Task<Stream> ConnectAsync(IPEndPoint address) =>
        (await ConnectAsync(address.Address.ToString(), address.Port)).Stream;
}
