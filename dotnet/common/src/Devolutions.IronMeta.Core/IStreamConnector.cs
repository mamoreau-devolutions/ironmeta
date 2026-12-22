using System.Net.Sockets;

namespace Devolutions.IronMeta.Core;

/// <summary>A connection to a server, ready for the protocol's first byte.</summary>
/// <param name="Stream">The connection. The protocol client owns it and disposes it.</param>
/// <param name="IsTlsTerminated">
/// Whether whoever opened the connection already does TLS to the server, as Devolutions Gateway can. The client then
/// skips its own TLS, and has no channel binding to offer: it never sees the server's certificate.
/// </param>
public readonly record struct ConnectedStream(Stream Stream, bool IsTlsTerminated = false);

/// <summary>
/// Opens the connections of a protocol client. An application supplies its own to go through a tunnel, a proxy or
/// Devolutions Gateway. It is called once per connection, since several protocols open more than one (LDAP referrals,
/// RPC dynamic ports, DFS), and possibly concurrently.
/// </summary>
public interface IStreamConnector
{
    /// <summary>
    /// Connects to <paramref name="host"/>, which is where to connect, and not necessarily the name the server is
    /// authenticated by.
    /// </summary>
    ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default);
}

/// <summary>Connects directly over TCP: the default.</summary>
public sealed class TcpStreamConnector : IStreamConnector
{
    public static TcpStreamConnector Instance { get; } = new();

    /// <inheritdoc/>
    public async ValueTask<ConnectedStream> ConnectAsync(
        string host,
        int port,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);

        // Without an address family, the socket is dual-stack and tries every address of the host.
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            return new ConnectedStream(new NetworkStream(socket, ownsSocket: true));
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
