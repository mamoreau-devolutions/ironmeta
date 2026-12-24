using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap;

/// <summary>
/// Connects directly over TCP: the default. Unlike <see cref="TcpStreamConnector"/>, it asks TCP to probe a server that
/// stays silent: one that goes without a word (power, network) sends nothing that ends the connection, and a search
/// that may stay quiet, such as a change notification search, would wait forever.
/// </summary>
public sealed class LdapTcpConnector : IStreamConnector
{
    /// <summary>How long a connection stays idle before TCP probes the server, in seconds.</summary>
    private const int KeepAliveTime = 60;

    /// <summary>The time between the probes, in seconds.</summary>
    private const int KeepAliveInterval = 10;

    public static LdapTcpConnector Instance { get; } = new();

    /// <inheritdoc/>
    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        var connected = await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken)
            .ConfigureAwait(false);
        if (connected.Stream is NetworkStream { Socket: var socket })
        {
            try
            {
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, KeepAliveTime);
                socket.SetSocketOption(
                    SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, KeepAliveInterval);
            }
            catch (Exception e) when (e is SocketException or PlatformNotSupportedException)
            {
                // A platform without these options probes at its own pace, or not at all.
            }
        }

        return connected;
    }
}
