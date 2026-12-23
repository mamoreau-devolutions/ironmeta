using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh;

/// <summary>Connections to programs on this side.</summary>
internal static class LocalSocket
{
    public static async Task<Stream> ConnectAsync(EndPoint endPoint, CancellationToken cancellationToken)
    {
        if (endPoint is DnsEndPoint host)
        {
            // As the process, for Windows finds no host for a user whom the thread may only identify. A Unix socket, though, is
            // opened with the rights of the caller.
            return (await TcpStreamConnector.Instance.ConnectAsync(host.Host, host.Port, cancellationToken).ConfigureAwait(false))
                .Stream;
        }

        var socket = endPoint switch
        {
            UnixDomainSocketEndPoint => new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified),
            _ => new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true },
        };
        try
        {
            await socket.ConnectAsync(endPoint, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
