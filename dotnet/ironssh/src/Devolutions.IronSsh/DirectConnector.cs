using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSsh;

/// <summary>Which addresses of a host are tried first. The others follow.</summary>
public enum AddressOrder
{
    /// <summary>As the system gives them.</summary>
    System,

    Ipv4First,
    Ipv6First,
}

/// <summary>
/// Connects directly over TCP, as <see cref="TcpStreamConnector"/> does, with options. Use it as
/// <see cref="SshClientOptions.StreamConnector"/>.
/// </summary>
public sealed class DirectConnector : IStreamConnector
{
    private readonly TimeSpan? _keepAlive;

    /// <summary>Whether the IPv4 or the IPv6 addresses of the host are tried first.</summary>
    public AddressOrder AddressOrder { get; init; }

    /// <summary>
    /// Has the system check the TCP connection after this time without traffic, and again as often, for routers that forget idle
    /// connections: whole seconds, at least one. Null, the default, and zero for never. The keepalive of the client is the one of
    /// SSH, which also notices a server that no longer answers.
    /// </summary>
    public TimeSpan? KeepAlive
    {
        get => _keepAlive;
        init => _keepAlive = value is not { } interval || interval == TimeSpan.Zero
            || (interval >= TimeSpan.FromSeconds(1) && interval <= TimeSpan.FromSeconds(short.MaxValue))
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, $"1 to {short.MaxValue} seconds.");
    }

    /// <inheritdoc/>
    public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);

        // Windows finds no host for a user whom the thread may only identify. Nothing of the connection is theirs.
        var socket = await ProcessUser.RunAsync(() => OpenAsync(host, port, cancellationToken)).ConfigureAwait(false);
        return new ConnectedStream(new NetworkStream(socket, ownsSocket: true));
    }

    internal static IEnumerable<IPAddress> Sort(IEnumerable<IPAddress> addresses, AddressOrder order) => order switch
    {
        // The order stays among those of one kind.
        AddressOrder.Ipv4First => addresses.OrderBy(address => address.AddressFamily != AddressFamily.InterNetwork),
        AddressOrder.Ipv6First => addresses.OrderBy(address => address.AddressFamily != AddressFamily.InterNetworkV6),
        _ => addresses,
    };

    internal async Task<Socket> OpenAsync(string host, int port, CancellationToken cancellationToken)
    {
        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        var error = new SocketException((int)SocketError.HostNotFound);
        foreach (var address in Sort(addresses, AddressOrder))
        {
            Socket? socket = null;
            try
            {
                socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                if (KeepAlive is { } interval && interval > TimeSpan.Zero)
                {
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                    socket.SetSocketOption(
                        SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, (int)interval.TotalSeconds);
                    socket.SetSocketOption(
                        SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, (int)interval.TotalSeconds);
                }

                await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
                return socket;
            }
            catch (SocketException e)
            {
                socket?.Dispose();
                error = e;
            }
            catch
            {
                socket?.Dispose();
                throw;
            }
        }

        throw error;
    }
}
